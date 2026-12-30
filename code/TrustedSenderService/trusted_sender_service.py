"""trusted_sender_service: core event processor for the TrustedSender program.

    service = TrustedSenderService(dictionary, store, publisher, representations)
    receipt = service.process_event(event, principal=Principal(entity_id, "human"))

Everything it knows about events, IDs, visibility and roles comes from dictionary.source.json. It does no I/O of
its own: the event log, the publisher and the representation lookup are ports (EventStore, Publisher,
RepresentationStore). MemoryStore, ListPublisher and MemoryRepresentations are for tests; dynamodb_store.py is the
production EventStore (record_event is one DynamoDB transaction), and publish() maps to your stream or topic.

The caller's identity is NOT taken from the event body. Whatever authenticates the request (an API authorizer,
IAM, a signed token) passes a verified Principal, and the processor checks that the event's actor matches it.

process_event, in order:
  1. validate the event against its dictionary type (EventValidationError);
  2. authorize: the actor must match the principal, and the event's rule in eventAuthorization must be met,
     either "system" (only the platform may log it) or "role" (the actor holds a role that grants the decision
     under the policy) (NotAuthorized);
  3. mint a candidate event-id BEFORE any side effect;
  4. record_event: ONE atomic write that binds (actor, idempotency_key) to the event-id and stores the internal
     record, including why it was authorized. If the key is already bound nothing is written and the first
     event is returned, so a retry reuses the first ID and a failed write leaves no trace;
  5. publish the PUBLIC projection, then mark the record published.
The log is the source of truth: if publishing fails, the record stays unpublished and a retry or
republish_pending() sends it. Consumers dedupe on event_id (delivery is at-least-once).

Two views of an event: the internal record (private IDs, all evidence, the authorization reason) and the public
projection (public IDs and the evidence fields an event lists in publicEvidence). Only the projection leaves.
In production pass publisher=None: process_event then only logs, and the stream-triggered forwarder
(forwarder.py) publishes, so request latency never depends on the downstream. Pass a publisher only for tests or
a deployment with no stream; then step 5 publishes inline.
Reading events (the view-activity decision) is enforced by whatever serves reads, not by process_event.
"""
from __future__ import annotations

import hashlib
import json
import re
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Callable, Protocol

import idmint

_UUID7 = r"^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$"
_B32 = "[0-9A-HJKMNP-TV-Z]{26}"
FORMATS = {  # one pattern per idKind; the service refuses to start if the dictionary has a kind not listed here
    "entity-id": rf"^ent_{_B32}$",
    "identifier-id": rf"^idn_{_B32}$",
    "event-id": _UUID7,
    "message-id": _UUID7,
    "correlation-id": _UUID7,
    "resource-id": _UUID7,
    "artifact-id": _UUID7,
    "registration-id": _UUID7,  # in the dictionary once v2-dictionary.patch.json is merged
    "token-id": _UUID7,
    "trusted-sender-id": rf"^{_B32}$",
}
ACTOR_TYPES = ("human", "agent", "system")


@dataclass(frozen=True)
class Principal:
    """The verified caller. Built by the authentication layer, never from the event body."""
    entity_id: str
    actor_type: str


class EventValidationError(ValueError):
    def __init__(self, errors: list[str]):
        super().__init__("; ".join(errors))
        self.errors = errors


class NotAuthorized(PermissionError):
    """The principal may not log this event for this Entity."""


class IdempotencyConflict(Exception):
    """The same idempotency key was reused with a different event."""


class EventIdCollision(Exception):
    """A freshly minted event-id already exists. Astronomically rare; the processor mints a new one."""


class EventStore(Protocol):
    def record_event(self, key: str, fingerprint: str, record: dict) -> tuple[str, str, bool]:
        """ONE atomic write. If key is unbound: bind key -> (record's event_id, fingerprint) AND store the record,
        and return (event_id, fingerprint, True). If key is already bound: write nothing and return the bound
        (event_id, fingerprint, False). If the record's event_id already exists: write nothing and raise
        EventIdCollision. Either both writes happen or neither does."""
        ...
    def get(self, event_id: str) -> dict | None: ...
    def mark_published(self, event_id: str) -> None: ...
    def unpublished(self, limit: int) -> list[dict]: ...
    def activity(self, party: str, before: str | None, limit: int) -> list[dict]: ...      # the newest first, by about()


class Publisher(Protocol):
    def publish(self, projection: dict) -> None: ...


class RepresentationStore(Protocol):
    def roles(self, representative: str, entity: str, at_ms: int) -> set[str]:
        """Roles the representative holds for the entity at that time (valid_from <= at < valid_to)."""
        ...


_ABOUT_SUBJECT = {"RequestRecorded", "RequestStatusChanged", "WorkflowTimedOut"}      # subject = the other party of a request


def about(record: dict) -> str:
    """Whose activity an event belongs to: a trusted-sender-id or an entity-id. A store keeps it, to find the events by."""
    if "program" in record:
        return record["program"]
    return record["subject"] if record["type"] in _ABOUT_SUBJECT and "subject" in record else record["acted_for"]


class MemoryStore:
    """In-memory EventStore for tests. Thread-safe; reserve() and append() behave like conditional writes."""

    def __init__(self):
        self._lock = threading.Lock()
        self._idem: dict[str, tuple[str, str]] = {}
        self._events: dict[str, dict] = {}

    def record_event(self, key, fingerprint, record):
        with self._lock:
            bound = self._idem.get(key)
            if bound:
                return bound[0], bound[1], False
            if record["event_id"] in self._events:
                raise EventIdCollision(record["event_id"])
            self._idem[key] = (record["event_id"], fingerprint)
            self._events[record["event_id"]] = dict(record)
            return record["event_id"], fingerprint, True

    def bound_event(self, key):
        with self._lock:
            bound = self._idem.get(key)
            return bound[0] if bound else None

    def get(self, event_id):
        with self._lock:
            r = self._events.get(event_id)
            return dict(r) if r else None

    def activity(self, party, before, limit):
        with self._lock:
            found = [r for r in self._events.values() if about(r) == party and (before is None or r["event_id"] < before)]
            return [dict(r) for r in sorted(found, key=lambda r: r["event_id"], reverse=True)[:limit]]

    def mark_published(self, event_id):
        with self._lock:
            self._events[event_id]["published"] = True

    def unpublished(self, limit):
        with self._lock:
            pending = sorted((r for r in self._events.values() if not r["published"]), key=lambda r: r["recorded_at_ms"])
            return [dict(r) for r in pending[:limit]]


class ListPublisher:
    """Collects projections in memory. Set fail=True to simulate an outage."""

    def __init__(self):
        self.sent: list[dict] = []
        self.fail = False

    def publish(self, projection):
        if self.fail:
            raise ConnectionError("publisher unavailable")
        self.sent.append(projection)


class MemoryRepresentations:
    """In-memory RepresentationStore for tests."""

    def __init__(self):
        self._rows: list[tuple[str, str, str, int, int | None]] = []

    def add(self, representative: str, entity: str, role: str, valid_from_ms: int, valid_to_ms: int | None = None):
        self._rows.append((representative, entity, role, valid_from_ms, valid_to_ms))

    def roles(self, representative, entity, at_ms):
        return {r for (rep, ent, r, vf, vt) in self._rows
                if rep == representative and ent == entity and vf <= at_ms and (vt is None or at_ms < vt)}

    def end(self, representative: str, entity: str, role: str, at_ms: int):
        """Close every open row of this role at at_ms. Rows are kept: the past stays answerable."""
        self._rows = [(rep, ent, r, vf, at_ms) if (rep, ent, r) == (representative, entity, role) and (vt is None or vt > at_ms)
                      else (rep, ent, r, vf, vt) for (rep, ent, r, vf, vt) in self._rows]


def _field(role: str) -> str:
    return role.replace("-", "_")


def _iso(ms: int) -> str:
    return datetime.fromtimestamp(ms / 1000, tz=timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _parse_time_ms(value: str) -> int:
    dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if dt.tzinfo is None:
        raise ValueError("no time zone")
    return int(dt.timestamp() * 1000)


def artifact_evidence(claimed) -> dict:
    """Evidence for FormSubmitted: which page a form was sent from, as the submission says it. Left out if it is not an artifact-id:
    that is never a reason to refuse what somebody asked for."""
    ok = isinstance(claimed, str) and re.fullmatch(FORMATS["artifact-id"], claimed)
    return {"artifactId": claimed} if ok else {}


def _relations(dictionary: dict) -> list[dict]:
    kinds = {k: v for k, v in dictionary["idKinds"].items() if isinstance(v, dict) and "class" in v}
    missing = [k for k in kinds if k not in FORMATS]
    if missing:
        raise ValueError(f"no format registered for idKinds: {missing}")
    return [{"field": _field(r["role"]), "kind": r["kind"], "required": not r.get("optional", False),
             "public": kinds[r["kind"]]["visibility"] == "public"}
            for r in kinds["event-id"]["relations"]]


def public_projection(dictionary: dict, rec: dict, relations: list[dict] | None = None) -> dict:
    """The one definition of what may leave the system: public IDs and the evidence an event lists in
    publicEvidence. Used by the processor and by the forwarder."""
    out = {k: rec[k] for k in ("event_id", "type", "log_type", "recorded_at", "actor_type", "dictionary_version")}
    if "occurred_at" in rec:
        out["occurred_at"] = rec["occurred_at"]
    for r in relations or _relations(dictionary):
        if r["public"] and r["field"] in rec:
            out[r["field"]] = rec[r["field"]]
    allowed = dictionary["events"][rec["type"]].get("publicEvidence", [])
    evidence = {k: v for k, v in rec["evidence"].items() if k in allowed}
    if evidence:
        out["evidence"] = evidence
    return out


class TrustedSenderService:
    def __init__(self, dictionary: dict, store: EventStore, publisher: Publisher | None,
                 representations: RepresentationStore | None = None, policy: dict | None = None,
                 clock: Callable[[], int] | None = None, max_future_skew_ms: int = 300_000):
        self._d = dictionary
        self._store = store
        self._pub = publisher
        self._reps = representations or MemoryRepresentations()
        self._clock = clock or (lambda: time.time_ns() // 1_000_000)
        self._skew = max_future_skew_ms
        self._rels = _relations(dictionary)
        self._allowed = {"type", "idempotency_key", "occurred_at", "actor_type", "agent_protocol", "agent_id",
                         "evidence"} | {r["field"] for r in self._rels}
        # authorization: the event rules and the default role policy come from the dictionary; a deployment
        # may supply its own role -> decisions policy, which may only use the dictionary's decisions.
        rep = dictionary["representation"]
        self._auth = dictionary["eventAuthorization"]["events"]
        self._self_role = rep["selfRole"]
        self._policy_name = "default" if policy is None else "custom"
        self._policy = {r: set(ds) for r, ds in (rep["roles"] if policy is None else policy).items()}
        for role, ds in self._policy.items():
            bad = ds - set(rep["decisions"])
            if bad:
                raise ValueError(f"policy role '{role}' grants unknown decisions: {sorted(bad)}")
        if self._self_role not in self._policy:
            raise ValueError(f"policy has no '{self._self_role}' role, which a Person acting for themselves holds")
        missing_rules = [e for e in dictionary["events"] if e not in self._auth]
        if missing_rules:
            raise ValueError(f"no authorization rule for events: {missing_rules}")

    # ------------------------------------------------------------------ public API
    def process_event(self, event: dict, *, principal: Principal) -> dict:
        ev = self._validate(event)
        authorization = self._authorize(ev, principal)
        key = f"{ev['actor']}|{ev['idempotency_key']}"
        fingerprint = hashlib.sha256(json.dumps({k: v for k, v in ev.items() if k != "idempotency_key"},
                                                sort_keys=True, separators=(",", ":")).encode()).hexdigest()

        for _ in range(3):                                            # a collision is astronomically rare
            candidate, ms = idmint.mint_event_id(self._clock())       # mint before any side effect
            record = self._record(ev, candidate, ms, authorization)
            try:
                event_id, bound_fp, created = self._store.record_event(key, fingerprint, record)  # one atomic write
                break
            except EventIdCollision:
                continue
        else:
            raise RuntimeError("could not mint a unique event id")
        if bound_fp != fingerprint:
            raise IdempotencyConflict("idempotency_key was already used for a different event")
        stored = self._store.get(event_id)
        if stored is None and not created:
            # A store must make the binding and the event visible together. If one does not, wait briefly for the
            # event instead of failing a retry that raced with the original write.
            for _ in range(5):
                time.sleep(0.02)
                stored = self._store.get(event_id)
                if stored is not None:
                    break
        if stored is None:
            raise RuntimeError(f"event {event_id} is recorded but cannot be read back")
        projection = self._project(stored)

        published = stored["published"]
        if not published and self._pub is not None:                   # publish, then mark (not in production)
            try:
                self._pub.publish(projection)
                self._store.mark_published(event_id)
                published = True
            except Exception:
                published = False  # the log keeps it; a retry or republish_pending() will send it
        return {"status": "logged" if created else "duplicate", "event_id": event_id,
                "recorded_at": stored["recorded_at"], "published": published, "event": projection}

    def find_logged(self, idempotency_key: str, *, principal: Principal) -> dict | None:
        """The internal record this principal logged under this key, or None. System only. A store may expire retry
        keys (DynamoDB: seven days by default), so this is for matching recent events, not for searching history."""
        if principal.actor_type != "system":
            raise NotAuthorized("only the system may look up logged events")
        event_id = self._store.bound_event(f"{principal.entity_id}|{idempotency_key}")
        return self._store.get(event_id) if event_id else None

    def republish_pending(self, limit: int = 100) -> int:
        if self._pub is None:
            raise RuntimeError("no publisher is configured; the forwarder's sweeper republishes in production")
        sent = 0
        for rec in self._store.unpublished(limit):
            try:
                self._pub.publish(self._project(rec))
                self._store.mark_published(rec["event_id"])
                sent += 1
            except Exception:
                break
        return sent

    # ------------------------------------------------------------------ internals
    def _validate(self, event) -> dict:
        if not isinstance(event, dict):
            raise EventValidationError(["event must be an object"])
        errs = [f"unknown field '{k}'" for k in event if k not in self._allowed]
        etype = event.get("type")
        spec = self._d["events"].get(etype) if isinstance(etype, str) else None
        if spec is None:
            errs.append(f"unknown event type '{etype}'")
        key = event.get("idempotency_key")
        if not isinstance(key, str) or not key.strip():
            errs.append("idempotency_key is required")
        elif len(key) > 200:
            errs.append("idempotency_key must be 200 characters or fewer")
        actor_type = event.get("actor_type")
        if actor_type not in ACTOR_TYPES:
            errs.append(f"actor_type must be one of {', '.join(ACTOR_TYPES)}")
        if actor_type != "agent":
            errs += [f"'{f}' is only allowed when actor_type is 'agent'" for f in ("agent_protocol", "agent_id") if f in event]
        for r in self._rels:
            v = event.get(r["field"])
            if v is None:
                if r["required"]:
                    errs.append(f"'{r['field']}' is required")
            elif not isinstance(v, str) or not re.fullmatch(FORMATS[r["kind"]], v):
                errs.append(f"'{r['field']}' is not a valid {r['kind']}")
        if spec is not None:
            evidence = event.get("evidence", {})
            if not isinstance(evidence, dict):
                errs.append("evidence must be an object")
            else:
                errs += [f"evidence '{k}' is not defined for {etype}" for k in evidence if k not in spec["evidence"]]
        if "occurred_at" in event:
            try:
                if _parse_time_ms(event["occurred_at"]) > self._clock() + self._skew:
                    errs.append("occurred_at is in the future")
            except (ValueError, TypeError, AttributeError):
                errs.append("occurred_at must be an ISO 8601 time with a zone")
        if errs:
            raise EventValidationError(errs)
        return event

    def _roles_held(self, principal: Principal, entity: str) -> set:
        roles = set(self._reps.roles(principal.entity_id, entity, self._clock()))
        if principal.entity_id == entity:
            roles.add(self._self_role)  # a Person acting for themselves is their own representative
        return roles

    def held_decisions(self, principal: Principal, entity: str) -> set:
        """The decisions this principal may make for this Entity right now: what process_event would check for a
        role-gated event. For callers that must refuse before doing anything else (the API's read routes)."""
        if principal.actor_type == "system":
            return set()
        return {d for role in self._roles_held(principal, entity) for d in self._policy.get(role, ())}

    def _authorize(self, ev: dict, principal: Principal) -> dict:
        if principal.actor_type not in ACTOR_TYPES:
            raise NotAuthorized(f"unknown principal type '{principal.actor_type}'")
        if ev["actor"] != principal.entity_id or ev["actor_type"] != principal.actor_type:
            raise NotAuthorized("the event's actor does not match the authenticated principal")
        rule = self._auth[ev["type"]]
        if rule["by"] == "system":
            if principal.actor_type != "system":
                raise NotAuthorized(f"{ev['type']} may only be logged by the system")
            return {"by": "system"}
        # by == "role"
        if principal.actor_type == "system":
            raise NotAuthorized(f"{ev['type']} must be logged by a human or agent acting under a role")
        decision = rule["decision"]
        entity = ev["acted_for"]
        for role in sorted(self._roles_held(principal, entity)):
            if decision in self._policy.get(role, ()):
                return {"by": "role", "role": role, "decision": decision, "policy": self._policy_name}
        raise NotAuthorized(f"no role held for this Entity grants '{decision}'")

    def _record(self, ev: dict, event_id: str, recorded_ms: int, authorization: dict) -> dict:
        spec = self._d["events"][ev["type"]]
        rec = {"event_id": event_id, "type": ev["type"], "log_type": spec["logType"],
               "recorded_at_ms": recorded_ms, "recorded_at": _iso(recorded_ms),  # equals the ID's embedded time by construction
               "actor_type": ev["actor_type"], "evidence": dict(ev.get("evidence", {})),
               "authorization": authorization,
               "dictionary_version": self._d["dictionaryVersion"], "published": False}
        for r in self._rels:
            if r["field"] in ev:
                rec[r["field"]] = ev[r["field"]]
        for f in ("agent_protocol", "agent_id"):
            if f in ev:
                rec[f] = ev[f]
        if "occurred_at" in ev:
            rec["occurred_at"] = _iso(_parse_time_ms(ev["occurred_at"]))
        return rec

    def _project(self, rec: dict) -> dict:
        return public_projection(self._d, rec, self._rels)


def public_schema(dictionary: dict) -> dict:
    """JSON Schema (2020-12) for the public projection: the interoperability contract. Generated, never hand-edited."""
    rels = _relations(dictionary)
    common = {
        "event_id": {"type": "string", "pattern": FORMATS["event-id"]},
        "recorded_at": {"type": "string", "format": "date-time"},
        "occurred_at": {"type": "string", "format": "date-time"},
        "actor_type": {"enum": list(ACTOR_TYPES)},
        "dictionary_version": {"type": "string"},
    }
    for r in rels:
        if r["public"]:
            common[r["field"]] = {"type": "string", "pattern": FORMATS[r["kind"]]}
    defs = {}
    for name, spec in dictionary["events"].items():
        props = {**common, "type": {"const": name}, "log_type": {"const": spec["logType"]}}
        pub = spec.get("publicEvidence", [])
        if pub:
            props["evidence"] = {"type": "object", "properties": {k: {} for k in pub}, "additionalProperties": False}
        defs[name] = {"type": "object", "properties": props, "additionalProperties": False,
                      "required": ["event_id", "type", "log_type", "recorded_at", "actor_type", "dictionary_version"]}
    return {"$schema": "https://json-schema.org/draft/2020-12/schema",
            "title": "TrustedSender event (public projection)",
            "x-dictionary-version": dictionary["dictionaryVersion"],
            "oneOf": [{"$ref": f"#/$defs/{n}"} for n in defs], "$defs": defs}


if __name__ == "__main__":  # python trusted_sender_service.py ../data-dictionary/dictionary.source.json > contract/trusted-sender-event.schema.json
    import sys
    print(json.dumps(public_schema(json.load(open(sys.argv[1], encoding="utf-8"))), indent=2))
