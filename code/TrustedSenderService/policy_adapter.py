"""policy_adapter.py -- vendor-neutral mail-handling policy, the adapter contract, and the driver that applies it.

SKELETON. The shapes are settled enough to build on; the vendor side is in config/implementation_guides/<vendor>/.
Depends on the dictionary change code/data-dictionary/patches/applied/mail-policy.patch.json (MailPolicyChanged and
MailPolicyApplied), applied in dictionary 3.1.0.

Why this exists. A mail gateway (AWS SES Mail Manager, a Postfix box, Exchange Online, ...) is configured with
vendor-specific calls: CreateRuleSet, UpdateTrafficPolicy, RegisterMemberToAddressList. The dictionary does not
name them. It records two facts:

    MailPolicyChanged   a representative DECIDED a policy change          (role: change-mail-policy)
    MailPolicyApplied   one gateway implementation did, or failed to, apply it    (system)

A policy has three kinds, because vendors split them across different calls:

    connection   who may connect and how: recipients accepted, minimum TLS, refused IP ranges, size limit
    handling     what the gateway does with a message: ALWAYS copy it first, then the fate of blocked senders
    addresses    sender lists: allow, hold, block

Each kind is identified by the SHA-256 of its canonical JSON (canonical_json below). That digest is the portability
anchor: any implementation that computes the same canonical JSON gets the same digest, so two gateways of different
makes can show they applied the same policy. test_policy_adapter.py pins a golden digest: do not change the
canonical form without a new SPEC_VERSION.

Design rules this module enforces:
  * Copy first. Every message is stored and announced before any disposition, so nothing is dropped unrecorded.
    There is deliberately no switch for it (BACKLOG item 51).
  * Keep the vendor side dumb. The gateway enforces the connection rules, copies, and drops what is on the block
    list. Judging a message (allow | hold | block) stays in this service (MessageClassified). 'allow' and 'hold'
    lists are carried for gateways that deliver mail themselves; a store-everything gateway reports them as not
    applicable in the notes.
  * The applier is idempotent and order-safe. A change older than the last one applied is 'superseded'.
  * Vendor resource ids and API names never reach the log. 'implementation' is a short label.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from abc import ABC, abstractmethod
from datetime import datetime, timezone
from dataclasses import dataclass, field
from typing import Callable, ClassVar, Protocol

import trusted_sender_service as tss

SPEC_VERSION = 1
TLS_VERSIONS = ("1.2", "1.3")
ON_BLOCK = ("discard", "reject")   # discard: drop silently. reject: bounce, which risks backscatter to a forged sender
OUTCOMES = ("applied", "unchanged", "superseded", "failed")
CHANGED, APPLIED = "MailPolicyChanged", "MailPolicyApplied"
_ADDRESS = re.compile(r"^[a-z0-9._%+'-]+@[a-z0-9-]+(\.[a-z0-9-]+)+$")
_DOMAIN = re.compile(r"^@[a-z0-9-]+(\.[a-z0-9-]+)+$")
HASHED = re.compile(r"@?k\w*#[0-9a-f]{64}")          # an address or a domain as registry.list_value() makes it


class PolicyError(ValueError):
    """The policy is not valid."""


class TransientError(Exception):
    """Try again later (throttling, a timeout). The applier does not log it; the caller retries and eventually dead-letters."""


class PermanentError(Exception):
    """Retrying will not help. The applier logs MailPolicyApplied with outcome=failed and this reason_code."""

    def __init__(self, reason_code: str, message: str = ""):
        super().__init__(message or reason_code)
        self.reason_code = reason_code


# ------------------------------------------------------------------ the policy
def _address(value: str) -> str:
    v = str(value).strip().lower()
    if not (_ADDRESS.match(v) or _DOMAIN.match(v) or HASHED.fullmatch(v)):
        raise PolicyError(f"not an address or @domain: {value!r}")
    return v


def _cidr(value: str) -> str:
    try:
        return str(ipaddress.ip_network(str(value).strip(), strict=False))
    except ValueError as exc:
        raise PolicyError(f"not a CIDR: {value!r}") from exc


def _normal(items, clean) -> tuple:
    if isinstance(items, str):
        raise PolicyError("expected a list, got a string")
    return tuple(sorted({clean(i) for i in items}))


@dataclass(frozen=True)
class ConnectionPolicy:
    kind: ClassVar[str] = "connection"
    recipients: tuple = ()
    min_tls: str = "1.2"
    max_message_bytes: int = 30 * 1024 * 1024
    deny_ips: tuple = ()

    def __post_init__(self):
        object.__setattr__(self, "recipients", _normal(self.recipients, _address))
        object.__setattr__(self, "deny_ips", _normal(self.deny_ips, _cidr))
        if not self.recipients:
            raise PolicyError("recipients is empty: the gateway would accept nothing")
        if self.min_tls not in TLS_VERSIONS:
            raise PolicyError(f"min_tls must be one of {TLS_VERSIONS}")
        if not isinstance(self.max_message_bytes, int) or isinstance(self.max_message_bytes, bool) or self.max_message_bytes < 1:
            raise PolicyError("max_message_bytes must be a positive integer")

    def to_spec(self) -> dict:
        return {"recipients": list(self.recipients), "minTls": self.min_tls,
                "maxMessageBytes": self.max_message_bytes, "denyIps": list(self.deny_ips)}


@dataclass(frozen=True)
class HandlingPolicy:
    kind: ClassVar[str] = "handling"
    on_block: str = "discard"

    def __post_init__(self):
        if self.on_block not in ON_BLOCK:
            raise PolicyError(f"on_block must be one of {ON_BLOCK}")

    def to_spec(self) -> dict:
        return {"onBlock": self.on_block}


ENTRY_ACTIONS = ("allow", "hold", "block")
ENTRY_KEYS = {"action", "value", "includeSubdomains", "expiresAt", "reason", "addedBy"}
MAX_ENTRIES = 2000
MAX_TEXT = 120


def _entry(raw) -> tuple:
    """One detailed entry -> a normal form (a sorted tuple of pairs, so equal entries are equal and hashable).
    {action, value, reason} are required. includeSubdomains applies to a domain ('@example.org') only. expiresAt is an
    ISO 8601 time; it is stored as UTC with a trailing Z. addedBy is optional text (an entity id, say)."""
    if not isinstance(raw, dict):
        raise PolicyError("an entry must be an object")
    unknown = set(raw) - ENTRY_KEYS
    if unknown:
        raise PolicyError(f"unknown entry fields: {sorted(unknown)}")
    action = raw.get("action")
    if action not in ENTRY_ACTIONS:
        raise PolicyError(f"an entry's action must be one of {ENTRY_ACTIONS}")
    value = _address(raw.get("value", ""))
    sub = raw.get("includeSubdomains", False)
    if not isinstance(sub, bool):
        raise PolicyError("includeSubdomains must be true or false")
    if sub and not value.startswith("@"):
        raise PolicyError("includeSubdomains applies to a domain entry ('@example.org') only")
    out = {"action": action, "value": value}
    if sub:
        out["includeSubdomains"] = True
    expires = raw.get("expiresAt")
    if expires is not None:
        try:
            when = datetime.fromisoformat(str(expires).strip().replace("Z", "+00:00"))
        except ValueError:
            raise PolicyError("expiresAt must be an ISO 8601 time") from None
        when = when.replace(tzinfo=timezone.utc) if when.tzinfo is None else when.astimezone(timezone.utc)
        out["expiresAt"] = when.strftime("%Y-%m-%dT%H:%M:%SZ")
    for key, required in (("reason", True), ("addedBy", False)):
        text = raw.get(key)
        if text is None and not required:
            continue
        if not isinstance(text, str) or not text.strip() or len(text) > MAX_TEXT or not text.isprintable():
            raise PolicyError(f"{key} must be short printable text" + (" and is required" if required else ""))
        out[key] = text.strip()
    return tuple(sorted(out.items()))


@dataclass(frozen=True)
class AddressPolicy:
    """Sender lists. allow, hold and block are plain lists of addresses and '@domain's: what a gateway can enforce.
    entries are the detailed form (a subdomain flag, an expiry, a reason, who added it): they are judged by this
    service (classify_step), not carried to a gateway. A value may appear once, in a list or in entries.
    A policy without entries keeps the canonical form it always had, so its digest is unchanged."""
    kind: ClassVar[str] = "addresses"
    allow: tuple = ()
    hold: tuple = ()
    block: tuple = ()
    entries: tuple = ()

    def __post_init__(self):
        for name in ("allow", "hold", "block"):
            object.__setattr__(self, name, _normal(getattr(self, name), _address))
        if isinstance(self.entries, (str, dict)):
            raise PolicyError("entries must be a list")
        if len(self.entries) > MAX_ENTRIES:
            raise PolicyError(f"more than {MAX_ENTRIES} entries")
        entries = tuple(sorted({e if isinstance(e, tuple) else _entry(e) for e in self.entries}))
        object.__setattr__(self, "entries", entries)
        clash = (set(self.allow) & set(self.hold)) | (set(self.allow) & set(self.block)) | (set(self.hold) & set(self.block))
        if clash:
            raise PolicyError(f"an address is on more than one list: {sorted(clash)[:3]}")
        seen = list(self.allow) + list(self.hold) + list(self.block) + [dict(e)["value"] for e in entries]
        if len(seen) != len(set(seen)):
            raise PolicyError("a value is in the lists or the entries more than once")

    def entry_dicts(self) -> list[dict]:
        return [dict(e) for e in self.entries]

    def to_spec(self) -> dict:
        spec = {"allow": list(self.allow), "hold": list(self.hold), "block": list(self.block)}
        if self.entries:
            spec["entries"] = self.entry_dicts()
        return spec


_KINDS = {c.kind: c for c in (ConnectionPolicy, HandlingPolicy, AddressPolicy)}
_FIELDS = {"connection": {"recipients": "recipients", "minTls": "min_tls", "maxMessageBytes": "max_message_bytes", "denyIps": "deny_ips"},
           "handling": {"onBlock": "on_block"},
           "addresses": {"allow": "allow", "hold": "hold", "block": "block", "entries": "entries"}}


def canonical_json(policy) -> str:
    """The text that is hashed and stored: sorted keys, no spaces, ASCII only, kind and version inside."""
    return json.dumps({"specVersion": SPEC_VERSION, "kind": policy.kind, "policy": policy.to_spec()},
                      sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def digest(policy) -> str:
    return hashlib.sha256(canonical_json(policy).encode("ascii")).hexdigest()


def policy_from_spec(kind: str, spec):
    """The 'policy' part of a spec (what an API caller sends) -> a policy object. Raises PolicyError."""
    try:
        if kind not in _KINDS:
            raise PolicyError(f"unknown policy kind {kind!r}")
        if not isinstance(spec, dict):
            raise PolicyError("the policy must be an object")
        unknown = set(spec) - set(_FIELDS[kind])
        if unknown:
            raise PolicyError(f"unknown fields: {sorted(unknown)}")
        return _KINDS[kind](**{_FIELDS[kind][k]: v for k, v in spec.items()})
    except PolicyError:
        raise
    except (KeyError, TypeError, ValueError) as exc:
        raise PolicyError(f"not a policy spec: {exc}") from exc


def parse_canonical(text: str):
    """Canonical JSON text -> a policy object. Raises PolicyError."""
    try:
        doc = json.loads(text)
        if doc["specVersion"] != SPEC_VERSION:
            raise PolicyError(f"unsupported specVersion {doc['specVersion']!r}")
        return policy_from_spec(doc["kind"], doc["policy"])
    except PolicyError:
        raise
    except (KeyError, TypeError, ValueError) as exc:
        raise PolicyError(f"not a policy spec: {exc}") from exc


def hashed(policy: AddressPolicy, list_value) -> AddressPolicy:
    """The same lists with every address and domain as its keyed hash. list_value: registry.Registry.list_value. What is a hash already stays."""
    spec = policy.to_spec()
    return policy_from_spec("addresses", {**{name: [list_value(v) for v in spec[name]] for name in ("allow", "hold", "block")},
                                          "entries": [{**e, "value": list_value(e["value"])} for e in spec.get("entries", [])]})


def summarize(old, new) -> str:
    """One line for the MailPolicyChanged 'summary' evidence. Counts only: it never lists addresses."""
    if new.kind == "addresses":
        parts = []
        for name in ("allow", "hold", "block"):
            was, now = set(getattr(old, name, ())) if old else set(), set(getattr(new, name))
            if was != now:
                parts.append(f"{name} +{len(now - was)} -{len(was - now)}")
        was_e = set(old.entries) if old else set()
        if was_e != set(new.entries):
            parts.append(f"entries +{len(set(new.entries) - was_e)} -{len(was_e - set(new.entries))}")
        return "addresses: " + (", ".join(parts) or "no change")
    if old is None:
        return f"{new.kind}: first policy"
    changed = [k for k, v in new.to_spec().items() if old.to_spec().get(k) != v]
    return f"{new.kind}: changed " + (", ".join(changed) or "nothing")


def changed_evidence(policy, *, previous_sha256: str | None, spec_uri: str, previous=None) -> dict:
    """Evidence for a MailPolicyChanged event. The caller saves the spec first (SpecStore.put) and supplies its uri."""
    ev = {"policyKind": policy.kind, "toSha256": digest(policy), "specUri": spec_uri, "summary": summarize(previous, policy)}
    if previous_sha256:
        ev["fromSha256"] = previous_sha256
    return ev


# ------------------------------------------------------------------ stores
class SpecStore(Protocol):
    def put(self, policy) -> str:
        """Save the canonical JSON under its digest. Returns the digest. Writing it twice is harmless."""
    def get(self, kind: str, sha256: str) -> str | None:
        """The canonical JSON text, or None."""
    def uri(self, kind: str, sha256: str) -> str:
        """Where the spec lives, for the MailPolicyChanged 'specUri' evidence."""


class AppliedStore(Protocol):
    def last(self, implementation: str, kind: str) -> dict | None:
        """{'changed_event_id', 'sha256'} of the last change this implementation applied, or None."""
    def record(self, implementation: str, kind: str, changed_event_id: str, sha256: str) -> None: ...


class MemorySpecStore:
    def __init__(self):
        self._specs: dict[tuple, str] = {}

    def put(self, policy):
        sha = digest(policy)
        self._specs[(policy.kind, sha)] = canonical_json(policy)
        return sha

    def get(self, kind, sha256):
        return self._specs.get((kind, sha256))

    def uri(self, kind, sha256):
        return f"memory://policies/{kind}/{sha256}.json"


class MemoryAppliedStore:
    def __init__(self):
        self._rows: dict[tuple, dict] = {}

    def last(self, implementation, kind):
        row = self._rows.get((implementation, kind))
        return dict(row) if row else None

    def record(self, implementation, kind, changed_event_id, sha256):
        self._rows[(implementation, kind)] = {"changed_event_id": changed_event_id, "sha256": sha256}


# ------------------------------------------------------------------ the adapter contract
@dataclass(frozen=True)
class ApplyResult:
    outcome: str = "applied"           # applied | unchanged
    notes: tuple = ()                  # what was emulated or could not be expressed; goes to the log


class PolicyAdapter(ABC):
    """A replaceable wrapper around one vendor, like transport_adapter.py. It does one thing: make the gateway
    match a policy. Idempotent: applying the same policy twice changes nothing the second time.

    Raise TransientError when a retry may work, PermanentError(reason_code) when it will not. Keep vendor
    resource ids out of exception messages that could reach the log."""

    implementation: str = ""           # a short label, e.g. 'aws-ses-mailmanager'

    @abstractmethod
    def apply(self, policy) -> ApplyResult: ...


# ------------------------------------------------------------------ the driver
class PolicyApplier:
    """Turns a logged MailPolicyChanged into a gateway change and a MailPolicyApplied event.

    Order: read and verify the spec, apply, LOG, then remember. If it dies between logging and remembering, a retry
    applies again (harmless) and the processor treats the repeat as a duplicate or, if the outcome now differs
    (applied the first time, unchanged the second), as a conflict that we read as 'already logged'."""

    def __init__(self, service: tss.TrustedSenderService, adapter: PolicyAdapter, specs: SpecStore, applied: AppliedStore,
                 system_entity_id: str, owner: str, log: Callable[[dict], None] | None = None):
        if not adapter.implementation:
            raise ValueError("adapter.implementation must be set")
        self._svc, self._adapter, self._specs, self._applied = service, adapter, specs, applied
        self._entity, self._owner, self._log = system_entity_id, owner, log or (lambda line: None)

    def handle(self, record: dict) -> dict | None:
        """record: a stored MailPolicyChanged event (event_store.get). Returns the processor's receipt, or None if it
        is some other event or the policy of anybody but the owner, whose gateway this is. Raises TransientError to ask for a retry."""
        if record.get("type") != CHANGED:
            return None
        if record.get("acted_for") != self._owner:
            self._log({"level": "warn", "msg": "policy_not_the_owners", "event_id": record.get("event_id")})
            return None
        evidence = record.get("evidence", {})
        kind, sha, changed_id = evidence.get("policyKind"), evidence.get("toSha256"), record["event_id"]
        impl = self._adapter.implementation
        last = self._applied.last(impl, kind) if kind else None

        if last and changed_id < last["changed_event_id"]:       # UUIDv7 strings sort by time
            return self._report(changed_id, kind, "superseded", applied_sha=last["sha256"])
        if last and last["sha256"] == sha:
            receipt = self._report(changed_id, kind, "unchanged", applied_sha=sha)
            self._applied.record(impl, kind, changed_id, sha)    # the order marker moves forward
            return receipt

        try:
            policy = self._load(kind, sha)
            result = self._adapter.apply(policy)
        except PermanentError as exc:
            return self._report(changed_id, kind, "failed", reason=exc.reason_code,
                                applied_sha=last["sha256"] if last else None)
        except PolicyError:
            return self._report(changed_id, kind, "failed", reason="spec_invalid",
                                applied_sha=last["sha256"] if last else None)
        receipt = self._report(changed_id, kind, result.outcome, applied_sha=sha, notes=result.notes)
        self._applied.record(impl, kind, changed_id, sha)
        return receipt

    def handle_stream(self, stream_event: dict, store) -> dict:
        """Lambda entry for a DynamoDB stream mapping (same conventions as Forwarder.handle_stream).
        Returns {'batchItemFailures': [...]}."""
        failures: list[dict] = []
        for r in stream_event.get("Records", []):
            image = (r.get("dynamodb") or {}).get("NewImage")
            if r.get("eventName") != "INSERT" or not image or image.get("kind", {}).get("S") != "event" \
                    or image.get("type", {}).get("S") != CHANGED:
                continue
            event_id = image["event_id"]["S"]
            try:
                record = store.get(event_id)
                if record is None:
                    raise TransientError("event not readable yet")
                self.handle(record)
            except TransientError as exc:
                self._log({"level": "warn", "msg": "policy_apply_retry", "event_id": event_id, "error": str(exc)[:120]})
                failures.append({"itemIdentifier": r["dynamodb"]["SequenceNumber"]})
                break                                            # keep order: Lambda retries from this record
        return {"batchItemFailures": failures}

    # -------------------------------------------------------------- internals
    def _load(self, kind, sha):
        text = self._specs.get(kind, sha) if kind and sha else None
        if text is None:
            raise PermanentError("spec_not_found")
        policy = parse_canonical(text)
        if policy.kind != kind or digest(policy) != sha:
            raise PermanentError("spec_hash_mismatch")
        return policy

    def _report(self, changed_id, kind, outcome, *, applied_sha=None, reason=None, notes=()) -> dict:
        impl = self._adapter.implementation
        evidence = {"changedEventId": changed_id, "policyKind": kind, "implementation": impl, "outcome": outcome,
                    "appliedSha256": applied_sha, "reasonCode": reason, "notes": list(notes) or None}
        event = {"type": APPLIED, "idempotency_key": f"applied|{impl}|{changed_id}",
                 "actor_type": "system", "actor": self._entity, "acted_for": self._entity,
                 "evidence": {k: v for k, v in evidence.items() if v is not None}}
        try:
            receipt = self._svc.process_event(event, principal=tss.Principal(self._entity, "system"))
        except tss.IdempotencyConflict:
            self._log({"level": "info", "msg": "policy_applied_already_logged", "changed_event_id": changed_id})
            return {"status": "duplicate", "event_id": None}
        self._log({"level": "info", "msg": "policy_applied", "outcome": outcome, "kind": kind, "status": receipt["status"]})
        return receipt


def handler(event, context=None, *, applier: PolicyApplier | None = None, store=None) -> dict:
    """Lambda entry for a caller that has built its own applier and store. The AWS wiring (the Mail Manager adapter, the
    DynamoDB and S3 stores, the system entity) is config/implementation_guides/aws/gate/applier_app.py."""
    if applier is None or store is None:
        raise NotImplementedError("wire a PolicyApplier and an EventStore in the deployment template")
    return applier.handle_stream(event, store)
