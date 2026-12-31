"""policy_routes.py -- the mail-handling policy operations.

    GET /trusted-sender/policy/{kind}?acted_for=<entity>    scope policy:read    the current policy of one kind
    PUT /trusted-sender/policy/{kind}                       scope policy:write   decide a new policy of that kind

{kind} is connection | handling | addresses (policy_adapter.py). The body of a PUT is
{"acted_for": "<entity id>", "policy": { ...the spec for that kind... }}.

A PUT records a DECISION: it logs MailPolicyChanged and answers 202. It does not touch a gateway. The applier
(policy_adapter.PolicyApplier) reads the log and applies it, and logs MailPolicyApplied. So 202 means 'decided and on
the record', never 'in force'.

Rules, in the order they are checked:
  * Authorization comes first, before anything about the policy is revealed: the caller must hold the decision
    'change-mail-policy' for the Entity (the owner role by default). A viewer or manager gets 403, and reading needs the
    same decision, because the dictionary has no separate read decision for policy yet (readDecisions holds only
    view-activity).
  * Only the Host's Entity has a policy here (403 not_your_installation). A TrustedSender holds the owner role for its own Entity, and
    what it saved would otherwise be taken for the Host's.
  * An agent never replaces the `addresses` policy, whatever its role: it makes a request to allow or block an address
    (POST /trusted-sender/action), which somebody else decides. 403 request_needed.
  * Lost updates are refused. A PUT must say what it replaces: If-Match: "<sha256>" for a change, If-None-Match: * for
    the first policy. Neither: 428. A stale value: 412 with the current ETag, so the client can read and retry. This is
    best effort against two simultaneous requests; if both pass, the log orders them and the later one wins, and the
    applier supersedes the earlier one.
  * Idempotency-Key is required (1 to 200 printable ASCII characters). Retrying a PUT with the same key returns the
    same event; if the first attempt died before the head moved, the retry moves it.
  * A PUT of what is already current changes nothing, logs nothing, and answers 200 'unchanged'.
  * Nothing from the body is logged by the router. The event's evidence holds counts and digests, never addresses
    (policy_adapter.summarize).
"""
from __future__ import annotations

import re

import policy_adapter as pa
import trusted_sender_service as tss
from api_router import ApiError, Deps, Operation, Request, Response, only_the_owners

DECISION = "change-mail-policy"
KINDS = ("connection", "handling", "addresses")
_SHA = re.compile(r"^[0-9a-f]{64}$")
_KEY = re.compile(r"^[\x21-\x7e]{1,200}$")
_BODY_KEYS = {"acted_for", "policy"}


def _kind(req: Request) -> str:
    kind = req.params.get("kind", "")
    if kind not in KINDS:
        raise ApiError(404, "unknown_policy_kind", f"kind must be one of: {', '.join(KINDS)}")
    return kind


def _entity(value, field="acted_for") -> str:
    if not isinstance(value, str) or not re.fullmatch(tss.FORMATS["entity-id"], value):
        raise ApiError(400, "invalid_request", f"'{field}' must be an Entity ID")
    return value


def _require_decision(deps: Deps, req: Request, entity: str) -> None:
    if DECISION not in deps.service.held_decisions(req.principal, entity):
        raise ApiError(403, "forbidden", "no role held for this Entity may change or read its mail policy")
    only_the_owners(deps, entity)


def _etag_value(raw: str) -> str:
    v = raw.strip()
    if v.startswith("W/"):
        v = v[2:]
    v = v.strip('"')
    if v != "*" and not _SHA.match(v):
        raise ApiError(400, "invalid_etag", "an ETag is the policy's 64-character SHA-256, in quotes")
    return v


def _etag_header(sha: str) -> dict:
    return {"ETag": f'"{sha}"'}


def get_policy(req: Request, deps: Deps) -> Response:
    kind = _kind(req)
    entity = _entity(req.query.get("acted_for"))
    _require_decision(deps, req, entity)
    head = deps.heads.get(entity, kind)
    if head is None:
        raise ApiError(404, "no_policy", f"no {kind} policy has been set for this Entity")
    text = deps.specs.get(kind, head["sha256"])
    if text is None:
        raise ApiError(500, "spec_unavailable", "the policy is recorded but its spec cannot be read")
    policy = pa.parse_canonical(text)
    return Response(200, {"policy_kind": kind, "acted_for": entity, "etag": head["sha256"],
                          "event_id": head["event_id"], "policy": policy.to_spec()}, _etag_header(head["sha256"]))


def _hashed(registry, policy):
    """No list keeps an address that can be read. One that can never be blocked is refused here, while it still can."""
    if registry is None:
        raise ApiError(503, "registry_unavailable", "this deployment has no key for its address lists")
    blocked = [*policy.block, *(e["value"] for e in policy.entry_dicts() if e["action"] == "block")]
    never = [v for v in blocked if not v.startswith("@") and not pa.HASHED.fullmatch(v) and registry.in_good_standing(v)]
    if never:
        raise ApiError(409, "in_good_standing", f"{len(never)} of the blocked addresses belong to a TrustedSender in good standing, whose mail is never "
                       "blocked. To end that, a person of the Host's suspends the registration")
    return pa.hashed(policy, registry.list_value)


def put_policy(req: Request, deps: Deps) -> Response:
    kind = _kind(req)
    body = req.body
    if body is None or set(body) != _BODY_KEYS:
        raise ApiError(400, "invalid_request", "the body must be an object with exactly: acted_for, policy")
    entity = _entity(body["acted_for"])
    key = req.headers.get("idempotency-key", "")
    if not _KEY.match(key):
        raise ApiError(400, "invalid_idempotency_key", "send Idempotency-Key: 1 to 200 printable ASCII characters")
    _require_decision(deps, req, entity)                                   # before anything is revealed
    if kind == "addresses" and req.principal.actor_type == "agent":
        raise ApiError(403, "request_needed", "an agent asks to allow or block an address with POST /trusted-sender/action")

    try:
        policy = pa.policy_from_spec(kind, body["policy"])
    except pa.PolicyError as exc:
        raise ApiError(400, "invalid_policy", str(exc)[:300])
    if kind == "addresses":
        policy = _hashed(deps.registry, policy)
    sha = pa.digest(policy)
    head = deps.heads.get(entity, kind)

    if_match, if_none_match = req.headers.get("if-match"), req.headers.get("if-none-match")
    if if_match is None and if_none_match is None:
        raise ApiError(428, "precondition_required", "send If-Match with the current ETag, or If-None-Match: * for the first policy",
                       _etag_header(head["sha256"]) if head else {})
    if if_none_match is not None:
        if _etag_value(if_none_match) != "*":
            raise ApiError(400, "invalid_etag", "only If-None-Match: * is supported")
        if head is not None and head["sha256"] != sha:
            raise ApiError(412, "precondition_failed", "a policy already exists; read it and send If-Match", _etag_header(head["sha256"]))
    else:
        want = _etag_value(if_match)
        if head is None or (want != "*" and want != head["sha256"] and head["sha256"] != sha):
            raise ApiError(412, "precondition_failed", "the policy changed since you read it" if head else "there is no policy to replace",
                           _etag_header(head["sha256"]) if head else {})

    if head is not None and head["sha256"] == sha:
        return Response(200, {"status": "unchanged", "policy_kind": kind, "etag": sha, "event_id": head["event_id"]}, _etag_header(sha))

    previous = None
    if head is not None:
        text = deps.specs.get(kind, head["sha256"])
        previous = pa.parse_canonical(text) if text else None
        if previous and kind == "addresses":
            previous = pa.hashed(previous, deps.registry.list_value)
    deps.specs.put(policy)                                                 # the spec exists before the log refers to it
    evidence = pa.changed_evidence(policy, previous_sha256=head["sha256"] if head else None,
                                   spec_uri=deps.specs.uri(kind, sha), previous=previous)
    event = {"type": pa.CHANGED, "idempotency_key": key, "actor_type": req.principal.actor_type,
             "actor": req.principal.entity_id, "acted_for": entity, "evidence": evidence}
    if req.principal.actor_type == "agent":
        event.update(agent_protocol="oauth2-private-key-jwt", agent_id=req.principal.entity_id)
    receipt = deps.service.process_event(event, principal=req.principal)
    deps.heads.advance(entity, kind, receipt["event_id"], sha)             # also on a retry: that is how a crash heals
    return Response(202, {"status": receipt["status"], "policy_kind": kind, "etag": sha, "event_id": receipt["event_id"],
                          "applied": False},
                    {**_etag_header(sha), "Location": f"/trusted-sender/policy/{kind}?acted_for={entity}"})


OPERATIONS = [
    Operation("getMailPolicy", "GET", "/trusted-sender/policy/{kind}", "policy:read", get_policy),
    Operation("putMailPolicy", "PUT", "/trusted-sender/policy/{kind}", "policy:write", put_policy),
]
