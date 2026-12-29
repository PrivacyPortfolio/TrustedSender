"""carry_out: do what an accepted request asked for. The request desk calls it, and reports `done` only after it returns.

A carrier has
  needs                  the decision (representation.decisions) that whoever carries the action out must hold for the owner
  check(params)          raises NotDone if this can never be carried out, before anything is recorded
  run(action, params, request_id, principal) -> the event-id of the change, or None if it was so already

run() can be called again for the same request: after a crash it finishes what was begun and does not do it twice.
"""
import time

import policy_adapter as pa

TRIES = 5
WAIT = 0.02            # seconds before the second try, and that much longer before each one after it


class NotDone(Exception):
    def __init__(self, status: int, code: str, message: str):
        super().__init__(code)
        self.status, self.code, self.message = status, code, message


class AddressLists:
    """AllowAddress and BlockAddress: an entry in the owner's current `addresses` policy, which is what the classifier reads.

    An address is on one list only, so blocking an allowed address moves it. The entry says which request put it there and who
    decided. A message from the address is still received, kept and logged; what changes is how the next one is classified."""
    ACTIONS = {"AllowAddress": "allow", "BlockAddress": "block"}
    needs = "change-mail-policy"

    def __init__(self, service, heads, specs, owner: str, registry=None, sleep=time.sleep):
        self._sleep = sleep
        self._svc, self._heads, self._specs, self._owner, self._registry = service, heads, specs, owner, registry

    def check(self, params: dict) -> None:
        if params.get("permissions"):
            raise NotDone(400, "not_supported", "an address is allowed or blocked as a whole; 'permissions' cannot be carried out yet")
        self._address(params)

    @staticmethod
    def _address(params):
        try:
            value = pa.AddressPolicy(block=[params["address"]]).block[0]
        except pa.PolicyError:
            value = "@"
        if value.startswith("@"):                                     # one request never decides about a whole domain
            raise NotDone(400, "invalid_request", "address must be one email address")
        return value

    def _current(self):
        head = self._heads.get(self._owner, "addresses")
        if not head:
            return None, None
        text = self._specs.get("addresses", head["sha256"])
        policy = pa.parse_canonical(text) if text else None
        if policy is None or pa.digest(policy) != head["sha256"]:     # changing what cannot be read would empty the lists
            raise NotDone(503, "policy_unreadable", "the current address lists cannot be read, so they were not changed")
        return head, policy

    def run(self, action: str, params: dict, request_id: str, principal):
        address, want = self._address(params), self.ACTIONS[action]
        for attempt in range(1, TRIES + 1):
            head, old = self._current()
            was = _where(old, address)
            if was == [(want, None)]:
                return None
            new = _with(old, address, {"action": want, "value": address, "reason": f"request {request_id}", "addedBy": principal.entity_id})
            sha = self._specs.put(new)                                # the spec exists before the log refers to it
            evidence = pa.changed_evidence(new, previous_sha256=head["sha256"] if head else None,
                                           spec_uri=self._specs.uri("addresses", sha), previous=old)
            if self._registry:
                who = self._registry.resolve_or_create(address)
                evidence["identifierChanges"] = [{"identifier": who, "list": name, "change": "removed"} for name, _ in was if name != want] + [
                    {"identifier": who, "list": want, "change": "added"}]
            before = head["event_id"] if head else None
            agent = {"agent_protocol": "oauth2-private-key-jwt", "agent_id": principal.entity_id} if principal.actor_type == "agent" else {}
            logged = self._svc.process_event({**agent,
                "type": pa.CHANGED, "idempotency_key": f"request:{request_id}:after:{before or 'none'}:{attempt}", "actor_type": principal.actor_type,
                "actor": principal.entity_id, "acted_for": self._owner, "evidence": evidence}, principal=principal)
            if self._heads.replace(self._owner, "addresses", logged["event_id"], sha, was=before):
                return logged["event_id"]
            # Somebody else changed the lists in between: begin again from what is there now, so that neither change is lost.
            # Or their clock is ahead of ours, and our change looks older than theirs: waiting puts that right.
            self._sleep(WAIT * attempt)
        raise NotDone(503, "busy", "the address lists kept changing; the request is accepted but not carried out, so send 'done' to try again")


def _where(policy, address):
    """[(list, expiry)] for every place the address itself is in. A rule for its domain is not one of them."""
    if policy is None:
        return []
    found = [(name, None) for name in ("allow", "hold", "block") if address in getattr(policy, name)]
    return found + [(e["action"], e.get("expiresAt")) for e in policy.entry_dicts() if e["value"] == address]


def _with(policy, address, entry):
    spec = policy.to_spec() if policy else {}
    lists = {name: [v for v in spec.get(name, []) if v != address] for name in ("allow", "hold", "block")}
    try:
        return pa.policy_from_spec("addresses", {**lists, "entries": [e for e in spec.get("entries", []) if e["value"] != address] + [entry]})
    except pa.PolicyError as exc:
        raise NotDone(409, "list_full", str(exc)[:200]) from None
