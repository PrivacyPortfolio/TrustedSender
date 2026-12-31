"""carry_out: do what an accepted request asked for. The request desk calls it, and reports `done` only after it returns.

A carrier has
  needs                  the decision (representation.decisions) that whoever carries the action out must hold for the owner
  check(action, params)  raises NotDone if this can never be carried out, before anything is recorded
  run(action, params, request_id, principal) -> the event-id of the change, or None if it was so already

run() can be called again for the same request: after a crash it finishes what was begun and does not do it twice.
"""
import time

import held_mail
import message_state
import policy_adapter as pa

TRIES = 5
WAIT = 0.02            # seconds before the second try, and that much longer before each one after it


class NotDone(Exception):
    def __init__(self, status: int, code: str, message: str):
        super().__init__(code)
        self.status, self.code, self.message = status, code, message


class AddressLists:
    """AllowAddress and BlockAddress: an entry in the owner's current `addresses` policy, which is what the classifier reads.

    The lists hold keyed hashes (registry.list_value). An address is on one list only, so blocking an allowed address moves it. The entry says which request put it there and who
    decided. A message from the address is still received, kept and logged; what changes is how the next one is classified."""
    ACTIONS = {"AllowAddress": "allow", "BlockAddress": "block"}
    needs = "change-mail-policy"

    def __init__(self, service, heads, specs, owner: str, registry=None, sleep=time.sleep):
        self._sleep = sleep
        self._svc, self._heads, self._specs, self._owner, self._registry = service, heads, specs, owner, registry

    def check(self, action: str, params: dict) -> None:
        if params.get("permissions"):
            raise NotDone(400, "not_supported", "an address is allowed or blocked as a whole; 'permissions' cannot be carried out yet")
        address = self._address(params)
        if self._registry is None:
            raise NotDone(503, "registry_unavailable", "this deployment has no key for its address lists")
        if action == "BlockAddress" and self._registry.in_good_standing(address):
            raise NotDone(409, "in_good_standing", "this address belongs to a TrustedSender in good standing, whose mail is never blocked. "
                          "To end that, a person of the Host's suspends the registration")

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
        return head, pa.hashed(policy, self._registry.list_value)     # a list from before the hashes is put right with the first change

    def run(self, action: str, params: dict, request_id: str, principal):
        self.check(action, params)                                    # they may have come into good standing while it waited
        plain, want = self._address(params), self.ACTIONS[action]
        address = self._registry.list_value(plain)
        for attempt in range(1, TRIES + 1):
            head, old = self._current()
            was = _where(old, address)
            if was == [(want, None)]:
                return None
            new = _with(old, address, {"action": want, "value": address, "reason": f"request {request_id}", "addedBy": principal.entity_id})
            sha = self._specs.put(new)                                # the spec exists before the log refers to it
            evidence = pa.changed_evidence(new, previous_sha256=head["sha256"] if head else None,
                                           spec_uri=self._specs.uri("addresses", sha), previous=old)
            who = self._registry.find(plain)                          # None: nobody has an id for it, and this makes none
            if who:
                evidence["identifierChanges"] = [{"identifier": who, "list": name, "change": "removed"} for name, _ in was if name != want] + [
                    {"identifier": who, "list": want, "change": "added"}]
            before = head["event_id"] if head else None
            logged = self._svc.process_event({
                "type": pa.CHANGED, "idempotency_key": f"request:{request_id}:after:{before or 'none'}:{attempt}", **_signed(principal), "acted_for": self._owner, "evidence": evidence}, principal=principal)
            if self._heads.replace(self._owner, "addresses", logged["event_id"], sha, was=before):
                return logged["event_id"]
            # Somebody else changed the lists in between: begin again from what is there now, so that neither change is lost.
            # Or their clock is ahead of ours, and our change looks older than theirs: waiting puts that right.
            self._sleep(WAIT * attempt)
        raise NotDone(503, "busy", "the address lists kept changing; the request is accepted but not carried out, so send 'done' to try again")


class Releases:
    """ReleaseMessage: let one held message through. The decision to hold it stays in the log, and MessageReleased points at it.

    It covers that message only: the next one from the same sender is judged by the lists, as before. It does not deliver anything.
    A message that only the owner may read (ownerOnly) stays closed to agents after it. Only a message that is held can be released. For a blocked one, allow the address and have the message classified again."""
    ACTIONS = ("ReleaseMessage",)
    needs = "release-message"
    CONFIRMED = "confirmed-by-sender"

    def __init__(self, service, events, states, owner: str, system: str, held=None):
        """events: the event store, to read the EmailReceived. states: a message_state.MessageStates. held: a held_mail.HeldMail, for messages that were to
        go out: only a person of the Host's lets one of those go (maintainer), and it is sent by whatever calls held.deliver."""
        self._held = held
        self._svc, self._events, self._states, self._ours = service, events, states, (owner, system)
        self._owner = owner

    def check(self, action: str, params: dict) -> None:
        if self.person_only(params):
            self._still_waits(params["event_id"])
        else:
            self._releasable(params["event_id"])

    def person_only(self, params: dict) -> bool:
        """Whether no agent may decide this, whatever its role."""
        return self._held is not None and self._held.row(params["event_id"]) is not None

    def _still_waits(self, event_id):
        state = self._held.state(event_id)
        if state == held_mail.DROPPED:
            raise NotDone(409, "dropped", "this message was dropped, or waited too long, and its copy is gone")
        return state == held_mail.WAITING

    def _let_go(self, event_id, request_id, principal):
        if principal.actor_type != "human" or self.needs not in self._svc.held_decisions(principal, self._owner):
            raise NotDone(403, "person_needed", "only a person of the Host's lets an outgoing message go")
        if not self._still_waits(event_id):
            return None
        released = self._svc.process_event({
            "type": "MessageReleased", "idempotency_key": f"let-go:{event_id}", **_signed(principal), "acted_for": self._owner,
            "evidence": {"withheldEventId": event_id, "requestEventId": request_id}}, principal=principal)["event_id"]
        if self._held.end(event_id, held_mail.RELEASED, released) != held_mail.RELEASED:
            raise NotDone(409, "dropped", "somebody dropped this message at the same moment")
        return released

    def _releasable(self, received_id):
        """(the EmailReceived, the decision to override), or None if the message is through already."""
        received = self._events.get(received_id)
        if not received or received["type"] != "EmailReceived" or received["acted_for"] not in self._ours:
            raise NotDone(404, "unknown_message", "event_id must be the EmailReceived event of a message that was sent here")
        if self._states.through(received_id):
            return None
        now = self._states.now(received_id)
        if now == message_state.UNDECIDED:
            raise NotDone(409, "undecided", "nothing was decided about this message yet; have it classified first")
        if now != message_state.HOLD:
            raise NotDone(409, "not_held", f"only a held message can be released, and the decision about this one is '{now}'")
        if self._states.complaint(received_id):
            raise NotDone(409, "under_complaint", "a phishing complaint holds mail from this sender; answer the complaint first")
        if received["evidence"].get("virusVerdict") == "FAIL":
            raise NotDone(409, "virus_found", "the virus check failed for this message, so it cannot be released")
        return received, self._states.latest(received_id)

    def run(self, action: str, params: dict, request_id: str, principal):
        received_id = params["event_id"]
        if self.person_only(params):
            return self._let_go(received_id, request_id, principal)
        found = self._releasable(received_id)
        if found is None:
            return None
        received, held = found
        # a TrustedSender in person said that it was theirs (messages.py). They decide that for themselves, so it is in their activity
        theirs = self.needs not in self._svc.held_decisions(principal, self._owner)
        if theirs and not (principal.actor_type == "human" and self._states.is_mail_of(principal.entity_id, received_id)):
            raise NotDone(403, "forbidden", "no role held for this Entity allows this")
        if theirs and self._states.looks(received_id):                  # who sent it is not what is in doubt (messages.check_release says so before)
            raise NotDone(409, "needs_a_look", "somebody has to look at this message first")
        event_id = self._svc.process_event({
            "type": "MessageReleased", "idempotency_key": f"request:{request_id}:release:{held['event_id']}", **_signed(principal),
            "acted_for": principal.entity_id if theirs else self._owner,
            "evidence": {"emailReceivedEventId": received_id, "classifiedEventId": held["event_id"], "requestEventId": request_id, **({"reasonCode": self.CONFIRMED} if theirs else {})},
            **{k: received[k] for k in ("workflow", "program") if k in received}}, principal=principal)["event_id"]
        self._states.released(received_id, event_id)
        return event_id


def _signed(principal) -> dict:
    """Who did it, as an event says it."""
    agent = {"agent_protocol": "oauth2-private-key-jwt", "agent_id": principal.entity_id} if principal.actor_type == "agent" else {}
    return {"actor_type": principal.actor_type, "actor": principal.entity_id, **agent}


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
