"""messages: what became of the mail sent from a TrustedSender's address, for that TrustedSender and for the Host.

The list begins with the messages classified since this exists. The classify step puts a message in somebody's list if its From address is
confirmed by that TrustedSender and linked to no other (registry.shown_to): an address that somebody only claims, or shares with others, such
as a mailing service's, shows nothing to anybody.

    waiting    nothing was decided yet
    received   it was let in
    held       not-confirmed: we could not confirm that it came from them | under-complaint: a complaint about it is being looked at
    released   it was held, and then let in
    closed     it was not accepted

It says no more than that: no list, no rule, no word that was looked for, nobody who complained, and not that only the owner reads it. A message
in the list was sent in their name, which does not mean that they sent it."""
import uuid

import message_state as ms
import trusted_sender_service as tss

MAX = 100
STATUS = {ms.UNDECIDED: "waiting", "allow": "received", "restrict": "received", ms.HOLD: "held", ms.RELEASED: "released", ms.BLOCK: "closed"}


class Refused(Exception):
    def __init__(self, status: int, code: str, message: str):
        super().__init__(code)
        self.status, self.code, self.message = status, code, message


class Messages:
    def __init__(self, service, events, states, owner: str, directory=None):
        """events: the event store. states: a message_state.MessageStates. directory: a registry.Directory."""
        self._svc, self._events, self._states, self._owner, self._directory = service, events, states, owner, directory

    def _whose(self, principal, entity, trusted_sender):
        if "view-activity" not in self._svc.held_decisions(principal, entity):
            raise Refused(403, "forbidden", "no role held for this Entity allows this")
        if entity != self._owner:
            if trusted_sender is not None:
                raise Refused(403, "forbidden", "only the owner's side names a TrustedSender")
            return entity
        if trusted_sender is None:
            raise Refused(400, "invalid_request", "say which trusted_sender")
        if self._directory is None:
            raise Refused(503, "registry_unavailable", "this deployment cannot look up TrustedSenders")
        try:
            return self._directory.entity_of(trusted_sender)
        except KeyError:
            raise Refused(404, "unknown_trusted_sender", "no such trusted-sender-id") from None

    def _shown(self, received_id) -> dict:
        status = STATUS.get(self._states.now(received_id), "waiting")          # a decision that this code does not know is not explained
        out = {"messageEventId": received_id, "receivedAt": tss._iso(uuid.UUID(received_id).int >> 80), "status": status}
        if status == "held":
            out["reason"] = "under-complaint" if self._states.complaint(received_id) else "not-confirmed"
        received = self._events.get(received_id)
        name = received["evidence"].get("rfcMessageId") if received else None
        return {**out, **({"messageId": name[:998]} if isinstance(name, str) else {})}

    def read(self, principal, entity: str, trusted_sender: str | None = None, before: str | None = None, limit: int = 50) -> dict:
        whose, limit = self._whose(principal, entity, trusted_sender), max(1, min(limit, MAX))
        found = self._states.mail_of(whose, before, limit + 1)
        return {"items": [self._shown(i) for i in found[:limit]], **({"next": found[limit - 1]} if len(found) > limit else {})}

    def one(self, principal, entity: str, received_id: str, trusted_sender: str | None = None) -> dict:
        whose = self._whose(principal, entity, trusted_sender)
        if not self._states.is_mail_of(whose, received_id):
            raise Refused(404, "unknown_message", "no such message among those sent from your confirmed addresses")
        return self._shown(received_id)
