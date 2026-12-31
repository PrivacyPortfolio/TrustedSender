"""messages: what became of the mail sent from a TrustedSender's address, for that TrustedSender and for the Host.

The list begins with the messages classified since this exists. The classify step puts a message in somebody's list if its From address is
confirmed by that TrustedSender and linked to no other (registry.shown_to): an address that somebody only claims, or shares with others, such
as a mailing service's, shows nothing to anybody.

    waiting    nothing was decided yet
    received   it was let in
    held       not-confirmed: we could not confirm that it came from them | under-complaint: a complaint about it is being looked at
               | needs-a-look: somebody at the Host has to look at it
    released   it was held, and then let in
    closed     it was not accepted

It says no more than that: no list, no rule, no word that was looked for, nobody who complained, and not that only the owner reads it. needs-a-look
says neither that the virus check failed nor that the message could not be read, and they cannot let such a message in. A message
in the list was sent in their name, which does not mean that they sent it.

While a message is held, a person can look at a safe copy of it (copy, safe_copy.py): whoever holds release-message, for a TrustedSender the
contact in person, for the Host the owner. Never an agent: what an agent may read of a message is for message_reader.py. Each look is logged,
and if it cannot be logged nothing is shown.

"That was us": the contact in person, signed in, says so by asking for ReleaseMessage, and it is released at once (may_confirm, request_desk.py).
Their sign-in proves more than the check that the message failed. It is not enough while the registration is suspended, or for three days
after a lost sign-in was given again through the mailbox: then, and for an agent, the Host decides."""
import uuid

import message_state as ms
import safe_copy
import stored_mail
import trusted_sender_service as tss

MAX = 100
MAX_COPY = 10 * 1024 * 1024                                           # what is read for a copy: this has to fit into the API's memory
STATUS = {ms.UNDECIDED: "waiting", "allow": "received", "restrict": "received", ms.HOLD: "held", ms.RELEASED: "released", ms.BLOCK: "closed"}


class Refused(Exception):
    def __init__(self, status: int, code: str, message: str):
        super().__init__(code)
        self.status, self.code, self.message = status, code, message


class Messages:
    def __init__(self, service, events, states, owner: str, directory=None, *, s3=None, clients=None, system: str | None = None, clock_ms=None, held=None):
        """events: the event store. states: a message_state.MessageStates. directory: a registry.Directory. s3, system and clock_ms: for a copy.
        clients: an oauth_clients.ClientStore, to know a sign-in that was just given again.
        held: a held_mail.HeldMail, for the Host's own messages that wait."""
        self._held = held
        self._svc, self._events, self._states, self._owner, self._directory = service, events, states, owner, directory
        self._s3, self._clients, self._system, self._clock = s3, clients, tss.Principal(system, "system") if system else None, clock_ms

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
            out["reason"] = "under-complaint" if self._states.complaint(received_id) else "needs-a-look" if self._states.looks(received_id) else "not-confirmed"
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

    # ------------------------------------------------------------------ a safe copy
    def copy(self, principal, entity: str, received_id: str, trusted_sender: str | None = None) -> dict:
        if entity == self._owner and trusted_sender is None and self._held and self._held.row(received_id):
            return self._going_out(principal, received_id)
        shown = self.one(principal, entity, received_id, trusted_sender)
        if principal.actor_type != "human":
            raise Refused(403, "a_person_looks", "only a person can look at a held message")
        if "release-message" not in self._svc.held_decisions(principal, entity):
            raise Refused(403, "forbidden", "no role held for this Entity allows this")
        if shown["status"] != "held":
            raise Refused(409, "not_held", "there is a copy only while a message is held")
        if self._s3 is None or self._system is None:
            raise Refused(503, "copy_unavailable", "this deployment cannot show a message")
        try:
            made = safe_copy.make(stored_mail.fetch(self._s3, self._events.get(received_id)["evidence"], MAX_COPY))
        except stored_mail.TooLarge:
            raise Refused(409, "too_large", "this message is too large to show") from None
        except (stored_mail.Unavailable, stored_mail.Changed, safe_copy.Unreadable):
            raise Refused(503, "copy_unavailable", "this message cannot be shown") from None
        host = entity == self._owner
        self._svc.process_event({
            "type": "RecordAccessed", "idempotency_key": f"copy-read:{principal.entity_id}:{received_id}:{self._clock()}", "actor_type": "system",
            "actor": self._system.entity_id, "acted_for": self._directory.entity_of(trusted_sender) if host else entity, "subject": principal.entity_id,
            "evidence": {"recordKind": "message", "recordEventId": received_id, "access": "body", "readerType": "human", "readerSide": "host" if host else "self"}},
            principal=self._system)
        return {"messageEventId": received_id, **made}

    def _going_out(self, principal, event_id: str) -> dict:
        """A message of the Host's own that waits because of a stop word, for the person who decides about it."""
        if principal.actor_type != "human":
            raise Refused(403, "a_person_looks", "only a person can look at a held message")
        if "release-message" not in self._svc.held_decisions(principal, self._owner):
            raise Refused(403, "forbidden", "no role held for this Entity allows this")
        if self._held.state(event_id) != "waiting":
            raise Refused(409, "not_held", "there is a copy only while a message is held")
        words = self._held.words(event_id)
        self._svc.process_event({
            "type": "RecordAccessed", "idempotency_key": f"copy-read:{principal.entity_id}:{event_id}:{self._clock()}", "actor_type": "system",
            "actor": self._system.entity_id, "acted_for": self._owner, "subject": principal.entity_id,
            "evidence": {"recordKind": "message", "recordEventId": event_id, "access": "body", "readerType": "human", "readerSide": "host"}}, principal=self._system)
        return {"messageEventId": event_id, **words}

    # ------------------------------------------------------------------ "that was us"
    def check_release(self, entity: str, received_id: str) -> None:
        """What a TrustedSender's side may ask to have released. It learns no more than the list says."""
        if not self._states.is_mail_of(entity, received_id):
            raise Refused(404, "unknown_message", "no such message among those sent from your confirmed addresses")
        if self._states.now(received_id) not in (ms.HOLD, ms.RELEASED):
            raise Refused(409, "not_held", "this message is not held")
        if self._states.now(received_id) == ms.HOLD and self._states.looks(received_id):
            raise Refused(409, "needs_a_look", "somebody has to look at this message first")

    def may_confirm(self, principal, entity: str) -> bool:
        """Whether this caller's word is enough to let a message of this TrustedSender's through."""
        if principal.actor_type != "human" or principal.entity_id != entity or self._directory is None or self._clients is None:
            return False
        client = self._clients.get(entity)
        return (client is not None and self._clock() >= client.held_until_ms() and self._directory.standing_of(entity) == "accepted"
                and "release-message" in self._svc.held_decisions(principal, entity))
