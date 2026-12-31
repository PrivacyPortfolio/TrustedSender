"""message_state: what was decided about a received message, and what holds now.

The event log has every decision. It cannot be asked for the latest one about a message, so each is noted here too, in the order it
was made: MSG#<EmailReceived event-id> -> DECISION#000001, ... and RELEASED. Rows are added, never changed. They hold event-ids and
the decision, and a keyed hash of the sender's address (registry.sender_key), nothing else about the message.

A phishing complaint (complaints.py) puts HOLD#<request>, then ENDED#<request> or CLOSED#<request>, with the message and also with
SENDER#<that hash>, so that it counts for all mail from the address. If it ends, the decisions count again as they were made. Closed is
block. A person can open the address again (address_list.py), not the message. For a TrustedSender in good standing it is put with the message alone: their address is never held or closed.

MAIL#<entity> -> the EmailReceived event-ids of the messages sent from a TrustedSender's address, for messages.py. NOTICE -> an entity, if something was held
that it has to hear of (notices.py). LOOK -> the messages of theirs that the Host has to look at (host_notice.py).

now() is one of
  allow | hold | block | restrict     the latest decision; hold also while a phishing complaint that counts for
                                      the message waits, and block after it is done
  released                            the latest decision is hold, and the message was let through. That outlives a new decision to hold it,
                                      but not one to block it.
  undecided                           nothing was decided yet

Only `allow` and `released` are open to an agent, and not if the decision says ownerOnly: a stop word was found, or not all of the message could be
read. That is kept with the decision to hold, so a release does not open it. now() says `released` all the same, because whoever sent the message is told
that word and must not learn of the other. look: it is held for something that only the Host's side can judge (classify_step.LOOK). Whatever delivers a message or shows it to an agent has to ask for_agents() first."""
from registry import Exists

HOLD, BLOCK, RELEASED, UNDECIDED = "hold", "block", "released", "undecided"
OPEN = ("allow", RELEASED)


class MessageStates:
    def __init__(self, items):
        """items: a registry.MemoryItems or DynamoItems."""
        self._items = items

    def _decisions(self, received_id):
        return self._items.query(f"MSG#{received_id}", "DECISION#")

    def round(self, received_id: str, rules: str) -> int:
        """Which decision this will be if it is made with these rules: the latest one again if they are the same, else the next."""
        rows = self._decisions(received_id)
        return len(rows) if rows and rows[-1]["rules"] == rules else len(rows) + 1

    def decided(self, received_id: str, number: int, event_id: str, action: str, rules: str, sender: str | None = None,
                standing: bool = False, owner_only: bool = False, look: bool = False) -> None:
        """Safe to repeat. sender: the hash of the From address, "" if the message has no usable one, None if it was not looked at.
        standing: the address was that of a TrustedSender in good standing."""
        row = {"event_id": event_id, "action": action, "rules": rules, **({"ownerOnly": True} if owner_only else {}), **({"look": True} if look else {}), **({} if sender is None else {"sender": sender, "standing": standing})}
        try:
            self._items.put((f"MSG#{received_id}", f"DECISION#{number:06d}", row), new=True)
        except Exists:
            pass

    def released(self, received_id: str, event_id: str) -> None:
        try:
            self._items.put((f"MSG#{received_id}", "RELEASED", {"event_id": event_id}), new=True)
        except Exists:
            pass

    def latest(self, received_id: str):
        """The latest decision, {event_id, action, rules}, or None."""
        rows = self._decisions(received_id)
        return rows[-1] if rows else None

    def now(self, received_id: str) -> str:
        last = self.latest(received_id)
        if last is None:
            return UNDECIDED
        places = self._places(received_id, last)
        if any(self._closed(place) for place in places):
            return BLOCK
        state = RELEASED if last["action"] == HOLD and self._items.get(f"MSG#{received_id}", "RELEASED") else last["action"]
        return HOLD if state in OPEN and any(self._held(place) for place in places) else state

    # ------------------------------------------------------------------ whose mail it is
    def belongs(self, received_id: str, entity: str) -> None:
        """It was sent from an address of this TrustedSender's. Safe to repeat."""
        self._items.put((f"MAIL#{entity}", received_id, {}))

    def notice(self, entity: str, decision_id: str) -> None:
        """There is something to tell this TrustedSender: notices.py. decision_id: the MessageClassified that held a message of theirs."""
        row = self._items.get("NOTICE", entity)
        if not row or row["decision"] < decision_id:                   # an event-id begins with its time: an older one is no news
            self._items.put(("NOTICE", entity, {"decision": decision_id}))

    def look_at(self, received_id: str) -> None:
        """A message from a TrustedSender that a person of the Host's has to look at: host_notice.py."""
        self._items.put(("LOOK", received_id, {}))

    def to_look_at(self) -> list[str]:
        """Every one there ever was: ask looks() and now() about each."""
        return [row["sk"] for row in self._items.query("LOOK", "0")]

    def mail_of(self, entity: str, before: str | None, limit: int) -> list[str]:
        """Newest first: an event-id begins with its time."""
        return [row["sk"] for row in self._items.latest(f"MAIL#{entity}", before, limit)]

    def is_mail_of(self, entity: str, received_id: str) -> bool:
        return self._items.get(f"MAIL#{entity}", received_id) is not None

    # ------------------------------------------------------------------ phishing complaints
    @staticmethod
    def _places(received_id, last) -> list:
        """Where a complaint that counts for this message is kept: with the message, and with its sender's address unless that is the address
        of a TrustedSender in good standing. Messages without a usable From have nothing in common."""
        return [f"MSG#{received_id}"] + ([f"SENDER#{last['sender']}"] if last.get("sender") and not last.get("standing") else [])

    def _held(self, place):
        ended = {row["request"] for row in self._items.query(place, "ENDED#")}
        return next((row["request"] for row in self._items.query(place, "HOLD#") if row["request"] not in ended), None)

    def _closed(self, place):
        reopened = {row["request"] for row in self._items.query(place, "REOPENED#")}
        return next((row["request"] for row in self._items.query(place, "CLOSED#") if row["request"] not in reopened), None)

    def reopen(self, sender: str, request_id: str) -> None:
        """The address, and not the message that the complaint was about."""
        self._items.put(*((f"SENDER#{sender}", f"{mark}#{request_id}", {"request": request_id}) for mark in ("ENDED", "REOPENED")))

    def complaint(self, received_id: str):
        """The request-id of a phishing complaint that holds this message, or None."""
        last = self.latest(received_id)
        return next(filter(None, map(self._held, self._places(received_id, last))), None) if last else None

    def closed(self, sender: str):
        """The request-id of the complaint that closed this address, or None. sender: the hash of the address."""
        return self._closed(f"SENDER#{sender}") if sender else None

    def _write(self, marks: dict, request_id: str) -> None:
        self._items.put(*((place, f"{mark}#{request_id}", {"request": request_id}) for place, mark in marks.items()))

    def hold(self, received_id: str, request_id: str) -> None:
        self._write(dict.fromkeys(self._places(received_id, self.latest(received_id)), "HOLD"), request_id)

    def end_hold(self, received_id: str, request_id: str) -> None:
        """Ends what one complaint holds, wherever it was put. What another one holds as well stays held."""
        self._write(self._everywhere(received_id, "ENDED"), request_id)

    def close(self, received_id: str, request_id: str) -> None:
        """If the address came into good standing after the complaint, the hold on it ends and only the message is closed."""
        self._write({**self._everywhere(received_id, "ENDED"), **dict.fromkeys(self._places(received_id, self.latest(received_id)), "CLOSED")}, request_id)

    def _everywhere(self, received_id, mark) -> dict:
        sender = self.latest(received_id).get("sender")
        return {f"MSG#{received_id}": mark, **({f"SENDER#{sender}": mark} if sender else {})}

    def for_agents(self, received_id: str) -> bool:
        return self.through(received_id) and not self.latest(received_id).get("ownerOnly")            # an action this code does not know is not for agents

    def through(self, received_id: str) -> bool:
        """It was let in. That says nothing about agents."""
        return self.now(received_id) in OPEN

    def looks(self, received_id: str) -> bool:
        return bool((self.latest(received_id) or {}).get("look"))
