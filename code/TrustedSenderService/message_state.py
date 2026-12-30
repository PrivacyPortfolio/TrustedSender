"""message_state: what was decided about a received message, and what holds now.

The event log has every decision. It cannot be asked for the latest one about a message, so each is noted here too, in the order it
was made: MSG#<EmailReceived event-id> -> DECISION#000001, ... and RELEASED. Rows are added, never changed. They hold event-ids and
the decision, and a keyed hash of the sender's address (registry.sender_key), nothing else about the message.

SENDER#<that hash> -> HOLD#<request>, ENDED#<request>, CLOSED#<request>: a phishing complaint (complaints.py) holds all mail from the address.
If it ends, the decisions count again as they were made. If it is done, the address is closed: block for every message, and nothing here opens it.

now() is one of
  allow | hold | block | restrict     the latest decision; hold also while a phishing complaint about the
                                      sender's address waits, and block after it is done
  released                            the latest decision is hold, and the message was let through. That outlives a new decision to hold it,
                                      but not one to block it.
  undecided                           nothing was decided yet

Only `allow` and `released` are open to an agent. Whatever delivers a message or shows it to an agent has to ask for_agents() first."""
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

    def decided(self, received_id: str, number: int, event_id: str, action: str, rules: str, sender: str | None = None) -> None:
        """Safe to repeat. sender: the hash of the From address, "" if the message has no usable one, None if it was not looked at."""
        row = {"event_id": event_id, "action": action, "rules": rules, **({} if sender is None else {"sender": sender})}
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
        if self.closed(last.get("sender")):
            return BLOCK
        state = RELEASED if last["action"] == HOLD and self._items.get(f"MSG#{received_id}", "RELEASED") else last["action"]
        return HOLD if state in OPEN and self.complaint(received_id) else state

    def complaint(self, received_id: str):
        """The request-id of a phishing complaint that holds mail from this message's sender, or None."""
        sender = (self.latest(received_id) or {}).get("sender")
        if not sender:                                                 # messages without a usable From have nothing in common
            return None
        ended = {row["request"] for row in self._items.query(f"SENDER#{sender}", "ENDED#")}
        return next((row["request"] for row in self._items.query(f"SENDER#{sender}", "HOLD#") if row["request"] not in ended), None)

    def closed(self, sender: str | None):
        """The request-id of the complaint that closed this address, or None. sender: the hash of the address."""
        rows = self._items.query(f"SENDER#{sender}", "CLOSED#") if sender else []
        return rows[0]["request"] if rows else None

    def close_sender(self, sender: str, request_id: str) -> None:
        self._items.put((f"SENDER#{sender}", f"CLOSED#{request_id}", {"request": request_id}))

    def hold_sender(self, sender: str, request_id: str) -> None:
        self._items.put((f"SENDER#{sender}", f"HOLD#{request_id}", {"request": request_id}))

    def end_hold(self, sender: str, request_id: str) -> None:
        """Ends what one complaint holds. What another one holds as well stays held."""
        self._items.put((f"SENDER#{sender}", f"ENDED#{request_id}", {"request": request_id}))

    def for_agents(self, received_id: str) -> bool:
        return self.now(received_id) in OPEN            # an action this code does not know is not for agents
