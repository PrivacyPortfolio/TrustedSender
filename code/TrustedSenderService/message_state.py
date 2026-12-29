"""message_state: what was decided about a received message, and what holds now.

The event log has every decision. It cannot be asked for the latest one about a message, so each is noted here too, in the order it
was made: MSG#<EmailReceived event-id> -> DECISION#000001, ... and RELEASED. Rows are added, never changed. They hold event-ids and
the decision, nothing about the message.

now() is one of
  allow | hold | block | restrict     the latest decision
  released                            the latest decision is hold, and the message was let through. That outlives a new decision to hold it,
                                      but not one to block it.
  undecided                           nothing was decided yet

Only `allow` and `released` are open to an agent. Whatever delivers a message or shows it to an agent has to ask for_agents() first."""
from registry import Exists

HOLD, RELEASED, UNDECIDED = "hold", "released", "undecided"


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

    def decided(self, received_id: str, number: int, event_id: str, action: str, rules: str) -> None:
        """Safe to repeat."""
        try:
            self._items.put((f"MSG#{received_id}", f"DECISION#{number:06d}", {"event_id": event_id, "action": action, "rules": rules}), new=True)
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
        return RELEASED if last["action"] == HOLD and self._items.get(f"MSG#{received_id}", "RELEASED") else last["action"]

    def for_agents(self, received_id: str) -> bool:
        return self.now(received_id) in ("allow", RELEASED)            # an action this code does not know is not for agents
