"""event_actions: which actions can be asked for about which event. The rows are the dictionary's `eventActions`.

A request that names an event is checked here before it is recorded: the event has to exist, to belong to this installation, and to be of
a type that offers the action. It is one place for every such action, so that a new one needs a row and not a check of its own.

Each row also names the preference that governs the action, or null if none does. Nothing here can ask a preference yet. A row that names
one is therefore refused and not carried out without asking."""
from carry_out import NotDone


class EventActions:
    def __init__(self, dictionary: dict, events, owner: str, system: str):
        """events: the event store. owner, system: the entity-ids under which this installation logs."""
        self._rows = [(event, row) for event, rows in dictionary["eventActions"].items() if not event.startswith("$") for row in rows]
        self._events, self._ours = events, (owner, system)

    def check(self, action: str, params: dict):
        """The event that the request is about, or None if this action is not about an event."""
        rows = [(event, row) for event, row in self._rows if row["action"] == action]
        if not rows:
            return None
        rows = [(event, row) for event, row in rows if all(params.get(k) == v for k, v in row.get("when", {}).items())]
        record = self._events.get(params["event_id"])
        row = next((row for event, row in rows if record and event == record["type"] and record["acted_for"] in self._ours), None)
        if row is None:
            raise unknown()
        if row["preference"] is not None:
            raise NotDone(503, "preference_not_asked", "a preference governs this action, and this version cannot ask it")
        return record


def unknown() -> NotDone:
    """One answer for an event that does not exist, is of another type, or is not the caller's to know about."""
    return NotDone(404, "unknown_event", "event_id does not name an event that this can be asked about")
