"""preferences: what a party chose from registration.preferences in the dictionary. That list is the only one; nothing else can be set.

A choice belongs to an Entity. Setting one needs the decision set-preferences for it, reading needs view-activity. Two rules go further:
  - An agent cannot change the preferences of the owner of this installation, whatever its role: among them is what agents may read.
    A TrustedSender's agent can change that TrustedSender's, if they gave it the role.
  - The owner's side can read what a TrustedSender chose, because it has to act on it. It cannot change it.

A choice never made is not a "yes": the value is then the dictionary's untilSet, and `set` is false.
Each change is one PreferencesChanged event, logged before the new value is stored. PREF#<entity> -> <name>#000001, ... Rows are only
added, so two changes at the same moment are both kept, one after the other. If a crash comes in between, the old value
stays in force and the caller was told that it failed; sending it again finishes it."""
import hashlib
import json
import time

from registry import Exists

TRIES = 5
MAX_WAIT = 1.0         # seconds. Clocks of two servers differ by less than this


class Refused(Exception):
    def __init__(self, status: int, code: str, message: str):
        super().__init__(code)
        self.status, self.code, self.message = status, code, message


class Preferences:
    def __init__(self, service, items, dictionary: dict, owner: str, directory=None, *,
                 clock_ms=lambda: time.time_ns() // 1_000_000, sleep=time.sleep):
        """directory: anything with entity_of(trusted-sender-id), such as registry.Directory."""
        self._svc, self._items, self._owner, self._directory = service, items, owner, directory
        self._clock, self._sleep = clock_ms, sleep
        self._known = {k: v for k, v in dictionary["registration"]["preferences"].items() if not k.startswith("$")}
        # what a list may hold: the dictionary's words for `values` -> (the choices, what one is called, whether it may be empty)
        channels = dictionary["placeholderEntities"]["Party"]["attributes"]["channel_preferences"]["values"]
        self._lists = {"list of event types": (set(dictionary["events"]), "event type", True), "list of channels": (set(channels), "channel", False)}

    # ------------------------------------------------------------------ rules
    def _need(self, decision, principal, entity):
        if decision not in self._svc.held_decisions(principal, entity):
            raise Refused(403, "forbidden", "no role held for this Entity allows this")

    def _checked(self, name, value):
        """The value as it is stored: a list has no order and no repeats."""
        values = self._known[name]["values"]
        if isinstance(values, list):
            if not isinstance(value, str) or value not in values:
                raise Refused(400, "invalid_value", f"{name} must be one of: {', '.join(values)}")
            return value
        choices, one, may_be_empty = self._lists[values]
        if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
            raise Refused(400, "invalid_value", f"{name} must be a list, of: {one}")
        unknown = sorted(set(value) - choices)
        if unknown:
            raise Refused(400, "invalid_value", f"not a known {one}: {', '.join(unknown)[:200]}")
        if not value and not may_be_empty:
            raise Refused(400, "invalid_value", f"{name} needs at least one {one}; to leave altogether, use the universal unsubscribe")
        return sorted(set(value))

    # ------------------------------------------------------------------ reading
    def _last(self, entity, name):
        rows = self._items.query(f"PREF#{entity}", f"{name}#")
        return rows[-1] if rows else None

    def _shown(self, entity, name):
        row = self._last(entity, name)
        if row is None:
            return {"value": self._known[name]["untilSet"], "set": False}
        return {"value": json.loads(row["value"]), "set": True, "changedAt": row["at"]}

    def read(self, principal, entity: str, trusted_sender: str | None = None) -> dict:
        self._need("view-activity", principal, entity)
        if trusted_sender is not None:
            if entity != self._owner:
                raise Refused(403, "forbidden", "only the owner's side reads what a TrustedSender chose")
            if self._directory is None:
                raise Refused(503, "registry_unavailable", "this deployment cannot look up TrustedSenders")
            try:
                entity = self._directory.entity_of(trusted_sender)
            except KeyError:
                raise Refused(404, "unknown_trusted_sender", "no such trusted-sender-id") from None
        return {name: self._shown(entity, name) for name in self._known}

    def value(self, entity: str, name: str):
        """What applies for this Entity now, for the part of the System that has to act on it."""
        return self._shown(entity, name)["value"]

    # ------------------------------------------------------------------ setting
    def _after(self, last):
        """Event-ids are ordered by time, to the millisecond. Wait until the next one comes after the last one, so that the log and what
        is stored agree about which change was the latest."""
        behind = (int(last["event_id"].replace("-", "")[:12], 16) - self._clock() + 1) / 1000 if last else 0
        if behind > MAX_WAIT:
            raise Refused(503, "busy", "this server's clock is behind; try again")
        if behind > 0:
            self._sleep(behind)

    def set(self, principal, entity: str, name: str, value) -> dict:
        self._need("set-preferences", principal, entity)
        if name not in self._known:
            raise Refused(404, "unknown_preference", f"the preferences are: {', '.join(self._known)}")
        if entity == self._owner and principal.actor_type != "human":
            raise Refused(403, "person_needed", "only a person changes the owner's own preferences")
        value = self._checked(name, value)
        text = json.dumps(value)
        agent = {"agent_protocol": "oauth2-private-key-jwt", "agent_id": principal.entity_id} if principal.actor_type == "agent" else {}
        for _ in range(TRIES):
            last = self._last(entity, name)
            if last and last["value"] == text:
                return {"preference": name, **self._shown(entity, name), "changed": False}
            number = int(last["sk"].rpartition("#")[2]) + 1 if last else 1
            before = json.loads(last["value"]) if last else self._known[name]["untilSet"]
            self._after(last)
            key = hashlib.sha256(f"{entity}|{name}|{number}|{text}".encode()).hexdigest()
            logged = self._svc.process_event({
                "type": "PreferencesChanged", "idempotency_key": f"preference:{key}", "actor_type": principal.actor_type, "actor": principal.entity_id,
                **agent, "acted_for": entity, "evidence": {"preference": name, "fromValue": before, "toValue": value}}, principal=principal)
            try:
                self._items.put((f"PREF#{entity}", f"{name}#{number:06d}", {"value": text, "at": logged["recorded_at"], "event_id": logged["event_id"]}), new=True)
            except Exists:
                continue                                               # somebody else changed it at the same moment: this one comes after theirs
            return {"preference": name, **self._shown(entity, name), "changed": True, "eventId": logged["event_id"]}
        raise Refused(503, "busy", "this preference kept changing; read it and try again")
