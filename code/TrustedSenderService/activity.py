"""activity: the logged events about one party, newest first, and only what the dictionary marks as public.

Whose event is it? trusted_sender_service.about() says it once, when the event is stored: each event is in one party's list.
  - An event about a Registration, and a request and its answers, are in the TrustedSender's (or Recipient's) list.
  - Everything else is in the list of the Entity it was done for. What the system does for itself is in the owner's.

Everybody gets the same public projection, the owner's side too: no address, no reason, no pointer to a stored message. Who may read is
the decision view-activity. The owner's side can also read one TrustedSender's list. A request that the owner's agent prepared and the
owner has not let out is not shown to the TrustedSender: nobody asked them anything yet.

Reading is logged as RecordAccessed in the list that was read, once an hour for each reader: a program that looks every minute must
not fill the log. If that cannot be logged, nothing is shown."""
import trusted_sender_service as tss

MAX = 100
REQUESTS = {"RequestRecorded": None, "RequestStatusChanged": "requestEventId", "WorkflowTimedOut": "requestEventId"}     # where the request's id is
HOUR = 3_600_000


class Refused(Exception):
    def __init__(self, status: int, code: str, message: str):
        super().__init__(code)
        self.status, self.code, self.message = status, code, message


class Activity:
    def __init__(self, service, events, dictionary: dict, owner: str, system: str, clock_ms, directory=None, desk=None):
        """events: the event store. directory: a registry.Directory. desk: a request_desk.RequestDesk, asked which requests somebody may see."""
        self._svc, self._events, self._dictionary = service, events, dictionary
        self._owner, self._system, self._clock, self._directory, self._desk = owner, system, clock_ms, directory, desk

    def _whose(self, principal, entity, trusted_sender):
        """(the Entity whose list it is, the names its events are under)"""
        if "view-activity" not in self._svc.held_decisions(principal, entity):
            raise Refused(403, "forbidden", "no role held for this Entity allows this")
        if trusted_sender is not None:
            if entity != self._owner:
                raise Refused(403, "forbidden", "only the owner's side reads a TrustedSender's activity")
            if self._directory is None:
                raise Refused(503, "registry_unavailable", "this deployment cannot look up TrustedSenders")
            try:
                entity = self._directory.entity_of(trusted_sender)
            except KeyError:
                raise Refused(404, "unknown_trusted_sender", "no such trusted-sender-id") from None
            return entity, (entity, trusted_sender)
        if entity == self._owner:
            return entity, (entity, self._system)
        registration = self._directory.registration_of(entity) if self._directory else None
        return entity, (entity, registration) if registration else (entity,)

    def _may_see(self, principal, entity, record):
        if self._desk is None or record["type"] not in REQUESTS:
            return True
        field = REQUESTS[record["type"]]
        return self._desk.visible(principal, entity, record["evidence"].get(field) if field else record["event_id"])

    def read(self, principal, entity: str, trusted_sender: str | None = None, before: str | None = None, limit: int = 50) -> dict:
        whose, names = self._whose(principal, entity, trusted_sender)
        reader, side = principal.entity_id, "host" if entity == self._owner else "self"
        self._svc.process_event({
            "type": "RecordAccessed", "idempotency_key": f"activity-read:{reader}:{side}:{whose}:{self._clock() // HOUR}", "actor_type": "system", "actor": self._system,
            "acted_for": whose, "subject": reader,
            "evidence": {"recordKind": "event-feed", "access": "events", "readerType": principal.actor_type,
                         "readerSide": side}}, principal=tss.Principal(self._system, "system"))
        limit = max(1, min(limit, MAX))
        shown, more = [], True
        while more and len(shown) <= limit:                            # hidden ones are passed over, and never named: not even as the place to go on from
            batch = sorted((r for name in names for r in self._events.activity(name, before, limit + 1)), key=lambda r: r["event_id"], reverse=True)[:limit + 1]
            more = len(batch) > limit
            before = batch[-1]["event_id"] if batch else before
            shown += [r for r in batch if self._may_see(principal, entity, r)]
        page = shown[:limit]
        return {"items": [tss.public_projection(self._dictionary, r) for r in page], **({"next": page[-1]["event_id"]} if len(shown) > limit else {})}
