"""limits: what a TrustedSender told the owner to stop using: a channel, or an intermediary that handles the owner's mail to them.

A limit is an instruction, not a proposal. It takes effect when it is given; nobody on the owner's side is asked, and none has to be
given a reason. That is only possible for what can be checked, so check() turns away what could not be kept: an intermediary that the
owner does not use is not silently "limited".

Whom it covers: the TrustedSender that gave it, at its contact address. A colleague's or a provider's address is linked to the same
TrustedSender and is not limited: standing is per address (NO CASCADE).
What it does not cover: messages of the TrustedSender Program itself, which end with the registration, and what others send.
How long: as long as the registration. Leaving ends it, because leaving stops everything.

What is stored comes first and the event second, as in stops.py: if the event cannot be logged the limit is in force all the same.
LIMIT#<entity> -> CHANNEL#<name>, VIA#* (every intermediary), VIA#<name>. A channel is logged as SuppressionChanged. For an intermediary
the log has the request and its answers; which one it was is in the request."""
import carry_out
import registry as rg
import trusted_sender_service as tss
from registry import Exists

ALL = "*"


class Refused(Exception):
    def __init__(self, status: int, code: str, message: str):
        super().__init__(code)
        self.status, self.code, self.message = status, code, message


def _same(name: str) -> str:
    return " ".join(name.split()).casefold()


def parse_intermediaries(text: str) -> dict:
    """'Example Mail Service=ses; Another=other' -> {name: the vendor its adapter calls itself}"""
    pairs = [part.split("=") for part in text.split(";") if part.strip()]
    if any(len(p) != 2 or not p[0].strip() or not p[1].strip() for p in pairs):
        raise ValueError("write each intermediary as name=vendor, with ; between them")
    found = {" ".join(name.split()): vendor.strip() for name, vendor in pairs}
    if len({_same(name) for name in found}) != len(pairs) or len(set(found.values())) != len(pairs):
        raise ValueError("an intermediary is listed twice")
    return found


class Limits:
    ACTION = "LimitProcessing"

    def __init__(self, service, items, owner: str, system: str, intermediaries: dict | None = None, directory=None):
        """items: where requests are kept. intermediaries: the owner's list, {name as TrustedSenders see it: the adapter's vendor}."""
        self._svc, self._items, self._owner, self._system = service, items, owner, tss.Principal(system, "system")
        self._listed, self._directory = dict(intermediaries or {}), directory
        self._names = {_same(name): name for name in self._listed}

    # ------------------------------------------------------------------ giving one
    def check(self, params: dict) -> None:
        self._wanted(params)

    def _wanted(self, params):
        rows = [f"CHANNEL#{c}" for c in params.get("channels", [])] + ([f"VIA#{ALL}"] if params.get("allIntermediaries") else [])
        unknown = [n for n in params.get("intermediaries", []) if _same(n) not in self._names]
        if unknown:
            raise carry_out.NotDone(400, "not_listed", "the Host does not list this intermediary: " + ", ".join(unknown)[:200] + ". It lists: "
                                    + (", ".join(self._listed) or "none") + ". Nothing was changed")
        rows += [f"VIA#{self._names[_same(n)]}" for n in params.get("intermediaries", [])]
        if not rows:
            raise carry_out.NotDone(400, "invalid_request", "name at least one channel or intermediary to stop using")
        return list(dict.fromkeys(rows))

    def run(self, params: dict, request_id: str, entity: str):
        """The first SuppressionChanged it led to, or None. Repeating it finishes what a crash left half done."""
        pk, wanted, source = f"LIMIT#{entity}", self._wanted(params), None
        for sk in wanted:                                              # all in force before anything is logged
            try:
                self._items.put((pk, sk, {"request": request_id, "at": rg.now(), "logged": not sk.startswith("CHANNEL#"),
                                             "vendor": self._listed.get(sk.removeprefix("VIA#"))}), new=True)
            except Exists:
                pass
        for sk in wanted:
            row = self._items.get(pk, sk)
            if row["logged"]:
                continue
            event_id = self._svc.process_event({
                "type": "SuppressionChanged", "idempotency_key": f"limit:{entity}:{sk}", "actor_type": "system", "actor": self._system.entity_id,
                "acted_for": self._system.entity_id, "subject": entity,
                "evidence": {"change": "stopped", "scope": sk.split("#", 1)[1], "reason": "unsubscribe", "causeEventId": row["request"]}},
                principal=self._system)["event_id"]
            self._items.put((pk, sk, dict(row, logged=True)))
            source = source or event_id
        return source

    def _rows(self, entity):
        return [r for kind in ("CHANNEL#", "VIA#") for r in self._items.query(f"LIMIT#{entity}", kind)]    # DynamoDB takes no empty prefix

    # ------------------------------------------------------------------ keeping it
    def against(self, entity: str, channel: str, vendor: str | None = None):
        """The limit that stands in the way of reaching this TrustedSender, or None. vendor: who would handle the message. If any
        intermediary is limited and it is not known who this one is, the answer is that limit: it might be the one."""
        rows = {r["sk"]: r for r in self._rows(entity)}
        if f"CHANNEL#{channel}" in rows:
            return rows[f"CHANNEL#{channel}"]
        via = {sk: r for sk, r in rows.items() if sk.startswith("VIA#")}
        name = next((n for n, v in self._listed.items() if v == vendor), None)
        if name is None:
            return next(iter(via.values()), None)
        # by name or by vendor: renaming an intermediary in the list does not end a limit on it
        return via.get(f"VIA#{ALL}") or via.get(f"VIA#{name}") or next((r for r in via.values() if r.get("vendor") == vendor), None)

    # ------------------------------------------------------------------ reading
    def read(self, principal, entity: str, trusted_sender: str | None = None) -> dict:
        if "view-activity" not in self._svc.held_decisions(principal, entity):
            raise Refused(403, "forbidden", "no role held for this Entity allows this")
        if trusted_sender is not None:
            if entity != self._owner:
                raise Refused(403, "forbidden", "only the owner's side reads a TrustedSender's limits")
            if self._directory is None:
                raise Refused(503, "registry_unavailable", "this deployment cannot look up TrustedSenders")
            try:
                entity = self._directory.entity_of(trusted_sender)
            except KeyError:
                raise Refused(404, "unknown_trusted_sender", "no such trusted-sender-id") from None
        out = {"channels": {}, "allIntermediaries": None, "intermediaries": {}, "listed": sorted(self._listed)}
        for row in self._rows(entity):
            kind, name = row["sk"].split("#", 1)
            shown = {"since": row["at"], "requestId": row["request"]}
            if kind == "CHANNEL":
                out["channels"][name] = shown
            elif name == ALL:
                out["allIntermediaries"] = shown
            else:
                out["intermediaries"][name] = shown
        return out
