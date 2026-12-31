"""limits: what a TrustedSender told the owner to stop using: a channel, an intermediary that handles the owner's mail to them, or their
sensitive information for more than it is needed for.

A limit is an instruction, not a proposal. It takes effect when it is given; nobody on the owner's side is asked, and none has to be
given a reason. That is only possible for what can be checked, so check() turns away what could not be kept: an intermediary that the
owner does not use is not silently "limited".

Whom it covers: the TrustedSender that gave it, at its contact address. A colleague's or a provider's address is linked to the same
TrustedSender and is not limited: standing is per address (NO CASCADE).
What it does not cover: messages of the TrustedSender Program itself, which end with the registration, and what others send.
Sensitive information: nobody can tell reliably which message holds some, so the limit closes the content of all of that TrustedSender's
messages to the owner's agents (message_reader.py), which is stricter than the law asks. The checks for forged and harmful mail go on.
This one outlasts the registration, until the same person registers again. Somebody who is not registered gives it on the public form
(limit_form.py), for one address: the holder is then that address, by its internal id, in place of an Entity.
How long: until the TrustedSender withdraws the request that gave it, or the registration ends. Nobody else can end it.

It is in force before it is logged, and it is logged as withdrawn before it ends: whatever fails in between, the limit holds.
LIMIT#<entity> -> CHANNEL#<name>#<request>, VIA#*#<request> (every intermediary), VIA#<name>#<request>,
USE#sensitive#<request>, LIFTED#<request>. Rows are only added. The log has the request, that it was accepted and that it was withdrawn. What it limits is in the request."""
import carry_out
import registry as rg
import trusted_sender_service as tss
from registry import Exists

ALL = "*"
SENSITIVE = "USE#sensitive"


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
        rows += [SENSITIVE] if params.get("sensitiveInformation") else []
        unknown = [n for n in params.get("intermediaries", []) if _same(n) not in self._names]
        if unknown:
            raise carry_out.NotDone(400, "not_listed", "the Host does not list this intermediary: " + ", ".join(unknown)[:200] + ". It lists: "
                                    + (", ".join(self._listed) or "none") + ". Nothing was changed")
        rows += [f"VIA#{self._names[_same(n)]}" for n in params.get("intermediaries", [])]
        if not rows:
            raise carry_out.NotDone(400, "invalid_request", "name at least one channel, intermediary or use to limit")
        return list(dict.fromkeys(rows))

    def run(self, params: dict, request_id: str, entity: str) -> None:
        """Puts it in force. Doing it again changes nothing."""
        for sk in self._wanted(params):
            try:
                self._items.put((f"LIMIT#{entity}", f"{sk}#{request_id}", {"request": request_id, "at": rg.now(), "limit": sk,
                                                                          "vendor": self._listed.get(sk.removeprefix("VIA#"))}), new=True)
            except Exists:
                pass

    def lift(self, request_id: str, entity: str) -> None:
        """Ends what one request limited. What another request limits as well stays limited."""
        self._items.put((f"LIMIT#{entity}", f"LIFTED#{request_id}", {"at": rg.now()}))

    def _rows(self, entity):
        """What is in force: the oldest request for each limit."""
        kinds = [self._items.query(f"LIMIT#{entity}", kind) for kind in ("LIFTED#", "CHANNEL#", "VIA#", "USE#")]    # DynamoDB takes no empty prefix
        lifted, found = {r["sk"].split("#", 1)[1] for r in kinds[0]}, {}
        for row in sorted(kinds[1] + kinds[2] + kinds[3], key=lambda r: r["request"]):
            if row["request"] not in lifted:
                found.setdefault(row["limit"], row)
        return found

    # ------------------------------------------------------------------ keeping it
    def against(self, entity: str, channel: str, vendor: str | None = None):
        """The limit that stands in the way of reaching this TrustedSender, or None. vendor: who would handle the message. If any
        intermediary is limited and it is not known who this one is, the answer is that limit: it might be the one."""
        rows = self._rows(entity)
        if f"CHANNEL#{channel}" in rows:
            return rows[f"CHANNEL#{channel}"]
        via = {sk: r for sk, r in rows.items() if sk.startswith("VIA#")}
        name = next((n for n, v in self._listed.items() if v == vendor), None)
        if name is None:
            return next(iter(via.values()), None)
        # by name or by vendor: renaming an intermediary in the list does not end a limit on it
        return via.get(f"VIA#{ALL}") or via.get(f"VIA#{name}") or next((r for r in via.values() if r.get("vendor") == vendor), None)

    def sensitive(self, entity: str):
        """The limit on using this TrustedSender's sensitive information, or None."""
        return self._rows(entity).get(SENSITIVE)

    def in_force(self, entity: str) -> list[str]:
        """What this TrustedSender limited, in words for the Host."""
        words = {"CHANNEL": "no {}", "VIA": "not through {}", "USE": "no use of {} information"}
        return [words[kind].format("any intermediary" if name == ALL else name) for kind, name in (sk.split("#", 1) for sk in self._rows(entity))]

    def times_lifted(self, entity: str) -> int:
        return len(self._items.query(f"LIMIT#{entity}", "LIFTED#"))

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
        out = {"channels": {}, "allIntermediaries": None, "intermediaries": {}, "sensitiveInformation": None, "listed": sorted(self._listed)}
        for limit, row in self._rows(entity).items():
            kind, name = limit.split("#", 1)
            shown = {"since": row["at"], "requestId": row["request"]}
            if kind == "CHANNEL":
                out["channels"][name] = shown
            elif limit == SENSITIVE:
                out["sensitiveInformation"] = shown
            elif name == ALL:
                out["allIntermediaries"] = shown
            else:
                out["intermediaries"][name] = shown
        return out
