"""host_notice: tells the Host that something waits for a person of theirs. notice_handler.py runs it once an hour, after notices.py.

What waits:
  requests    whoever asked, and the answer or the work is the Host's: a correction, a complaint, an agreement, what an agent may not decide itself
  outgoing    a message of the Host's own that a stop word holds back (held_mail.py)
  incoming    a message from a TrustedSender in good standing that somebody has to look at, because it could not be read or its virus check did not finish.
              One that failed the check is not counted, because nobody can let it in, and nor is a stranger's: spam would make this a daily message
              about nothing.

At most one message a day, to the Host's contact address. It goes when something new waits, and again after a week if something still does. It has numbers
and no names, no subject of any message and no link, because whoever can read that mailbox need not know more. The wording is the System's own."""
import json

import message_state as ms

DAY, WEEK, KEPT = 86_400_000, 7 * 86_400_000, 500
OPEN = ("open", "acknowledged", "accepted")
LINES = (("requests", "1 request waits for an answer or for something to be done", "{} requests wait for an answer or for something to be done"),
         ("outgoing", "1 message of yours waits before it is sent", "{} messages of yours wait before they are sent"),
         ("incoming", "1 message from a TrustedSender waits for somebody to look at it", "{} messages from TrustedSenders wait for somebody to look at them"))


class HostNotice:
    def __init__(self, items, held, owner: str, address: str, send, clock_ms, new_id):
        """items: where the requests and the message states are kept. held: a held_mail.HeldMail, of which only the list is read. owner: the Host's
        entity-id. send(message): as for notices.py. new_id: makes a message-id."""
        self._items, self._held, self._owner, self._address = items, held, owner, address
        self._send, self._now, self._new_id, self._states = send, clock_ms, new_id, ms.MessageStates(items)

    # ------------------------------------------------------------------ what waits
    def _requests(self) -> list:
        """It reads and changes nothing, so a step that a crash left half written is counted once it is mended."""
        found = []
        for ref in self._items.query(f"PARTY#{self._owner}", "REQ#"):
            request_id = ref["sk"][4:]
            row, steps = self._items.get(f"REQ#{request_id}", "-"), self._items.query(f"REQ#{request_id}", "STEP#")
            status, waiting = (steps[-1]["status"], steps[-1]["waiting_on"]) if steps else ("open", row["waiting_on"] if row else None)
            if status in OPEN and waiting == "owner":
                found.append(request_id)
        return found

    def _incoming(self) -> list:
        return [m for m in self._states.to_look_at() if self._states.now(m) == ms.HOLD and self._states.looks(m) and not self._states.complaint(m)]

    def waiting(self) -> dict:
        return {"requests": self._requests(), "outgoing": [m["event_id"] for m in self._held.waiting()], "incoming": self._incoming()}

    # ------------------------------------------------------------------ telling
    def run(self) -> str:
        """sent | quiet. If it fails it raises, and the next hour tries again with the same message-id."""
        told, now = self._items.get("NOTICED#host", "-") or {}, self._now()
        if now < int(told.get("at", "0")) + DAY and told.get("done"):
            return "quiet"
        waits = self.waiting()
        ids = sorted((i for some in waits.values() for i in some), reverse=True)
        known = set(json.loads(told.get("ids", "[]")))
        if not ids or (told.get("done") and not set(ids) - known and now < int(told["at"]) + WEEK):
            return "quiet"
        message_id = told["message_id"] if told and not told.get("done") else self._new_id()
        note = {"at": str(now), "message_id": message_id, "ids": json.dumps(ids[:KEPT])}
        self._items.put(("NOTICED#host", "-", dict(note, done=False)))         # first, so that a second try is the same message and not another one
        self._send({"to": self._address, "message_id": message_id, **words(waits)})
        self._items.put(("NOTICED#host", "-", dict(note, done=True)))
        return "sent"


def words(waits: dict) -> dict:
    lines = [one if len(waits[kind]) == 1 else many.format(len(waits[kind])) for kind, one, many in LINES if waits[kind]]
    text = "Something in TrustedSender waits for you.\n\n" + "\n".join(f"- {line}" for line in lines) + "\n\nSign in to see it. This email has no link on purpose.\n"
    return {"subject": "Something in TrustedSender waits for you", "text": text, "html": None, "template": {"templateId": "host-notice"}, "filled": []}
