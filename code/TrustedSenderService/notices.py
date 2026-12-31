"""notices: tells a TrustedSender's registered contact that a message sent in their name is held.

The classify step notes that there is something to tell (message_state.notice). Once an hour run() looks through the notes and sends one short
message, from a template, to the contact address of the registration: at most one a day for each TrustedSender, however many are held.
It says nothing about the message and has no link, so that nobody learns to follow a link in mail like this.

Nothing is sent if they said no (the preference message-notices), if they limited email or whoever would carry it (limits.py), if the
registration is not accepted, if their mail was stopped or closed (stops.py, asked by send), or if nothing waits for their answer any more.
Until they say, the owner's own setting applies, which is to send it. The list in messages.py says the same without any mail.

A forger can write their address on a message and cannot read its mailbox. Somebody who can is not told anything new here."""
import json
import os

import idmint
import message_state as ms
import registry as rg
import stops
from verification import HERE, MADE_UP_HOST, template_render

TEMPLATE = "template-message-held-notice@1.0.0.manifest.json"
PREFERENCE = "message-notices"
DAY, HOUR = 86_400_000, 3_600_000
LOOK_BACK, TRIES = 50, 3


class Notices:
    def __init__(self, registry, items, preferences, limits, send, clock_ms, log=lambda line: print(json.dumps(line)), host=None,
                 manifests=os.path.join(HERE, "..", "data-dictionary", "manifests")):
        """items: where the message states are kept. send(message) as for verification.py; it raises stops.Withheld for an address that gets no mail."""
        self._registry, self._items, self._states = registry, items, ms.MessageStates(items)
        self._preferences, self._limits, self._send, self._now, self._log = preferences, limits, send, clock_ms, log
        self._host, self._manifests = host or MADE_UP_HOST, manifests

    def run(self) -> dict:
        """What was done, as numbers. One that fails does not stop the others."""
        done = {"sent": 0, "not-sent": 0, "failed": 0}
        for row in self._items.query("NOTICE", "ent_"):
            told = self._items.get(f"NOTICED#{row['sk']}", "-") or {}
            if told.get("decision", "") >= row["decision"] or self._now() < int(told.get("not_before", "0")):
                continue
            try:
                done["sent" if self._tell(row["sk"], row["decision"], told) else "not-sent"] += 1
            except Exception as exc:
                done["failed"] += 1
                self._log({"level": "error", "msg": "notice_failed", "error": type(exc).__name__})
        return done

    def _tell(self, entity, decision, told) -> bool:
        tsid = self._registry.registration_of(entity)
        wanted = (tsid is not None and self._registry.status(tsid) == "accepted" and self._preferences.value(entity, PREFERENCE) != "no"
                  and self._limits.against(entity, "email") is None and self._waits(entity))
        if not wanted:
            self._note(entity, decision=decision, not_before=told.get("not_before", "0"))
            return False
        # noted before it is sent, so that a failure is tried again in an hour with the same id, and never sends a flood
        again = told.get("trying") == decision
        message_id, tries = (told["message_id"], int(told["tries"]) + 1) if again else (idmint.mint_event_id()[0], 1)
        self._note(entity, decision=decision if tries >= TRIES else told.get("decision", ""), not_before=str(self._now() + HOUR), trying=decision,
                   message_id=message_id, tries=str(tries))
        address = json.loads(self._registry.submission_of(tsid)["payload"])["contactEmail"]
        manifest, template = template_render.load(os.path.join(self._manifests, TEMPLATE))
        message = template_render.message(manifest, template, host=self._host, system={"M_message_uuid": message_id, "M_message_type": manifest["message_type"]})
        try:
            self._send({"to": rg.normalize_email(address), "message_id": message_id, **message})
            sent = True
        except stops.Withheld:                                         # it is in the log, and asking again every hour would fill that
            sent = False
        self._note(entity, decision=decision, not_before=str(self._now() + DAY))
        return sent

    def _waits(self, entity) -> bool:
        """Whether a message of theirs is held that they can still say something about."""
        return any(self._states.now(m) == ms.HOLD and not self._states.complaint(m) and not self._states.looks(m) for m in self._states.mail_of(entity, None, LOOK_BACK))

    def _note(self, entity, **row):
        self._items.put((f"NOTICED#{entity}", "-", row))
