"""stops: which addresses the owner has stopped sending to, and the check that is made before a message is sent.

A stop belongs to one address or phone number and to nobody else: a colleague's or a provider's address is not affected. It is
about the owner's own mail. Messages of the TrustedSender Program go to registered contacts whether or not their other mail is
stopped, because they are ended in another way: by ending the registration (unsubscribe.py, universal). After that the address
is not registered, and that is why they stop.

A stop ends when the contact registers again and confirms the address. Nothing else here ends it.

What is stored comes first and the event second. If the event could not be logged, the stop is in force all the same, and the next
attempt logs it."""
from dataclasses import replace
from email.utils import parseaddr

import idmint
import registry as rg
import trusted_sender_service as tss

STOPPED, RESUMED = "stopped", "resumed"


class Stops:
    def __init__(self, registry, service, system_entity: str, limits=None):
        """limits: a limits.Limits. With it, a message also respects what a TrustedSender told the owner not to use."""
        self._reg, self._svc, self._system, self._limits = registry, service, system_entity, limits

    # ------------------------------------------------------------------ the list
    def _row(self, identifier: str):
        return self._reg.items.get(f"IDN#{identifier}", "STOP")

    def _change(self, identifier, state, reason, cause):
        """True if it changed something. Repeating it finishes what a crash left half done."""
        row = self._row(identifier)
        changed = (row["state"] if row else RESUMED) != state
        if changed:
            row = {"state": state, "id": idmint.mint_event_id()[0], "reason": reason, "cause": cause, "at": rg.now(), "logged": False}
            self._reg.items.put((f"IDN#{identifier}", "STOP", row))
        if row and not row["logged"]:
            self.log("SuppressionChanged", f"stop:{row['id']}", {"change": row["state"], "scope": "all", "reason": row["reason"],
                                                                 "causeEventId": row["cause"]}, identifier=identifier)
            self._reg.items.put((f"IDN#{identifier}", "STOP", dict(row, logged=True)))
        return changed

    def stop(self, identifier: str, cause: str, reason: str = "unsubscribe") -> bool:
        return self._change(identifier, STOPPED, reason, cause)

    def resume(self, address: str, cause: str) -> bool:
        """The contact registered again. Only an unsubscribe is lifted: a bounce or the owner's own stop is not theirs to lift."""
        identifier = self._reg.find(address)
        row = self._row(identifier) if identifier else None
        if not row or row["reason"] != "unsubscribe":
            return False
        return self._change(identifier, RESUMED, "unsubscribe", cause)

    def stopped(self, address: str):
        """The stop in force for this address, or None."""
        try:
            identifier = self._reg.find(address)
        except ValueError:
            return None
        row = self._row(identifier) if identifier else None
        return row if row and row["state"] == STOPPED else None

    def limited(self, address: str, channel: str, vendor: str | None):
        """The event-id of a request that limited reaching this contact this way, or None."""
        if self._limits is None:
            return None
        try:
            held = self._reg.registrations_of(address)
        except ValueError:
            return None
        rows = (self._limits.against(self._reg.entity_of(tsid), channel, vendor) for tsid in held)
        return next((row["request"] for row in rows if row), None)

    # ------------------------------------------------------------------ before a message is sent
    def allowed(self, request, *, program: bool = False, template: dict | None = None, channel: str = "email", vendor: str | None = None):
        """The request without the recipients it may not go to, or None if nobody is left. Each one left out is logged.
        program: this is a message of the TrustedSender Program, so what counts is whether the address is registered.
        vendor: who would handle it, by the name its adapter gives itself."""
        def keep(address):
            bare = parseaddr(address)[1]
            row = None if program else self.stopped(bare)
            cause = row["cause"] if row else None if program else self.limited(bare, channel, vendor)
            reason = self._reg.withhold_reason(bare) if program else "suppressed" if cause else None
            if reason is None:
                return True
            who = self._reg.resolve_or_create(bare)
            self.log("SendWithheld", f"withheld:{request.message_id}:{who}", {
                k: v for k, v in {"reason": reason, "causeEventId": cause, "taskId": request.task_id,
                                  "templateId": (template or {}).get("templateId")}.items() if v},
                to_identifier=who, message=request.message_id)
            return False
        to, cc, bcc = ([a for a in group if keep(a)] for group in (request.to, request.cc, request.bcc))
        if not (to or cc or bcc):
            return None
        if not to:                                                    # the message still goes to the others
            to, cc = cc, []
        return replace(request, to=to, cc=cc, bcc=bcc)

    def log(self, kind: str, key: str, evidence: dict, **about) -> str:
        """Returns the event-id."""
        return self._svc.process_event({"type": kind, "idempotency_key": key, "actor_type": "system", "actor": self._system,
                                        "acted_for": self._system, "evidence": evidence, **about},
                                       principal=tss.Principal(self._system, "system"))["event_id"]
