"""stops: which addresses the owner has stopped sending to, and the check that is made before any message is sent.

One door out: allowed() is asked for every message, and transport_adapter.py sends to nobody whom it did not clear. What it asks:
  closed       a phishing complaint closed the address (complaints.py). Nothing goes there, whatever it is. An address of a TrustedSender in
               good standing is never closed.
  stopped      somebody unsubscribed the address, marked a message as spam, or it was stopped for another reason
  limited      a TrustedSender said not to use this channel or this intermediary (limits.py)
Then the words. If the message has one of the Host's stop words, it goes to nobody and waits for a person of the Host's (held_mail.py). The wording of a
template is the Host's own and is not searched, only what somebody filled in: otherwise a stop word could stop the message that confirms an address.
A message whose only stop words are about health goes out without waiting if every recipient, cc and bcc included, is the confirmed address of a TrustedSender
in good standing who has a business associate agreement in force with the Host and chose to be sent such information (phi-to-baa-holders). What counts is the
record of the agreement, never a tag on a message. X-Agreement is on every message that goes to one such TrustedSender alone, so that it does not say which of them
has health information in it.

If there is no list of stop words, whatever would be searched waits too.

If one of these cannot be asked, nothing is sent. It cannot see what the Host sends with another program.

A stop belongs to one address or phone number and to nobody else: a colleague's or a provider's address is not affected. It is
about the owner's own mail. After an unsubscribe, messages of the TrustedSender Program still go to registered contacts, because they are
ended in another way: by ending the registration (unsubscribe.py, universal). After that the address is not registered, and that is why
they stop. Whoever marks a message as spam gets nothing more at all (maintainer), and nor does an address that does not exist or one
that the owner stopped: those stops cover every message.

A stop ends when the contact registers again and confirms the address, or when the owner in person resumes it (address_list.py): somebody
who contacted them. The owner's own stop ends only the second way.

What is stored comes first and the event second. If the event could not be logged, the stop is in force all the same, and the next
attempt logs it."""
from dataclasses import replace
from email.utils import getaddresses, parseaddr

import idmint
import registry as rg
import safe_copy
import trusted_sender_service as tss

STOPPED, RESUMED = "stopped", "resumed"
PHI = "phi-to-baa-holders"
EVERYTHING = ("complaint", "bounce", "owner")          # the reasons that cover the messages of the Program too


class Withheld(Exception):
    """Nobody is left whom the message may go to. For a sender that has to know."""


class NotConfigured(RuntimeError):
    """Something that has to be asked before sending is missing."""


def bare(address: str) -> str:
    """The one address in this text. ValueError if there is none or more than one: the check would see one and the provider all of them."""
    found = getaddresses([address])
    if len(found) != 1 or not found[0][1]:
        raise ValueError("a recipient has to be one address")
    return found[0][1]


def _cleared(request, to, cc, bcc):
    return replace(request, to=to, cc=cc, bcc=bcc, cleared=frozenset((*to, *cc, *bcc)))


def own_only(request, domains, also=()):
    """For a tool that writes to nobody but the Host itself. also: single addresses, such as the provider's own test mailboxes."""
    for address in (*request.to, *request.cc, *request.bcc):
        if bare(address).lower() not in also and bare(address).lower().rpartition("@")[2] not in domains:
            raise ValueError("a recipient is outside the Host's own domains")
    return _cleared(request, request.to, request.cc, request.bcc)


class Stops:
    def __init__(self, registry, service, system_entity: str, limits=None, states=None, stop_words=None, held=None, preferences=None, agreements=None):
        """limits: a limits.Limits. states: a message_state.MessageStates, which knows the closed addresses. Keeping the list needs neither;
        sending needs states, and limits too unless the message is about the Program or was asked for. stop_words: called, gives the list (a stop_words.StopWords) or None if there is none. held: a
        held_mail.HeldMail. Both are needed to send anything that is not made from a template alone.
        preferences: a preferences.Preferences. agreements(entity, kind): request_desk.RequestDesk.agreement_in_force. Without these two nobody holds a
        business associate agreement, and every message with a stop word waits."""
        self._reg, self._svc, self._system, self._limits, self._states = registry, service, system_entity, limits, states
        self._stop_words, self._held, self._preferences, self._agreements = stop_words, held, preferences, agreements

    # ------------------------------------------------------------------ the list
    def _row(self, identifier: str):
        return self._reg.items.get(f"IDN#{identifier}", "STOP")

    def _change(self, identifier, state, reason, cause):
        """True if it changed something. Repeating it finishes what a crash left half done."""
        row = self._row(identifier)
        now = row["state"] if row else RESUMED
        changed = now != state or (state == STOPPED and reason in EVERYTHING and row["reason"] not in EVERYTHING)      # it covers more now
        if changed:
            row = {"state": state, "id": idmint.mint_event_id()[0], "reason": reason, "cause": cause, "at": rg.now(), "logged": False}
            self._reg.items.put((f"IDN#{identifier}", "STOP", row))
        if row and not row["logged"]:
            told = {"change": row["state"], "scope": "all", "reason": row["reason"], "causeEventId": row.get("cause")}
            self.log("SuppressionChanged", f"stop:{row['id']}", {k: v for k, v in told.items() if v}, identifier=identifier)
            self._reg.items.put((f"IDN#{identifier}", "STOP", dict(row, logged=True)))
        return changed

    def stop(self, identifier: str, cause: str | None, reason: str = "unsubscribe") -> bool:
        return self._change(identifier, STOPPED, reason, cause)

    def resume(self, address: str, cause: str) -> bool:
        """The contact registered again and pressed the button in a message to this address: they want its mail, and it arrives there. The
        owner's own stop is not theirs to lift."""
        identifier = self._reg.find(address)
        row = self._row(identifier) if identifier else None
        if not row or row["reason"] == "owner":
            return False
        return self._change(identifier, RESUMED, row["reason"], cause)

    def resume_by_host(self, address: str) -> bool:
        """For a person of the Host's, whatever the reason was."""
        identifier = self._reg.find(address)
        return bool(identifier and self._row(identifier)) and self._change(identifier, RESUMED, "owner", None)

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
            raise NotConfigured("without the limits it is not known who may be written to, so nothing is sent")
        try:
            held = self._reg.registrations_of(address)
        except ValueError:
            return None
        rows = (self._limits.against(self._reg.entity_of(tsid), channel, vendor) for tsid in held)
        return next((row["request"] for row in rows if row), None)

    def closed(self, address: str):
        """The event-id of the complaint that closed this address, or None."""
        if self._states is None:
            raise NotConfigured("without the closed addresses it is not known who may be written to, so nothing is sent")
        return None if self._reg.in_good_standing(address) else self._states.closed(self._reg.sender_key(address))

    # ------------------------------------------------------------------ before a message is sent
    def allowed(self, request, *, program: bool = False, asked: bool = False, template: dict | None = None, filled: list | None = None,
                channel: str = "email", vendor: str | None = None, released: str | None = None):
        """The request without the recipients it may not go to, or None if nobody is left. Each one left out is logged.
        program: this is a message of the TrustedSender Program, so what counts is whether the address is registered.
        asked: somebody just asked for this one message to this address on a page, such as the link that confirms it. Only a closed address
        stops it: whoever registers again has to be able to.
        filled: what was put into the template by somebody other than the Host and the System (template_render.message). Without it all is searched.
        vendor: who would handle it, by the name its adapter gives itself.
        released: the SendWithheld that a person let go. It counts only if they did, for this very message."""
        def keep(address):
            plain, reason = bare(address), None
            cause = self.closed(plain)
            if cause:
                reason = "closed"
            elif not asked:
                row = self.stopped(plain)
                if row and (not program or row["reason"] in EVERYTHING):
                    cause, reason = row.get("cause"), "suppressed"
                elif program:
                    reason = self._reg.withhold_reason(plain)
                else:
                    cause = self.limited(plain, channel, vendor)
                    reason = "suppressed" if cause else None
            if reason is None:
                return True
            who = self._reg.resolve_or_create(plain)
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
        if self._waits(replace(request, to=to, cc=cc, bcc=bcc), program, asked, template, filled, released):
            return None
        return replace(_cleared(request, to, cc, bcc), agreement=self._theirs([*to, *cc, *bcc]))

    # ------------------------------------------------------------------ the words
    def _holder(self, address):
        """(the TrustedSender whose confirmed address this is, the business associate agreement in force with them), each None if there is none."""
        entity = self._reg.shown_to(bare(address))                     # only an accepted registration and a confirmed address, which nobody else has
        return entity, self._agreements(entity, "baa") if entity and self._agreements else None

    def _theirs(self, everyone):
        """The agreement, if all of it goes to the one TrustedSender who has it."""
        if self._agreements is None:
            return None
        found = {self._holder(a) for a in everyone}
        return next(iter(found))[1] if len(found) == 1 else None

    def _against_health(self, everyone):
        """Why health information may not go to all of these without a person looking at it first: a SendWithheld reason, or None."""
        holders = [self._holder(a) for a in everyone]
        if not all(agreement for _, agreement in holders):
            return "no-agreement"
        if self._preferences is None or any(self._preferences.value(entity, PHI) != "yes" for entity, _ in holders):
            return "preference"
        return None

    def _waits(self, request, program, asked, template, filled, released) -> bool:
        """Whether a person has to look at it first. Then it is kept, and logged once for the whole message."""
        if template is not None and filled is not None:
            if not filled:
                return False
            copy = safe_copy.outgoing("", "", "\n".join(filled), None)
        else:
            copy = safe_copy.outgoing(request.sender, request.subject, request.text, request.html)
        if self._stop_words is None or self._held is None:
            raise NotConfigured("without the stop words and a place to keep a message it is not known whether it may go, so nothing is sent")
        if released and self._held.lets_go(released, request):
            return False
        if self._held.holds(request.message_id):
            return True
        listed = self._stop_words()
        reason = "stop-word" if listed is None or listed.found_in(copy) else None
        if reason and listed is not None and listed.health_only(copy):
            reason = self._against_health([*request.to, *request.cc, *request.bcc])
        if reason is None:
            return False
        evidence = {"reason": reason, "taskId": request.task_id, "templateId": (template or {}).get("templateId"),
                    "preference": PHI if reason == "preference" else None}
        self._held.hold(request, {"program": program, "asked": asked, "template": template, "filled": filled}, reason,
                        lambda: self.log("SendWithheld", f"withheld:{request.message_id}:words", {k: v for k, v in evidence.items() if v}, message=request.message_id))
        return True

    def log(self, kind: str, key: str, evidence: dict, **about) -> str:
        """Returns the event-id."""
        return self._svc.process_event({"type": kind, "idempotency_key": key, "actor_type": "system", "actor": self._system,
                                        "acted_for": self._system, "evidence": evidence, **about},
                                       principal=tss.Principal(self._system, "system"))["event_id"]
