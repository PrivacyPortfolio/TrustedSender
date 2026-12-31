"""classify_step.py -- decide one received message and log MessageClassified.

    step = ClassifyStep(service, store, s3, registry, lists_provider, own_domains, system_entity_id, archive, stop_words=...)
    step.process(email_received_event_id)

The input is the id of an EmailReceived event, not a message: the event holds the pointer to the stored message and the
hash it had when it arrived. The step reads the event, fetches exactly that version of the message, checks it against the
recorded hash, asks trust_classifier.classify() for allow, hold or block, and logs one MessageClassified event. It deletes
nothing and moves nothing; releasing or delivering a held message is another step.

Then come the checks that no list and no good standing gets past. They hold, and block nothing:
  - The gate's virus check has to have passed. A message that failed it is held and never released (carry_out.Releases).
  - All of its text has to be readable (safe_copy.read). If not, it is held, and only the owner reads it if it is released.
  - A message with a stop word (stop_words.py) is for the owner only: `allow` becomes `restrict`, and one that is held or blocked keeps that and
    ownerOnly beside it, so that a release does not open it to agents. Without a list, every message is for the owner only.
Who sent a message is not told any of this: messages.py.

What it guarantees
  - Nothing is logged for a message it could not read or whose bytes no longer match the recorded hash. It raises, so the
    caller leaves the message undecided and retries, and a message stuck that way can be alarmed on (BACKLOG 70). Held
    mail is a decision; unreadable mail is not, and it gets no reason code.
  - The rules a decision used are stored before the event that names them. rulesSha256 is the hash of one document, the
    list entries plus the owner's own domains and which list of stop words, and archive(sha256, document_bytes) must store that document under that
    hash. The own domains are part of the document because they change decisions and are not list entries.
  - The event holds no address, domain, subject or body: action, reason code, sender class, the hash and ids only.
  - Running it again with the same rules returns the event already logged. Running it after the lists changed logs a new event
    with a different rulesSha256; the earlier event is never edited. The latest decision is noted in message_state.

What it does not decide
  - Where the lists come from. lists_provider() returns a trust_classifier.TrustLists each time it is called;
    policy_lists.PolicyLists reads them from the owner's addresses policy.
  - For whom the lists count. The address of a TrustedSender in good standing (registry.in_good_standing) is judged without them: mail that
    is really theirs is allowed, any other is held, and none is blocked. For everybody else the lists decide, and the registry lookup
    supplies senderClass and trustedSenderId for the explanation only.
  - What triggers the step. classify_chain calls process() after sns_intake logs EmailReceived.
"""
from __future__ import annotations

import hashlib
import json
import os
import sys
from typing import Callable

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "TrustedSenderService"))  # flat in a Lambda package; harmless there
sys.path.insert(0, os.path.join(HERE, ".."))                                # trust_classifier

import registry as reg  # noqa: E402
import safe_copy  # noqa: E402
import stored_mail  # noqa: E402
import trust_classifier as tc  # noqa: E402
import trusted_sender_service as tss  # noqa: E402

MAX_BYTES = stored_mail.MAX_BYTES
DECIDED_BY = "trust_classifier"
LOOK = ("virus-check", "virus-check-unfinished", "unreadable")   # held, and only the Host's side can say more about it
CARRIED = ("workflow", "program")  # relationship fields copied from EmailReceived when it has them


class ClassifyError(Exception):
    """Nothing was logged. The message stays undecided; retry it, and alarm if it stays that way."""


class NotReceived(ClassifyError):
    """The id names no stored event, or an event that is not an EmailReceived."""


class MessageUnavailable(ClassifyError):
    """The event has no usable pointer, or the object could not be read."""


class MessageChanged(ClassifyError):
    """The bytes read do not match the hash recorded when the message arrived, or no hash was recorded."""


def rules_document(lists: tc.TrustLists, own_domains, closed_by: str | None = None, standing: bool = False,
                   stop_words: str | None = None) -> tuple[str, bytes]:
    """(sha256, bytes): the one document a decision is made with. Store the bytes under the hash. closed_by: the complaint that closed the
    sender's address, if one did. standing: the address is that of a TrustedSender in good standing. stop_words: the fingerprint of the list,
    never the words."""
    own = sorted({tc.normalize("domain", d) for d in own_domains})
    body = json.dumps({"lists": lists.rows(), "ownDomains": own, "stopWords": stop_words, **({"closedBy": closed_by} if closed_by else {}), **({"goodStanding": True} if standing else {})}, separators=(",", ":"), sort_keys=True,
                      ensure_ascii=True).encode()
    return hashlib.sha256(body).hexdigest(), body


def _json_line(line: dict) -> None:
    print(json.dumps(line, separators=(",", ":"), sort_keys=True), flush=True)


def stored_message(s3, evidence: dict) -> bytes:
    """The message exactly as it arrived, from the pointer on its EmailReceived. Raises if it is not there or not the same."""
    try:
        return stored_mail.fetch(s3, evidence, MAX_BYTES)
    except stored_mail.Unavailable as exc:
        raise MessageUnavailable(str(exc)) from None
    except stored_mail.Changed as exc:
        raise MessageChanged(str(exc)) from None



def needs_a_look(decision: tc.Decision, evidence: dict, readable: bool) -> tc.Decision:
    """What no list and no good standing gets past. Blocked stays blocked."""
    verdict = evidence.get("virusVerdict")
    reason = "virus-check" if verdict == "FAIL" else "virus-check-unfinished" if verdict != "PASS" else None if readable else "unreadable"
    return tc.Decision(tc.HOLD, reason, decision.dkim_summary) if reason and decision.action != tc.BLOCK else decision


class ClassifyStep:
    def __init__(self, service, store, s3, registry, lists_provider: Callable[[], tc.TrustLists], own_domains,
                 system_entity_id: str, archive: Callable[[str, bytes], None], *,
                 log: Callable[[dict], None] | None = None, dnsfunc=None, states=None, stop_words=lambda: None):
        """stop_words: called for each message, gives the stop_words.StopWords, or None if there is no list.
        states: a message_state.MessageStates. Without it a decision is logged and cannot be found by message, so nothing can be released."""
        self._svc, self._store, self._s3, self._registry = service, store, s3, registry
        self._lists, self._archive, self._entity = lists_provider, archive, system_entity_id
        self._own = [tc.normalize("domain", d) for d in own_domains]
        self._log, self._dns, self._states, self._stop_words = log or _json_line, dnsfunc, states, stop_words

    # -- read
    def _received(self, event_id: str) -> dict:
        rec = self._store.get(event_id) if isinstance(event_id, str) else None
        if not rec or rec.get("type") != "EmailReceived":
            raise NotReceived("no EmailReceived event with that id")
        return rec

    # -- decide and log
    def process(self, email_received_event_id: str) -> dict:
        try:
            return self._process(email_received_event_id)
        except ClassifyError as exc:
            self._log({"level": "error", "msg": "classify_failed", "error": type(exc).__name__,
                       "emailReceivedEventId": email_received_event_id if isinstance(email_received_event_id, str) else None})
            raise

    def _process(self, received_id: str) -> dict:
        rec = self._received(received_id)
        raw = stored_message(self._s3, rec.get("evidence", {}))

        lists, address = self._lists(), tc.sender_address(raw)
        sender = self._registry.sender_key(address) if address else ""
        standing = bool(address) and self._registry.in_good_standing(address)
        closed_by = self._states.closed(sender) if self._states and not standing else None
        listed = self._stop_words()
        sha, document = rules_document(lists, self._own, closed_by, standing, listed.fingerprint(self._registry.key) if listed else None)
        self._archive(sha, document)  # before the event: no event may name rules that were not kept

        decision = (tc.in_good_standing(raw, address, dnsfunc=self._dns) if standing else tc.CLOSED if closed_by else
                    tc.classify(raw, lists, own_domains=self._own, dnsfunc=self._dns))
        try:
            words = safe_copy.read(raw)
        except safe_copy.Unreadable:
            words = None
        readable = words is not None and not words["unread"]
        owner_only = not readable or listed is None or listed.found_in(words)
        decision = needs_a_look(decision, rec["evidence"], readable)
        look = decision.reason_code in LOOK
        action = "restrict" if owner_only and decision.action == tc.ALLOW else decision.action
        match = self._registry.lookup(address) if address else reg.Match("UnknownSender")

        evidence = {"emailReceivedEventId": received_id, "action": action, "reasonCode": decision.reason_code, "ownerOnly": True if owner_only else None,
                    "senderClass": match.sender_class, "trustedSenderId": match.visible_to,
                    "decidedBy": DECIDED_BY, "rulesSha256": sha}
        # lists that change and change back lead to a third decision, not to the first one again
        number = self._states.round(received_id, sha) if self._states else 1
        event = {"type": "MessageClassified", "idempotency_key": f"classified|{received_id}|{sha[:16]}" + (f"|{number}" if number > 1 else ""),
                 "actor_type": "system", "actor": self._entity, "acted_for": self._entity,
                 "evidence": {k: v for k, v in evidence.items() if v is not None},
                 **{f: rec[f] for f in CARRIED if f in rec}}
        receipt = self._svc.process_event(event, principal=tss.Principal(self._entity, "system"))
        if self._states:
            self._states.decided(received_id, number, receipt["event_id"], action, sha, sender, standing, owner_only, look)
            whose = self._registry.shown_to(address) if address else None
            if whose:
                self._states.belongs(received_id, whose)
                if action == "hold" and not look:                         # about the others there is nothing that they could say
                    self._states.notice(whose, receipt["event_id"])
                elif look and decision.reason_code != "virus-check":                 # nobody can let that one in, so nobody is asked to look
                    self._states.look_at(received_id)
        self._log({"level": "info", "msg": "message_classified_logged", "eventId": receipt["event_id"],
                   "status": receipt["status"], "action": action, "reasonCode": decision.reason_code,
                   "emailReceivedEventId": received_id})
        return receipt
