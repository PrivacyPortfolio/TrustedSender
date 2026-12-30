#!/usr/bin/env python3
"""
feedback_log.py -- turns SES bounce, complaint, delivery and delay notices into BounceReceived, ComplaintReceived and
MessageDelivered events.

    (Lambda)  handler  <- an SQS event source on the queue of feedback-template.yaml

For each notice:
  1. the SES id is looked up in the send store. An id the store does not hold is refused: it is not a send of ours, or
     it is older than the store's retention;
  2. the bounced (or complaining) recipients are compared with the capture address, which shares the SES id of every
     send. A notice about the capture copy alone is refused, so it is never logged as the recipient's;
  3. one event is logged with the Message-ID the EmailSent carries. SES's feedback id is the retry key, so a notice
     delivered twice is one event. A delivery or delay has no such id: its key is a hash of what the notice says.

Whoever marks a message as spam, and an address that does not exist, gets no more mail: the address goes on the stop list
(stops.py) once the event is logged. A bounce that may pass stops nothing, and neither does a report that says "not spam".
Without REGISTRY_TABLE and HASH_KEY_SECRET it cannot do that, and says so in its log with the word not_stopped.

A delivery or delay of the capture copy happens with every send and says nothing about the recipient: it is accepted and
not logged. "Delivered" means that the recipient's mail server took the message, not that it reached the inbox or was read.

A complaint SES makes itself because an address is already on a suppression list is refused too: no recipient complained
about that message.

QUEUE HANDLING. Anything refused stays in the queue and, after the queue's maximum receives, moves to the dead-letter
queue. Notices of other kinds (an open, say) and SES's own setup notice are accepted and not logged.

Events and log lines hold no address, subject, bounce text or server reply, only its status code. The notices themselves do hold addresses.

Environment: TABLE_NAME (the events table), SEND_STORE_TABLE, SYSTEM_ENTITY_ID, CAPTURE_BCC (the capture address, as
the sender has it), AWS_DEFAULT_REGION (the region SES sends from), DICTIONARY_PATH (optional). REGISTRY_TABLE and HASH_KEY_SECRET: the
registry and the key that finds an address in it; both may be empty.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import sys
from email.utils import parseaddr

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "TrustedSenderService"))  # flat in a Lambda package; harmless there

import sent_log  # noqa: E402
import sns_intake as si  # noqa: E402
import trusted_sender_service as tss  # noqa: E402

SETUP_NOTICE = "Successfully validated SNS topic for Amazon SES"   # plain text, not JSON
KINDS = {"Bounce": ("bounce", "bouncedRecipients", "BounceReceived"),
         "Complaint": ("complaint", "complainedRecipients", "ComplaintReceived")}
OUTCOMES = {"Delivery": ("delivery", "accepted"), "DeliveryDelay": ("deliveryDelay", "delayed")}
ENHANCED = r"[245]\.\d{1,3}\.\d{1,3}"                              # RFC 3463


class Refused(Exception):
    """Not logged. The text is a short code with no personal data."""


def is_setup_notice(body) -> bool:
    data = json.loads(body) if isinstance(body, (str, bytes)) else body
    text = data.get("Message") if isinstance(data, dict) else None
    return isinstance(text, str) and text.startswith(SETUP_NOTICE)


def _address(value) -> str:
    return parseaddr(str(value or ""))[1].strip().lower()


def reply_code(text) -> str | None:
    """The status code at the start of a server's reply ('250 2.6.0'), and none of its text."""
    found = re.match(rf"(?:smtp;\s*)?([245]\d\d)(?:[ -]({ENHANCED}))?(?![\w.])", str(text or "").strip())
    return " ".join(g for g in found.groups() if g) if found else None


class Feedback:
    def __init__(self, service, send_store, capture_address: str, system_entity_id: str, region: str, log=None, stop_list=None):
        """stop_list: a stops.Stops and its registry, as a pair."""
        self._capture = _address(capture_address)
        if not self._capture or not region:
            raise ValueError("a capture address and a region are required")
        self._svc, self._sends, self._entity, self._region = service, send_store, system_entity_id, region
        self._log = log or si._json_line
        self._stop_list = stop_list
        self._principal = tss.Principal(system_entity_id, "system")

    def process_body(self, body) -> dict | None:
        if is_setup_notice(body):
            self._log({"level": "info", "msg": "ignored_setup_notice"})
            return None
        n = si.unwrap(body)
        kind = (n.get("eventType") or n.get("notificationType")) if isinstance(n, dict) else None
        if kind in OUTCOMES:
            return self._outcome(n, *OUTCOMES[kind])
        if kind not in KINDS:
            self._log({"level": "info", "msg": "ignored_kind_of_notice"})
            return None
        section_name, recipients_name, event_type = KINDS[kind]
        section, ses_id = n.get(section_name) or {}, (n.get("mail") or {}).get("messageId")
        feedback_id = section.get("feedbackId")
        if not ses_id or not feedback_id:
            raise Refused("no_ses_id_or_feedback_id")

        send = self._sends.task_for_external_ref(ses_id)
        if send is None:
            raise Refused("unknown_send")
        addresses = {_address(r.get("emailAddress")) for r in section.get(recipients_name) or []} - {""}
        if not addresses:
            raise Refused("no_recipient_named")
        if addresses == {self._capture}:
            raise Refused("capture_copy_only")

        evidence = {"rfcMessageId": sent_log.rfc_message_id(ses_id, self._region)}
        if kind == "Bounce":
            reason = f"{section.get('bounceType')}/{section.get('bounceSubType')}"
            if not section.get("bounceType") or not re.fullmatch(r"[A-Za-z]{1,40}/[A-Za-z]{1,40}", reason):
                raise Refused("no_bounce_type")
            evidence["reason"] = reason
        elif section.get("complaintSubType"):
            raise Refused("complaint_from_a_suppression_list")

        receipt = self._record(event_type, f"feedback|{feedback_id}", evidence, section, send)
        if self._capture in addresses:
            self._log({"level": "warning", "msg": "capture_copy_in_the_same_notice", "eventId": receipt["event_id"]})
        if kind == "Complaint" and section.get("complaintFeedbackType") != "not-spam" or kind == "Bounce" and section.get("bounceType") == "Permanent":
            self._stop(addresses - {self._capture}, receipt["event_id"], kind.lower())
        return receipt

    def _stop(self, addresses, cause: str, reason: str) -> None:
        """If it fails the notice stays in the queue and is tried again: the event is logged once, and so is the stop."""
        if self._stop_list is None:
            self._log({"level": "error", "msg": "not_stopped", "reason": reason, "eventId": cause})
            return
        listed, people = self._stop_list
        for address in sorted(addresses):
            listed.stop(people.resolve_or_create(address), cause, reason)

    def _outcome(self, n: dict, section_name: str, outcome: str) -> dict | None:
        section, ses_id = n.get(section_name) or {}, (n.get("mail") or {}).get("messageId")
        if not ses_id or not section.get("timestamp"):
            raise Refused("no_ses_id_or_time")
        delayed = section.get("delayedRecipients") or []
        addresses = {_address(a) for a in section.get("recipients") or [r.get("emailAddress") for r in delayed]} - {""}
        if not addresses:
            raise Refused("no_recipient_named")
        if addresses == {self._capture}:
            return None
        send = self._sends.task_for_external_ref(ses_id)
        if send is None:
            raise Refused("unknown_send")
        theirs = next((r for r in delayed if _address(r.get("emailAddress")) != self._capture), {})
        reply = section.get("smtpResponse") or theirs.get("diagnosticCode")
        code = reply_code(reply)
        if code is None and re.fullmatch(ENHANCED, str(theirs.get("status") or "")):
            code = theirs["status"]
        evidence = {"direction": "outbound", "outcome": outcome, "rfcMessageId": sent_log.rfc_message_id(ses_id, self._region)}
        if code:
            evidence["replyCode"] = code
        told = json.dumps([ses_id, outcome, section["timestamp"], section.get("reportingMTA"), reply])         # no address, not even hashed
        return self._record("MessageDelivered", "outcome|" + hashlib.sha256(told.encode()).hexdigest(), evidence, section, send)

    def _record(self, event_type: str, key: str, evidence: dict, section: dict, send) -> dict:
        event = {"type": event_type, "idempotency_key": key, "actor_type": "system",
                 "actor": self._entity, "acted_for": self._entity, "evidence": evidence}
        if section.get("timestamp"):
            event["occurred_at"] = section["timestamp"]
        if send[1] and re.fullmatch(tss.FORMATS["message-id"], send[1]):
            event["message"] = send[1]
        receipt = self._svc.process_event(event, principal=self._principal)
        self._log({"level": "info", "msg": "feedback_logged", "type": event_type, "eventId": receipt["event_id"],
                   "status": receipt["status"]})
        return receipt

    def handler(self, sqs_event: dict) -> dict:
        """SQS batch in, partial-batch response out (turn on ReportBatchItemFailures on the event source)."""
        failures = []
        for rec in sqs_event.get("Records", []):
            try:
                self.process_body(rec["body"])
            except Exception as exc:
                code = str(exc) if isinstance(exc, Refused) else type(exc).__name__
                self._log({"level": "error", "msg": "feedback_failed", "error": code, "sqsMessageId": rec.get("messageId")})
                failures.append({"itemIdentifier": rec["messageId"]})
        return {"batchItemFailures": failures}


_feedback: Feedback | None = None


def build_from_env() -> Feedback:
    import boto3

    import dynamodb_send_store as dss
    import dynamodb_store as ds
    client = boto3.client("dynamodb")
    service = tss.TrustedSenderService(si._dictionary(), ds.DynamoDBStore(client, os.environ["TABLE_NAME"]), None)
    stop_list = None
    if os.environ.get("REGISTRY_TABLE") and os.environ.get("HASH_KEY_SECRET"):
        import registry
        import stops
        people = registry.Registry(registry.DynamoItems(client, os.environ["REGISTRY_TABLE"]), registry.hash_key(os.environ))
        stop_list = stops.Stops(people, service, os.environ["SYSTEM_ENTITY_ID"]), people
    return Feedback(service, dss.DynamoMappingStore(client, os.environ["SEND_STORE_TABLE"]), os.environ["CAPTURE_BCC"],
                    os.environ["SYSTEM_ENTITY_ID"], client.meta.region_name, stop_list=stop_list)


def handler(event, context=None):
    global _feedback
    if _feedback is None:
        _feedback = build_from_env()
    return _feedback.handler(event)
