#!/usr/bin/env python3
"""
sent_archive.py -- turns "a captured copy of a sent message was stored" notifications into SentEmailArchived events.

    (Lambda)  handler  <- an SQS event source on the queue fed by the SNS topic of the SES receipt rule's S3 action

The capture address receives a blind copy of every message TrustedSender sends through SES, and of any message the
owner blind-copies by hand. For each notification:
  1. the object must be in the configured bucket and prefix;
  2. the copy must be From one of the owner's domains AND carry a DKIM signature aligned with it, because anyone who
     learns the capture address can write to it;
  3. its Message-ID is matched to an EmailSent. A hand-sent copy (no X-Task-Id header) with none gets one logged here.
     A copy TrustedSender sent with none is an orphan;
  4. SentEmailArchived records where the copy is, its SHA-256 and size.

QUEUE HANDLING. Anything not accepted is left in the queue and, after the queue's maximum receives, moves to the
dead-letter queue: an unauthenticated copy, an orphan, a copy with no Message-ID, or any failure. An orphan is
retried first because the copy can arrive before the send step has logged.

Events and log lines hold no address, subject or message text.
"""
from __future__ import annotations

import hashlib
import json
import os
import sys
from email import policy
from email.parser import BytesParser

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))
sys.path.insert(0, os.path.join(HERE, "..", "..", "TrustedSenderService"))  # flat in a Lambda package; harmless there

import sent_log  # noqa: E402
import sns_intake as si  # noqa: E402
import trust_classifier as tc  # noqa: E402
import trusted_sender_service as tss  # noqa: E402

MAX_BYTES = 40 * 1024 * 1024  # SES receiving's largest message


class Refused(Exception):
    """Not archived. The text is a short code with no personal data."""


class Archive:
    def __init__(self, service, s3, bucket: str, prefix: str, own_domains, system_entity_id: str,
                 log=None, dnsfunc=None):
        if not prefix or not own_domains:
            raise ValueError("a prefix and at least one own domain are required")
        self._svc, self._s3, self._bucket, self._prefix = service, s3, bucket, prefix
        self._own = {d.lower() for d in own_domains}
        self._entity, self._log, self._dns = system_entity_id, log or si._json_line, dnsfunc
        self._principal = tss.Principal(system_entity_id, "system")

    def _read(self, key: str) -> tuple[bytes, str | None]:
        resp = self._s3.get_object(Bucket=self._bucket, Key=key)
        if resp.get("ContentLength", 0) > MAX_BYTES:
            resp["Body"].close()
            raise Refused("too_large")
        return resp["Body"].read(), resp.get("VersionId")

    def process_body(self, body) -> dict | None:
        n = si.unwrap(body)
        if n is None or n.get("notificationType") != "Received":
            self._log({"level": "info", "msg": "ignored_not_a_received_notification"})
            return None
        action = (n.get("receipt") or {}).get("action") or {}
        key = action.get("objectKey") or ""
        if action.get("type") != "S3" or action.get("bucketName") != self._bucket or not key.startswith(self._prefix):
            raise Refused("not_the_capture_store")
        raw, version = self._read(key)

        sender = tc.sender_address(raw)
        domain = sender.rpartition("@")[2] if sender else None
        if domain not in self._own or not tc.authenticate(raw, domain, self._dns)[0]:
            raise Refused("not_authenticated_own_domain")
        headers = BytesParser(policy=policy.compat32).parsebytes(raw, headersonly=True)
        ids = [str(v).strip() for v in headers.get_all("Message-ID", [])]
        if len(ids) != 1 or not ids[0]:
            raise Refused("no_single_message_id")
        rfc_id = ids[0]

        sent = self._svc.find_logged(sent_log.sent_key(rfc_id), principal=self._principal)
        if sent is None:
            if headers.get("X-Task-Id") is not None:
                raise Refused("no_email_sent")
            receipt = self._svc.process_event(sent_log.sent_event(rfc_id, self._entity), principal=self._principal)
            self._log({"level": "info", "msg": "hand_sent_logged", "eventId": receipt["event_id"]})

        where = hashlib.sha256(f"{self._bucket}|{key}|{version}".encode()).hexdigest()
        evidence = {"rfcMessageId": rfc_id, "s3Bucket": self._bucket, "s3Key": key, "s3VersionId": version,
                    "sha256": hashlib.sha256(raw).hexdigest(), "sizeBytes": len(raw)}
        event = {"type": "SentEmailArchived", "idempotency_key": f"archived|{where}", "actor_type": "system",
                 "actor": self._entity, "acted_for": self._entity,
                 "evidence": {k: v for k, v in evidence.items() if v is not None}}
        if sent and sent.get("message"):
            event["message"] = sent["message"]
        receipt = self._svc.process_event(event, principal=self._principal)
        self._log({"level": "info", "msg": "sent_email_archived", "eventId": receipt["event_id"], "status": receipt["status"]})
        return receipt

    def handler(self, sqs_event: dict) -> dict:
        """SQS batch in, partial-batch response out (turn on ReportBatchItemFailures on the event source)."""
        failures = []
        for rec in sqs_event.get("Records", []):
            try:
                self.process_body(rec["body"])
            except Exception as exc:
                code = str(exc) if isinstance(exc, Refused) else type(exc).__name__
                self._log({"level": "error", "msg": "archive_failed", "error": code, "sqsMessageId": rec.get("messageId")})
                failures.append({"itemIdentifier": rec["messageId"]})
        return {"batchItemFailures": failures}


_archive: Archive | None = None


def build_from_env() -> Archive:
    """TABLE_NAME, SYSTEM_ENTITY_ID, SENT_BUCKET, SENT_PREFIX, OWN_DOMAINS (comma-separated), DICTIONARY_PATH."""
    import boto3

    import dynamodb_store as ds
    store = ds.DynamoDBStore(boto3.client("dynamodb"), os.environ["TABLE_NAME"])
    service = tss.TrustedSenderService(si._dictionary(), store, None)
    own = [d.strip() for d in os.environ["OWN_DOMAINS"].split(",") if d.strip()]
    return Archive(service, boto3.client("s3"), os.environ["SENT_BUCKET"], os.environ["SENT_PREFIX"], own,
                   os.environ["SYSTEM_ENTITY_ID"])


def handler(event, context=None):
    global _archive
    if _archive is None:
        _archive = build_from_env()
    return _archive.handler(event)
