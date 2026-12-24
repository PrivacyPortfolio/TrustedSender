#!/usr/bin/env python3
"""
sns_intake.py -- turns SES Mail Manager "Publish to SNS" notifications into EmailReceived events.

    python sns_intake.py --once --dry-run        # drain the test queue, log each event to an in-memory store, print it
    python sns_intake.py --once --table NAME     # same, but into the real DynamoDB events table
    (Lambda)  handler  <- an SQS event source on the queue the SNS topic feeds

For each notification it:
  1. unwraps the SNS envelope (or accepts a raw notification) and ignores anything that is not a "Received" notice;
  2. finds the raw message the same rule already wrote to S3 (key = prefix + Mail Manager message id), and streams
     it once for its SHA-256 and size;
  3. parses the headers Mail Manager published: the correlation headers, the TLS version from the topmost
     Received header, and the SPF, DKIM, DMARC, spam and virus verdicts;
  4. calls TrustedSenderService.process_event as the system principal with an EmailReceived event.

PRIVACY. The event records no address and no subject. Recipient and sender addresses are personal data and belong
to identifier-ids, which are resolved by a registry that is not built yet. The log lines hold ids and statuses only.

RETRIES. The retry key is the Mail Manager message id plus a hash of the envelope recipients, so a redelivered
notification returns the first event, and a second recipient group of the same message gets its own event. Any
failure leaves the SQS message in the queue; after five receives it moves to the dead-letter queue.

If the S3 object is missing the event is still logged with pointerStatus "missing" and an error line is written:
the S3 action runs before the SNS action, so a missing object means the S3 action failed (look at its role).

UNVERIFIED (the canary will show): that Mail Manager's own Received header carries the TLS version, and its format.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
from typing import Any, Callable

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "TrustedSenderService"))  # flat in a Lambda package; harmless there

import idmint  # noqa: E402
import trusted_sender_service as tss  # noqa: E402

CHUNK = 1024 * 1024
MAX_HASH_BYTES = 200 * 1024 * 1024  # larger objects are not hashed here
VERDICTS = ("spfVerdict", "dkimVerdict", "dmarcVerdict", "spamVerdict", "virusVerdict")


# ---------------------------------------------------------------- parsing
def unwrap(body: Any) -> dict | None:
    """The notification dict, or None for an SNS control message."""
    data = json.loads(body) if isinstance(body, (str, bytes)) else body
    if isinstance(data, dict) and "Type" in data and "Message" in data:
        if data["Type"] != "Notification":
            return None
        return json.loads(data["Message"]) if isinstance(data["Message"], str) else data["Message"]
    return data


def headers_by_name(mail: dict) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for h in mail.get("headers") or []:
        out.setdefault(h["name"].lower(), []).append(str(h["value"]).strip())
    return out


_TLS = [re.compile(p, re.I) for p in (r"version=(TLS[v_]?\d(?:[._]\d)?)", r"using (TLS[v_]?\d(?:[._]\d)?)",
                                      r"\b(TLSv1[._][0-3]|TLS1[._][0-3])\b")]


def _normalize_tls(raw: str) -> str:
    """'TLS1_3', 'TLSv1.3' or 'TLS1.3' -> 'TLSv1.3'. A bare 'TLSv1' means 1.0."""
    m = re.match(r"TLS[v_]?(\d)(?:[._](\d))?$", raw, re.I)
    return f"TLSv{m.group(1)}.{m.group(2) or '0'}"


def tls_version(received: list[str]) -> str | None:
    """TLS version from the topmost Received header that states one, as 'TLSv1.2' or 'TLSv1.3'."""
    for value in received:  # first = topmost = the hop added last
        for pattern in _TLS:
            m = pattern.search(value)
            if m:
                return _normalize_tls(m.group(1))
    return None


def parse(n: dict) -> dict | None:
    if n.get("notificationType") != "Received":
        return None
    mail, receipt = n["mail"], n.get("receipt") or {}
    h = headers_by_name(mail)

    def first(name: str) -> str | None:
        return (h.get(name) or [None])[0]

    return {
        "provider_message_id": mail["messageId"],
        "recipients": list(receipt.get("recipients") or []),
        "rfc_message_id": first("message-id"), "in_reply_to": first("in-reply-to"),
        "references": (first("references") or "").split(),
        "x_task_id": first("x-task-id"), "x_context_id": first("x-context-id"),
        "tls_version": tls_version(h.get("received", [])),
        "verdicts": {k: (receipt.get(k) or {}).get("status") for k in VERDICTS},
        "headers_truncated": bool(mail.get("headersTruncated")),
    }


# ---------------------------------------------------------------- S3
def find_objects(s3, bucket: str, prefix: str, message_id: str) -> list[str]:
    keys, token = [], None
    while True:
        kw = {"Bucket": bucket, "Prefix": f"{prefix}{message_id}"}
        if token:
            kw["ContinuationToken"] = token
        r = s3.list_objects_v2(**kw)
        keys += [o["Key"] for o in r.get("Contents", [])]
        if not r.get("IsTruncated"):
            return sorted(keys)
        token = r["NextContinuationToken"]


def object_facts(s3, bucket: str, key: str) -> dict:
    resp = s3.get_object(Bucket=bucket, Key=key)
    if resp.get("ContentLength", 0) > MAX_HASH_BYTES:
        resp["Body"].close()
        return {"sizeBytes": resp["ContentLength"], "s3VersionId": resp.get("VersionId")}
    h, size = hashlib.sha256(), 0
    for chunk in resp["Body"].iter_chunks(CHUNK):
        h.update(chunk)
        size += len(chunk)
    return {"sha256": h.hexdigest(), "sizeBytes": size, "s3VersionId": resp.get("VersionId")}


# ---------------------------------------------------------------- event
def build_event(p: dict, pointer: dict, system_entity: str) -> dict:
    group = hashlib.sha256("|".join(sorted(p["recipients"])).encode()).hexdigest()[:16]
    evidence = {
        "source": "mail-manager", "providerMessageId": p["provider_message_id"], "rfcMessageId": p["rfc_message_id"],
        "inReplyTo": p["in_reply_to"], "references": p["references"], "xTaskId": p["x_task_id"], "xContextId": p["x_context_id"],
        "recipientCount": len(p["recipients"]), "tlsVersion": p["tls_version"],
        "headersTruncated": p["headers_truncated"] or None, **p["verdicts"], **pointer,
    }
    return {"type": "EmailReceived", "idempotency_key": f"mm|{p['provider_message_id']}|{group}",
            "actor_type": "system", "actor": system_entity, "acted_for": system_entity,
            "evidence": {k: v for k, v in evidence.items() if v not in (None, [], "")}}


def _json_line(line: dict) -> None:
    print(json.dumps(line, separators=(",", ":"), sort_keys=True), flush=True)


class Intake:
    def __init__(self, service, s3, bucket: str, prefix: str, system_entity_id: str,
                 log: Callable[[dict], None] | None = None, hash_objects: bool = True,
                 then: Callable[[str], object] | None = None):
        """then(event_id) runs after EmailReceived is logged, also when it was logged before (a redelivery). If it
        raises, the notification stays in the queue and is tried again: both steps are safe to repeat."""
        self._then = then
        self._svc, self._s3, self._bucket, self._prefix = service, s3, bucket, prefix
        self._entity, self._log, self._hash = system_entity_id, log or _json_line, hash_objects

    def _pointer(self, message_id: str) -> dict:
        keys = find_objects(self._s3, self._bucket, self._prefix, message_id)
        if not keys:
            self._log({"level": "error", "msg": "s3_object_missing", "providerMessageId": message_id})
            return {"pointerStatus": "missing", "s3Bucket": self._bucket, "s3ObjectCount": 0}
        facts = object_facts(self._s3, self._bucket, keys[0]) if self._hash else {}
        return {"pointerStatus": "ok", "s3Bucket": self._bucket, "s3Key": keys[0], "s3ObjectCount": len(keys), **facts}

    def process_body(self, body: Any) -> dict | None:
        n = unwrap(body)
        p = parse(n) if n is not None else None
        if p is None:
            self._log({"level": "info", "msg": "ignored_not_a_received_notification"})
            return None
        event = build_event(p, self._pointer(p["provider_message_id"]), self._entity)
        receipt = self._svc.process_event(event, principal=tss.Principal(self._entity, "system"))
        self._log({"level": "info", "msg": "email_received_logged", "eventId": receipt["event_id"], "status": receipt["status"],
                   "providerMessageId": p["provider_message_id"], "pointerStatus": event["evidence"].get("pointerStatus"),
                   "tlsVersion": p["tls_version"], "dkimVerdict": p["verdicts"]["dkimVerdict"]})
        if self._then:
            self._then(receipt["event_id"])
        return receipt

    def handler(self, sqs_event: dict) -> dict:
        """SQS batch in, partial-batch response out (turn on ReportBatchItemFailures on the event source)."""
        failures = []
        for rec in sqs_event.get("Records", []):
            try:
                self.process_body(rec["body"])
            except Exception as exc:  # leave it in the queue: five receives, then the dead-letter queue
                self._log({"level": "error", "msg": "intake_failed", "error": type(exc).__name__, "sqsMessageId": rec.get("messageId")})
                failures.append({"itemIdentifier": rec["messageId"]})
        return {"batchItemFailures": failures}


# ---------------------------------------------------------------- run it
def _dictionary() -> dict:
    path = os.environ.get("DICTIONARY_PATH") or os.path.join(HERE, "..", "..", "data-dictionary", "dictionary.source.json")
    with open(path, encoding="utf-8") as f:
        return json.load(f)


_intake: Intake | None = None


def build_from_env() -> Intake:
    """TABLE_NAME, SYSTEM_ENTITY_ID, RAW_BUCKET, RAW_PREFIX (and DICTIONARY_PATH) come from the environment."""
    import boto3

    import dynamodb_store as ds
    store = ds.DynamoDBStore(boto3.client("dynamodb"), os.environ["TABLE_NAME"])
    service = tss.TrustedSenderService(_dictionary(), store, None)  # production: the stream forwarder publishes
    return Intake(service, boto3.client("s3"), os.environ["RAW_BUCKET"], os.environ.get("RAW_PREFIX", "raw/inbound/"),
                  os.environ["SYSTEM_ENTITY_ID"])


def handler(event, context=None):
    global _intake
    if _intake is None:
        _intake = build_from_env()
    return _intake.handler(event)


def main() -> int:
    import boto3
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--once", action="store_true", help="drain the queue and exit")
    ap.add_argument("--dry-run", action="store_true", help="in-memory store; print each event (the default without --table)")
    ap.add_argument("--table", help="DynamoDB events table name")
    ap.add_argument("--state", default=os.environ.get("STATE_FILE", ".gate_state.json"))
    ap.add_argument("--prefix", default=os.environ.get("RAW_PREFIX", "raw/inbound-test/"))
    ap.add_argument("--no-hash", action="store_true", help="skip the SHA-256 of the stored object")
    a = ap.parse_args()
    with open(a.state) as f:
        state = json.load(f)
    queue_url = state["fork_queue_url"]
    entity = os.environ.get("SYSTEM_ENTITY_ID") or idmint.mint_entity_id()
    if a.table and not os.environ.get("SYSTEM_ENTITY_ID"):
        sys.exit("Set SYSTEM_ENTITY_ID (an ent_... id) when writing to a real table, so every run uses the same system actor.")
    if a.table:
        import dynamodb_store as ds
        store = ds.DynamoDBStore(boto3.client("dynamodb"), a.table)
    else:
        store = tss.MemoryStore()
        print(f"dry run: events are kept in memory only. System actor for this run: {entity}", file=sys.stderr)
    service = tss.TrustedSenderService(_dictionary(), store, None)
    intake = Intake(service, boto3.client("s3"), state["bucket"], a.prefix, entity, hash_objects=not a.no_hash)
    sqs = boto3.client("sqs")
    while True:
        msgs = sqs.receive_message(QueueUrl=queue_url, MaxNumberOfMessages=10, WaitTimeSeconds=20).get("Messages", [])
        if not msgs and a.once:
            return 0
        for m in msgs:
            try:
                receipt = intake.process_body(m["Body"])
                if receipt and not a.table:
                    print(json.dumps(store.get(receipt["event_id"]), indent=2, sort_keys=True))
                sqs.delete_message(QueueUrl=queue_url, ReceiptHandle=m["ReceiptHandle"])
            except Exception as exc:
                _json_line({"level": "error", "msg": "will retry", "error": f"{type(exc).__name__}: {exc}"})


if __name__ == "__main__":
    sys.exit(main())
