#!/usr/bin/env python3
"""
phase1_consumer.py -- reads S3 ObjectCreated events from SQS and writes a POINTER record to
the Event Log. The immutable .eml stays in S3; nothing is copied.

    python phase1_consumer.py            # poll forever
    python phase1_consumer.py --once     # drain the queue and exit (good for testing)

Per object, in ONE streamed read:
  * SHA-256 of the whole object (computed here, at first sight)
  * whatever checksums S3 itself holds (Mail Manager writes get S3's default CRC64NVME, not
    SHA-256; if S3 does hold a SHA-256 it is compared with ours and a mismatch is flagged)
  * the correlation headers: Message-ID, In-Reply-To, References, X-Task-Id, X-Context-Id, Date

Privacy: subject and addresses are NOT recorded unless INCLUDE_ADDRESSES=1. Task and context ids
are expected to be opaque.

Event Log sink
  * default: append JSON lines to ./eventlog.jsonl (nothing blocks activation)
  * if EVENTLOG_URL is set: POST to it with header `yo-api: $YO_API_KEY`
  * to_event_log_input() is the ONE place to reshape the record to the real Event.Log input
    schema (I have not seen it).

Needs: sqs:ReceiveMessage/DeleteMessage, s3:GetObject + s3:GetObjectVersion, kms:Decrypt on the key.
Delivery is at-least-once: event_id is deterministic (bucket|key|versionId); dedupe downstream.
A message is deleted only after the sink succeeds; repeated failures go to the DLQ.
"""
import argparse
import base64
import hashlib
import importlib
import json
import os
import sys
import urllib.request
from datetime import datetime, timezone
from email import policy
from email.parser import BytesHeaderParser
from urllib.parse import unquote_plus

import boto3

REGION = os.environ.get("REGION", "us-east-1")
STATE_FILE = os.environ.get("STATE_FILE", ".phase1_state.json")
JSONL_PATH = os.environ.get("EVENTLOG_JSONL", "eventlog.jsonl")
EVENTLOG_URL = os.environ.get("EVENTLOG_URL")
INCLUDE_ADDRESSES = os.environ.get("INCLUDE_ADDRESSES") == "1"
SENT_PREFIX = os.environ.get("SENT_PREFIX", "raw/journal/")  # objects under this prefix are your SENT mail
GOVERNANCE_LABELS = [x for x in os.environ.get("GOVERNANCE_LABELS", "").split(",") if x]
CORRELATION_LOOKUP = os.environ.get("CORRELATION_LOOKUP")  # "module:function"
HEAD_BYTES = 256 * 1024
CHUNK = 1024 * 1024


# ---------------------------------------------------------------- sinks
def to_event_log_input(record: dict) -> dict:
    """Reshape the record for the Event.Log capability. Placeholder: wraps it in `payload`
    like the other capability inputs. Replace once the real schema is confirmed."""
    return {"payload": record, "governanceLabels": record.get("governanceLabels", [])}


class JsonlSink:
    def write(self, record: dict) -> None:
        with open(JSONL_PATH, "a", encoding="utf-8") as f:
            f.write(json.dumps(record, separators=(",", ":")) + "\n")
            f.flush()
            os.fsync(f.fileno())


class HttpSink:
    def write(self, record: dict) -> None:
        req = urllib.request.Request(
            EVENTLOG_URL,
            data=json.dumps(to_event_log_input(record)).encode(),
            headers={"Content-Type": "application/json", "yo-api": os.environ["YO_API_KEY"]},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=15):  # raises on HTTP errors
            pass


# ---------------------------------------------------------------- correlation
def ses_ref(header_value: str) -> str:
    """'<abc123@email.amazonses.com>' -> 'abc123'. ASSUMPTION (verify by test): the local part of
    the Message-ID SES assigns equals the MessageId its send call returned."""
    return header_value.strip().strip("<>").split("@")[0]


def load_lookup():
    if not CORRELATION_LOOKUP:
        return None
    mod, fn = CORRELATION_LOOKUP.split(":")
    return getattr(importlib.import_module(mod), fn)


def correlate(h: dict, lookup):
    if h.get("x_task_id"):
        return h["x_task_id"], "x-task-id"
    candidates = ([h["in_reply_to"]] if h.get("in_reply_to") else []) + list(reversed(h.get("references", [])))
    if lookup:
        for c in candidates:
            task = lookup(ses_ref(c))
            if task:
                return task, "in-reply-to-lookup"
    return None, "none"


# ---------------------------------------------------------------- one object
def fingerprint(s3, bucket, key, version_id):
    kwargs = {"Bucket": bucket, "Key": key, "ChecksumMode": "ENABLED"}
    if version_id:
        kwargs["VersionId"] = version_id
    resp = s3.get_object(**kwargs)
    h, head, size = hashlib.sha256(), bytearray(), 0
    for chunk in resp["Body"].iter_chunks(CHUNK):
        h.update(chunk)
        size += len(chunk)
        if len(head) < HEAD_BYTES:
            head.extend(chunk[: HEAD_BYTES - len(head)])
    s3_checksums = {k: v for k, v in resp.items() if k.startswith("Checksum")}
    return {
        "sha256": h.hexdigest(),
        "sha256_b64": base64.b64encode(h.digest()).decode(),
        "size": size,
        "head": bytes(head),
        "version_id": resp.get("VersionId") or version_id,
        "etag": resp.get("ETag"),
        "s3_checksums": s3_checksums,
    }


def parse_headers(head: bytes) -> dict:
    m = BytesHeaderParser(policy=policy.default).parsebytes(head)

    def g(name):
        v = m.get(name)
        return str(v).strip() if v is not None else None

    refs = g("References")
    out = {
        "message_id_header": g("Message-ID"),
        "in_reply_to": g("In-Reply-To"),
        "references": refs.split() if refs else [],
        "x_task_id": g("X-Task-Id"),
        "x_context_id": g("X-Context-Id"),
        "date": g("Date"),
    }
    if INCLUDE_ADDRESSES:
        out.update(subject=g("Subject"), from_=g("From"), to=g("To"))
    return out


def build_record(s3, rec: dict, lookup) -> dict:
    bucket = rec["s3"]["bucket"]["name"]
    key = unquote_plus(rec["s3"]["object"]["key"])
    version_id = rec["s3"]["object"].get("versionId")

    fp = fingerprint(s3, bucket, key, version_id)
    headers = parse_headers(fp["head"])
    task_id, method = correlate(headers, lookup)

    integrity = {"sha256_computed_here": fp["sha256"]}
    s3_sha = fp["s3_checksums"].get("ChecksumSHA256")
    if s3_sha:
        integrity["s3_sha256_matches"] = (s3_sha == fp["sha256_b64"])  # False = ALERT

    version = fp["version_id"]
    event_id = hashlib.sha256(f"{bucket}|{key}|{version}".encode()).hexdigest()
    sent = key.startswith(SENT_PREFIX)
    return {
        "eventType": "email.sent.captured" if sent else "email.received.archived",
        "direction": "sent" if sent else "received",
        "eventId": event_id,
        "occurredAt": rec.get("eventTime"),
        "recordedAt": datetime.now(timezone.utc).isoformat(),
        "source": "phase1-consumer",
        "pointer": {
            "bucket": bucket, "key": key, "versionId": version,
            "size": fp["size"], "etag": fp["etag"],
            "s3Checksums": fp["s3_checksums"], "integrity": integrity,
        },
        "message": {k: v for k, v in headers.items() if k not in ("x_task_id", "x_context_id")}
                   | {"xContextId": headers["x_context_id"]},
        "correlation": {"taskId": task_id, "method": method},
        "governanceLabels": GOVERNANCE_LABELS,
    }


# ---------------------------------------------------------------- loop
def run(once: bool) -> None:
    with open(STATE_FILE) as f:
        queue_url = json.load(f)["queue_url"]
    sqs = boto3.client("sqs", region_name=REGION)
    s3 = boto3.client("s3", region_name=REGION)
    sink = HttpSink() if EVENTLOG_URL else JsonlSink()
    lookup = load_lookup()

    while True:
        resp = sqs.receive_message(QueueUrl=queue_url, MaxNumberOfMessages=10, WaitTimeSeconds=20)
        msgs = resp.get("Messages", [])
        if not msgs and once:
            return
        for m in msgs:
            try:
                body = json.loads(m["Body"])
                for rec in body.get("Records", []):  # s3:TestEvent has no Records
                    if rec.get("eventName", "").startswith("ObjectCreated"):
                        record = build_record(s3, rec, lookup)
                        sink.write(record)
                        # one JSON line per event: in CloudWatch Logs, filter on eventId, taskId or messageIdHeader
                        print(json.dumps({
                            "level": "INFO", "msg": "logged",
                            "eventId": record["eventId"], "eventType": record["eventType"],
                            "key": record["pointer"]["key"], "versionId": record["pointer"]["versionId"],
                            "taskId": record["correlation"]["taskId"],
                            "messageIdHeader": record["message"].get("message_id_header"),
                            "sha256MatchesS3": record["pointer"]["integrity"].get("s3_sha256_matches"),
                        }), flush=True)
                sqs.delete_message(QueueUrl=queue_url, ReceiptHandle=m["ReceiptHandle"])
            except Exception as exc:  # leave it; visibility timeout -> retry -> DLQ
                print(json.dumps({"level": "ERROR", "msg": "will retry", "error": str(exc)}), file=sys.stderr, flush=True)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--once", action="store_true", help="drain the queue and exit")
    run(ap.parse_args().once)
