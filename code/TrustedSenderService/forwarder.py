"""forwarder: publishes logged events downstream. Two entry points, one safety net.

  handler(event, context)         triggered by the events table's DynamoDB stream (inserts of event items only)
  sweeper_handler(event, context) scheduled (e.g. every 5 minutes); republishes events still unpublished

THE TABLE IS THE TRUTH, NOT THE STREAM. An event is "unpublished" until it is delivered downstream and marked.
The stream is only a fast trigger. If it loses a record (its retention is 24 hours, retries are bounded, the
on-failure destination gets metadata about the failed batch rather than the event), the sweeper still finds the
event in the table's unpublished index. Nothing can be stuck in a queue; it can only be late, and lateness is
measured (the sweep log line reports the age of the oldest unpublished event).

Three kinds of failure, three behaviors:
  * downstream trouble (Kafka down, DynamoDB throttled): report the first failed record in batchItemFailures and
    stop the batch. Lambda retries from that record, within the mapping's retry limits (see
    config/implementation_guides/aws/forwarder-event-source-mapping.json). The sweeper stops at the first such failure so it never hammers a
    downstream that is down.
  * a poison event (the event itself cannot be turned into a public projection): retrying can never help, so it is
    logged as poison_event, left unpublished and SKIPPED. It does not block the rest of the batch or the sweep, and
    the sweeper reports a poison count so an alarm can fire. After a fix is deployed the sweeper delivers it.
  * a record that is not an event insert (retry bindings, updates, TTL deletions): ignored.

Delivery is at-least-once: a retry can resend an event, so consumers dedupe on event_id. Before publishing the
forwarder re-reads the event and skips it if it is already published, which removes most duplicates.

The log line for a forwarded event carries only event_id, type and program; the log never holds the internal record.
"""
from __future__ import annotations

import json
import os
import time
from typing import Callable

from dynamodb_store import record_from_image
from trusted_sender_service import EventStore, Publisher, public_projection


class PoisonEvent(Exception):
    """This event can never be published as it stands; retrying will not help."""


def _json_line(line: dict) -> None:
    print(json.dumps(line, separators=(",", ":"), sort_keys=True))  # Lambda sends stdout to CloudWatch Logs


class Forwarder:
    def __init__(self, dictionary: dict, store: EventStore, publisher: Publisher,
                 log: Callable[[dict], None] | None = None, clock: Callable[[], int] | None = None):
        self._d = dictionary
        self._store = store
        self._pub = publisher
        self._log = log or _json_line
        self._clock = clock or (lambda: time.time_ns() // 1_000_000)

    # ------------------------------------------------------------------ stream path
    def handle_stream(self, stream_event: dict) -> dict:
        """Returns {"batchItemFailures": [...]}. Needs ReportBatchItemFailures on the event source mapping."""
        failures: list[dict] = []
        for r in stream_event.get("Records", []):
            image = (r.get("dynamodb") or {}).get("NewImage")
            if r.get("eventName") != "INSERT" or not image or image.get("kind", {}).get("S") != "event":
                continue                                    # the mapping filter already drops these; belt and braces
            event_id = image.get("event_id", {}).get("S")
            try:
                self.forward(event_id)
            except PoisonEvent as exc:
                self._log({"level": "error", "msg": "poison_event", "event_id": event_id, "error": str(exc)})
            except Exception as exc:
                seq = r["dynamodb"]["SequenceNumber"]
                self._log({"level": "error", "msg": "forward_failed", "event_id": event_id,
                           "error": type(exc).__name__, "sequence": seq})
                failures.append({"itemIdentifier": seq})
                break                                       # keep order: Lambda retries from this record
        return {"batchItemFailures": failures}

    def forward(self, event_id: str) -> str:
        """Publish one event if it is not yet published. Returns published | skipped | missing."""
        rec = self._store.get(event_id)
        if rec is None:
            self._log({"level": "warn", "msg": "event_missing", "event_id": event_id})
            return "missing"
        if rec["published"]:
            self._log({"level": "info", "msg": "already_published", "event_id": event_id})
            return "skipped"
        try:
            projection = public_projection(self._d, rec)
        except Exception as exc:
            raise PoisonEvent(f"{type(exc).__name__}: {exc}") from exc
        self._pub.publish(projection)                       # downstream errors propagate: they are retryable
        self._store.mark_published(event_id)
        line = {"level": "info", "msg": "event_forwarded", "event_id": projection["event_id"], "type": projection["type"]}
        if "program" in projection:
            line["program"] = projection["program"]
        self._log(line)
        return "published"

    # ------------------------------------------------------------------ safety net
    def sweep(self, grace_ms: int = 300_000, limit: int = 100) -> dict:
        """Republish events unpublished for longer than grace_ms. Run on a schedule.

        grace_ms keeps the sweeper out of the stream's way: it only touches events the fast path has had time to
        deliver. Oldest events come first; see the summary's oldest_age_ms for how late the pipeline is running."""
        now = self._clock()
        cutoff = now - grace_ms
        pending = self._store.unpublished(limit)
        summary = {"republished": 0, "failed": 0, "poison": 0, "waiting": 0,
                   "oldest_age_ms": (now - pending[0]["recorded_at_ms"]) if pending else 0}
        for rec in pending:
            if rec["recorded_at_ms"] > cutoff:
                summary["waiting"] += 1                     # young enough that the stream path may still deliver it
                continue
            try:
                if self.forward(rec["event_id"]) == "published":
                    summary["republished"] += 1
            except PoisonEvent as exc:
                summary["poison"] += 1
                self._log({"level": "error", "msg": "poison_event", "event_id": rec["event_id"], "error": str(exc)})
            except Exception as exc:
                summary["failed"] += 1
                self._log({"level": "error", "msg": "sweep_failed", "event_id": rec["event_id"], "error": type(exc).__name__})
                break                                       # the downstream is probably down: stop, do not hammer it
        self._log({"level": "info", "msg": "sweep", **summary})
        return summary


# ---------------------------------------------------------------------- Lambda entry points (glue, not unit tested)
_forwarder: Forwarder | None = None


def build_from_env() -> Forwarder:
    """TABLE_NAME, KAFKA_TOPIC and KAFKA_CONFIG (JSON producer settings, no secrets) come from the environment;
    DICTIONARY_PATH defaults to the dictionary.source.json packaged with the function. Kafka credentials and MSK
    authentication belong in the integration guide for your Kafka setup."""
    import boto3
    from confluent_kafka import Producer

    from dynamodb_store import DynamoDBStore
    from kafka_publisher import KafkaPublisher

    with open(os.environ.get("DICTIONARY_PATH", "dictionary.source.json"), encoding="utf-8") as f:
        dictionary = json.load(f)
    store = DynamoDBStore(boto3.client("dynamodb"), os.environ["TABLE_NAME"])
    producer = Producer({"enable.idempotence": True, "acks": "all", **json.loads(os.environ["KAFKA_CONFIG"])})
    return Forwarder(dictionary, store, KafkaPublisher(producer, os.environ["KAFKA_TOPIC"]))


def _get() -> Forwarder:
    global _forwarder
    if _forwarder is None:
        _forwarder = build_from_env()   # built on first use, so importing this module needs no Kafka or AWS
    return _forwarder


def handler(event, context=None):
    return _get().handle_stream(event)


def sweeper_handler(event=None, context=None):
    return _get().sweep(grace_ms=int(os.environ.get("SWEEP_GRACE_SECONDS", "300")) * 1000,
                        limit=int(os.environ.get("SWEEP_LIMIT", "100")))
