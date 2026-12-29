#!/usr/bin/env python3
"""run_queue.py -- run a queue-fed handler on your own machine, until it is deployed as a Lambda.

    python run_queue.py --new-entity                      # print a fresh system entity id for SYSTEM_ENTITY_ID
    python run_queue.py --handler sent_archive --queue-url <url> [--max-messages 100] [--watch]

It reads messages from the queue with your AWS credentials, hands each batch to the same handler the Lambda would run,
and deletes only the messages the handler accepted. A message the handler refuses stays in the queue, comes back after the
queue's visibility timeout, and after the queue's maximum receives moves to its dead-letter queue.

It stops when the queue is empty or after --max-messages, unless --watch keeps it polling until you press Ctrl+C. Try
--max-messages 1 first: the events it writes are never edited or deleted.

Handlers and the environment each one needs (set them in the shell; nothing is read from a file):
  sent_archive    TABLE_NAME, SYSTEM_ENTITY_ID, SENT_BUCKET, SENT_PREFIX, OWN_DOMAINS, DICTIONARY_PATH
  classify_chain  TABLE_NAME, SYSTEM_ENTITY_ID, OWNER_ENTITY_ID, RAW_BUCKET, RAW_PREFIX, STATE_TABLE, POLICY_BUCKET,
                  REGISTRY_TABLE, REQUESTS_TABLE, HASH_KEY, OWN_DOMAINS, RULES_BUCKET (and see classify_chain.py)
SYSTEM_ENTITY_ID must stay the same from one run to the next: it is the actor on every event this program logs.

It prints counts and short reasons only. It never prints a message body, an address or a key.
"""
from __future__ import annotations

import argparse
import importlib
import json
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

HANDLERS = {"sent_archive": "sent_archive", "classify_chain": "classify_chain", "feedback_log": "feedback_log"}


def lambda_event(messages: list[dict]) -> dict:
    """SQS messages in the shape a Lambda event source delivers them."""
    return {"Records": [{"messageId": m["MessageId"], "receiptHandle": m["ReceiptHandle"], "body": m["Body"],
                         "attributes": m.get("Attributes", {}), "eventSource": "aws:sqs"} for m in messages]}


RETRY_AFTER = 60       # seconds a refused message is held back, so one run does not receive it again and again


def _hold_back(sqs, queue_url, messages, seconds=RETRY_AFTER):
    for m in messages:
        sqs.change_message_visibility(QueueUrl=queue_url, ReceiptHandle=m["ReceiptHandle"], VisibilityTimeout=seconds)


def poll_once(sqs, queue_url: str, handler, *, wait_seconds: int = 20, max_batch: int = 10, log=print) -> dict:
    """One receive, one handler call, one delete. Returns {'received', 'deleted', 'failed'}. Every receive counts toward
    the queue's maximum receives, so what the handler refuses is held back and what it raises on too."""
    got = sqs.receive_message(QueueUrl=queue_url, MaxNumberOfMessages=max_batch, WaitTimeSeconds=wait_seconds,
                              AttributeNames=["ApproximateReceiveCount"]).get("Messages", [])
    if not got:
        return {"received": 0, "deleted": 0, "failed": 0}
    try:
        failed_ids = {f["itemIdentifier"] for f in handler(lambda_event(got)).get("batchItemFailures", [])}
    except Exception as exc:                       # a Lambda that raises retries the whole batch; so does this
        log(f"batch of {len(got)} not accepted: {type(exc).__name__}")
        _hold_back(sqs, queue_url, got)
        return {"received": len(got), "deleted": 0, "failed": len(got)}
    ok = [m for m in got if m["MessageId"] not in failed_ids]
    _hold_back(sqs, queue_url, [m for m in got if m["MessageId"] in failed_ids])
    if ok:
        sqs.delete_message_batch(QueueUrl=queue_url, Entries=[{"Id": str(n), "ReceiptHandle": m["ReceiptHandle"]}
                                                               for n, m in enumerate(ok)])
    return {"received": len(got), "deleted": len(ok), "failed": len(got) - len(ok)}


def run(sqs, queue_url: str, handler, *, max_messages: int = 100, watch: bool = False, wait_seconds: int = 20,
        log=print) -> dict:
    total = {"received": 0, "deleted": 0, "failed": 0}
    while watch or total["received"] < max_messages:
        batch = poll_once(sqs, queue_url, handler, wait_seconds=wait_seconds,
                          max_batch=min(10, max_messages - total["received"]) if not watch else 10, log=log)
        for k in total:
            total[k] += batch[k]
        if batch["received"]:
            log(f"received {batch['received']}, accepted {batch['deleted']}, left in the queue {batch['failed']}")
        elif not watch:
            break
    return total


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--handler", choices=sorted(HANDLERS))
    ap.add_argument("--queue-url")
    ap.add_argument("--max-messages", type=int, default=100)
    ap.add_argument("--watch", action="store_true", help="keep polling until Ctrl+C")
    ap.add_argument("--new-entity", action="store_true", help="print a new system entity id and stop")
    a = ap.parse_args(argv)
    if a.new_entity:
        sys.path.insert(0, os.path.join(HERE, "..", "..", "TrustedSenderService"))
        import idmint
        print(idmint.mint_entity_id())
        return 0
    if not (a.handler and a.queue_url):
        ap.error("--handler and --queue-url are required")
    if not a.queue_url.startswith("https://sqs."):
        ap.error("--queue-url must be an SQS queue URL (https://sqs....)")
    if a.max_messages < 1:
        ap.error("--max-messages must be at least 1")
    try:
        built = importlib.import_module(HANDLERS[a.handler]).build_from_env()
    except KeyError as exc:
        print(f"error: the environment variable {exc.args[0]} is not set (see the top of run_queue.py)", file=sys.stderr)
        return 2
    except Exception as exc:                       # no region or no credentials arrive here, from the AWS client
        hints = {"NoRegionError": "set AWS_DEFAULT_REGION", "NoCredentialsError": "no AWS credentials found (try AWS_PROFILE)"}
        print(f"error: {hints.get(type(exc).__name__, type(exc).__name__)}", file=sys.stderr)
        return 2
    import boto3
    try:
        total = run(boto3.client("sqs"), a.queue_url, built.handler, max_messages=a.max_messages, watch=a.watch)
    except KeyboardInterrupt:
        print("stopped")
        return 0
    print(f"done: received {total['received']}, accepted {total['deleted']}, left in the queue {total['failed']}")
    return 1 if total["failed"] else 0


if __name__ == "__main__":
    sys.exit(main())
