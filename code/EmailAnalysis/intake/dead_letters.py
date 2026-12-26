#!/usr/bin/env python3
"""dead_letters.py -- look at a dead-letter queue, and empty it once you have looked.

    python dead_letters.py --queue-url <url>                  # counts, and what is in it (up to 10 messages)
    python dead_letters.py --queue-url <url> --purge --yes    # delete every message in it

Looking prints, for each message, the SQS message id, how many times it was received, and the SES message id from the
notice (which is the name of the stored copy under its folder in the bucket). It prints no address and no body.
Looking hides each message for no time at all, so nothing is removed and the messages stay where they were.

--purge deletes every message, with no way back, and needs --yes. It refuses any queue whose name does not contain
"DeadLetter", so the main queue cannot be emptied by mistake. SQS allows one purge a minute per queue.
"""
from __future__ import annotations

import argparse
import json
import sys


def ses_id(body: str) -> str:
    """The SES message id inside an SNS-wrapped SES notice, or '?' when the body is not that."""
    try:
        return json.loads(json.loads(body)["Message"])["mail"]["messageId"]
    except Exception:
        return "?"


def main(argv=None, *, client=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--queue-url", required=True)
    ap.add_argument("--purge", action="store_true", help="delete every message in the queue")
    ap.add_argument("--yes", action="store_true", help="confirm --purge")
    a = ap.parse_args(argv)
    if not a.queue_url.startswith("https://sqs."):
        ap.error("--queue-url must be an SQS queue URL (https://sqs....)")
    name = a.queue_url.rstrip("/").rsplit("/", 1)[-1]
    if a.purge and "DeadLetter" not in name:
        print("error: refusing to purge a queue whose name does not contain DeadLetter; nothing was deleted", file=sys.stderr)
        return 2
    try:
        if client is None:
            import boto3
            client = boto3.client("sqs")
        counts = client.get_queue_attributes(QueueUrl=a.queue_url, AttributeNames=[
            "ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible"])["Attributes"]
        waiting = int(counts["ApproximateNumberOfMessages"]) + int(counts["ApproximateNumberOfMessagesNotVisible"])
        print(f"{name}: about {waiting} message(s)")
        if a.purge:
            if not a.yes:
                print("error: --purge deletes about %d message(s) for good; add --yes to go ahead" % waiting, file=sys.stderr)
                return 2
            client.purge_queue(QueueUrl=a.queue_url)
            print("purged")
            return 0
        got = client.receive_message(QueueUrl=a.queue_url, MaxNumberOfMessages=10, VisibilityTimeout=0,
                                     AttributeNames=["ApproximateReceiveCount"]).get("Messages", [])
        for m in got:
            print(f"  {m['MessageId']}  received {m.get('Attributes', {}).get('ApproximateReceiveCount', '?')}x  SES {ses_id(m['Body'])}")
        if waiting and not got:
            print("  (none shown this time; try again in a minute)")
    except Exception as exc:
        hints = {"NoRegionError": "set AWS_DEFAULT_REGION", "NoCredentialsError": "no AWS credentials found (try AWS_PROFILE)",
                 "PurgeQueueInProgress": "a purge ran in the last minute; wait and try again"}
        print(f"error: {hints.get(type(exc).__name__, f'{type(exc).__name__}: {exc}')}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
