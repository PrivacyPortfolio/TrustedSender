#!/usr/bin/env python3
"""unarchived.py -- list every EmailSent that has no SentEmailArchived for the same Message-ID.

    python unarchived.py [--grace-minutes 60]

Environment: TABLE_NAME (the events table) and AWS_DEFAULT_REGION, with your own AWS credentials.

Each line holds the time the send was logged (your local time zone, with its offset from UTC), how long is left to
archive its copy, the event id and the Message-ID. The archive step finds a send by its retry key, which the events
store keeps for seven days; after that a copy sent by TrustedSender is likely to be refused. Sends newer than the grace
period are counted, not listed: their copy may still be on its way.

It only reads, and it reads the log alone: it says that a copy was not archived, not why. Look in the capture queue
first, then in its dead-letter queue. The exit code is 0 whether or not anything is listed.

It scans the whole table, so it suits a table of up to a few thousand events.
"""
from __future__ import annotations

import argparse
import os
import sys
import time
from datetime import datetime, timezone, tzinfo
from typing import Optional

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import tail_events as te  # noqa: E402

MATCH_DAYS = 7          # dynamodb_store.DynamoDBStore's default idempotency_ttl_seconds


def _message_id(item: dict) -> Optional[str]:
    return item.get("evidence", {}).get("M", {}).get("rfcMessageId", {}).get("S")


def _when(item: dict) -> int:
    return int(item.get("recorded_at_ms", {}).get("N", 0))


def find(items: list[dict], now_ms: int, grace_ms: int) -> tuple[list[dict], int]:
    """(the sends without an archived copy, oldest first; how many more are still inside the grace period)."""
    archived = {_message_id(i) for i in items if i.get("type", {}).get("S") == "SentEmailArchived"} - {None}
    missing = [i for i in items if i.get("type", {}).get("S") == "EmailSent" and _message_id(i) not in archived]
    due = [i for i in missing if now_ms - _when(i) >= grace_ms]
    return sorted(due, key=_when), len(missing) - len(due)


def time_left(sent_ms: int, now_ms: int) -> str:
    left = sent_ms + MATCH_DAYS * 86_400_000 - now_ms
    if left <= 0:
        return f"past {MATCH_DAYS} days"
    hours = left // 3_600_000
    return f"{hours // 24}d {hours % 24}h left"


def main(argv=None, *, client=None, environ=None, now_ms: Optional[int] = None, tz: Optional[tzinfo] = None) -> int:
    env = os.environ if environ is None else environ
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--grace-minutes", type=int, default=60, help="do not list sends newer than this (default 60)")
    a = ap.parse_args(argv)
    if a.grace_minutes < 0:
        ap.error("--grace-minutes must be 0 or more")
    if not env.get("TABLE_NAME"):
        print("error: set TABLE_NAME (see the top of unarchived.py)", file=sys.stderr)
        return 2
    try:
        if client is None:
            import boto3
            client = boto3.client("dynamodb")
        items = te.scan_events(client, env["TABLE_NAME"])
    except Exception as exc:
        hints = {"NoRegionError": "set AWS_DEFAULT_REGION", "NoCredentialsError": "no AWS credentials found (try AWS_PROFILE)"}
        print(f"error: {hints.get(type(exc).__name__, f'{type(exc).__name__}: {exc}')}", file=sys.stderr)
        return 1
    now = time.time_ns() // 1_000_000 if now_ms is None else now_ms
    due, recent = find(items, now, a.grace_minutes * 60_000)
    for item in due:
        stamp = datetime.fromtimestamp(_when(item) / 1000, tz=timezone.utc).astimezone(tz)
        print(f"{stamp:%Y-%m-%d %H:%M:%S%z}  {time_left(_when(item), now):<11}  {item['pk']['S'].removeprefix('EVENT#')}  "
              f"{_message_id(item) or 'no Message-ID, so it cannot be matched'}")
    sends = sum(i.get("type", {}).get("S") == "EmailSent" for i in items)
    print(f"{sends} EmailSent, {len(due)} without an archived copy, {recent} more too recent to tell")
    return 0


if __name__ == "__main__":
    sys.exit(main())
