#!/usr/bin/env python3
"""tail_events.py -- show the most recent events in the events table, oldest first, with readable times.

    python tail_events.py [-n 10] [--type EmailSent]

Environment: TABLE_NAME (the events table) and AWS_DEFAULT_REGION, with your own AWS credentials.

Each line holds the time (your local time zone, with its offset from UTC), the event type, the event id and, where the
event carries one, the Message-ID (evidence.rfcMessageId). Nothing else from an event is read or printed.

It scans the whole table and sorts here, so it suits a table of up to a few thousand events.
"""
from __future__ import annotations

import argparse
import os
import sys
from datetime import datetime, timezone, tzinfo
from typing import Optional

PROJECTION = "pk, #t, recorded_at_ms, evidence.rfcMessageId"


def scan_events(client, table: str, type_filter: Optional[str] = None) -> list[dict]:
    """Every event row (not the retry-key rows), in raw DynamoDB form, pages followed."""
    kw = {"TableName": table, "ProjectionExpression": PROJECTION, "ExpressionAttributeNames": {"#t": "type"},
          "FilterExpression": "begins_with(pk, :e)", "ExpressionAttributeValues": {":e": {"S": "EVENT#"}}}
    if type_filter:
        kw["FilterExpression"] += " AND #t = :ty"
        kw["ExpressionAttributeValues"][":ty"] = {"S": type_filter}
    items, start = [], None
    while True:
        page = client.scan(**kw, **({"ExclusiveStartKey": start} if start else {}))
        items += page.get("Items", [])
        start = page.get("LastEvaluatedKey")
        if not start:
            return items


def rows(items: list[dict], count: int, tz: Optional[tzinfo] = None) -> list[str]:
    """The last `count` events, oldest first, one line each."""
    def when(item) -> int:
        return int(item.get("recorded_at_ms", {}).get("N", 0))

    out = []
    for item in sorted(items, key=when)[-count:]:
        stamp = datetime.fromtimestamp(when(item) / 1000, tz=timezone.utc).astimezone(tz)
        message = item.get("evidence", {}).get("M", {}).get("rfcMessageId", {}).get("S", "-")
        out.append(f"{stamp:%Y-%m-%d %H:%M:%S%z}  {item.get('type', {}).get('S', '?'):<18} "
                   f"{item['pk']['S'].removeprefix('EVENT#')}  {message}")
    return out


def main(argv=None, *, client=None, environ=None, tz: Optional[tzinfo] = None) -> int:
    env = os.environ if environ is None else environ
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("-n", type=int, default=10, help="how many events to show (default 10)")
    ap.add_argument("--type", help="only events of this type, for example EmailSent")
    a = ap.parse_args(argv)
    if a.n < 1:
        ap.error("-n must be at least 1")
    if not env.get("TABLE_NAME"):
        print("error: set TABLE_NAME (see the top of tail_events.py)", file=sys.stderr)
        return 2
    try:
        if client is None:
            import boto3
            client = boto3.client("dynamodb")
        lines = rows(scan_events(client, env["TABLE_NAME"], a.type), a.n, tz)
    except Exception as exc:
        hints = {"NoRegionError": "set AWS_DEFAULT_REGION", "NoCredentialsError": "no AWS credentials found (try AWS_PROFILE)"}
        print(f"error: {hints.get(type(exc).__name__, f'{type(exc).__name__}: {exc}')}", file=sys.stderr)
        return 1
    print("\n".join(lines) if lines else "no events")
    return 0


if __name__ == "__main__":
    sys.exit(main())
