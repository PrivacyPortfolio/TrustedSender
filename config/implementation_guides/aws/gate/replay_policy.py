#!/usr/bin/env python3
"""replay_policy.py -- find decided mail-policy changes the gateway never got, and apply them.

The events stream gives up on a MailPolicyChanged after a few tries (and the dead-letter alarm goes off). Applying is safe to
repeat: a change that was already handled is logged once and skipped, and an older change arriving after a newer one is
recorded as superseded. So this script does what the stream would have done, for the changes that have no MailPolicyApplied.

    python replay_policy.py                     # list them (dry run); reads the events table, changes nothing
    python replay_policy.py --apply             # apply them, oldest first, as the stream would have
    python replay_policy.py --apply --since 2026-12-01
    python replay_policy.py --apply --event-id 0192...   # one named change, applied or not

Run with the applier's environment (see applier_app.py: EVENTS_TABLE, STATE_TABLE, POLICY_BUCKET, SYSTEM_ENTITY_ID, GATE_*,
MAIL_BUCKET, NOTIFICATION_TOPIC_ARN) and credentials that can do what the applier's role can, plus dynamodb:Scan on the events
table (no Lambda role has Scan). The scan reads the whole table; --since narrows what it returns, not what it reads.
Output is event ids, policy kinds and outcomes only. Exit status: 0 done, 2 stopped at a transient error (run it again),
3 some change ended as 'failed' (the gateway does not match what was decided).
After a clean run, empty the dead-letter queue by hand; its alarm clears when it is empty.
"""
from __future__ import annotations

import argparse
import datetime
import os
import sys
import uuid

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "..", "..", "code", "TrustedSenderService"))
import applier_app  # noqa: E402
import mailmanager_policy_adapter as mm  # noqa: E402
import policy_adapter as pa  # noqa: E402


def since_bound(day: str) -> str:
    """The smallest UUIDv7 text for a UTC date or date-time: every event id minted at or after it sorts at or above it."""
    when = datetime.datetime.fromisoformat(day)
    if when.tzinfo is None:
        when = when.replace(tzinfo=datetime.timezone.utc)
    ms = (when - datetime.datetime(1970, 1, 1, tzinfo=datetime.timezone.utc)) // datetime.timedelta(milliseconds=1)
    return str(uuid.UUID(bytes=ms.to_bytes(6, "big") + bytes([0x70, 0x00, 0x80]) + bytes(7)))


def find_unapplied(ddb, events_table: str, implementation: str = mm.IMPLEMENTATION, since: str | None = None) -> list[str]:
    """Event ids of MailPolicyChanged with no MailPolicyApplied from this implementation, oldest first. Scans the table."""
    kwargs = {"TableName": events_table, "ExpressionAttributeNames": {"#t": "type"},
              "ExpressionAttributeValues": {":c": {"S": pa.CHANGED}, ":a": {"S": pa.APPLIED}},
              "FilterExpression": "#t IN (:c, :a)", "ProjectionExpression": "event_id, #t, evidence.changedEventId, evidence.implementation"}
    if since:
        kwargs["FilterExpression"] += " AND event_id >= :since"
        kwargs["ExpressionAttributeValues"][":since"] = {"S": since}
    changed, handled = set(), set()
    for page in ddb.get_paginator("scan").paginate(**kwargs):
        for item in page["Items"]:
            if item["type"]["S"] == pa.CHANGED:
                changed.add(item["event_id"]["S"])
            else:
                ev = item.get("evidence", {}).get("M", {})
                if ev.get("implementation", {}).get("S") == implementation and "changedEventId" in ev:
                    handled.add(ev["changedEventId"]["S"])
    return sorted(changed - handled)


def replay(applier, store, event_ids: list[str], *, apply: bool, out=print) -> int:
    """0 done, 2 stopped at a transient error, 3 some change ended 'failed'."""
    if not event_ids:
        out("nothing to replay: every MailPolicyChanged has a MailPolicyApplied")
        return 0
    failed = 0
    for n, event_id in enumerate(event_ids, 1):
        record = store.get(event_id)
        kind = (record or {}).get("evidence", {}).get("policyKind")
        if not apply:
            out(f"would apply {event_id} ({kind})")
            continue
        try:
            receipt = applier.handle(record)
        except pa.TransientError as exc:
            out(f"stopped at {event_id} ({kind}): transient error, {type(exc).__name__}; {len(event_ids) - n + 1} left; run it again")
            return 2
        logged = store.get(receipt["event_id"]) if receipt and receipt.get("event_id") else None
        evidence = (logged or {}).get("evidence", {})
        outcome = evidence.get("outcome", "already logged")
        failed += outcome == "failed"
        out(f"{event_id} ({kind}): {outcome}" + (f", {evidence['reasonCode']}" if evidence.get("reasonCode") else ""))
    out(f"{'applied' if apply else 'would apply'} {len(event_ids)}" + ("" if apply else "; run again with --apply"))
    return 3 if failed else 0


def main(argv=None, *, build=applier_app.from_env, ddb=None, events_table: str | None = None, out=print) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--apply", action="store_true", help="apply them; without it nothing at the gateway changes")
    ap.add_argument("--event-id", action="append", default=[], help="replay this MailPolicyChanged instead of looking (repeatable)")
    ap.add_argument("--since", help="only events from this UTC date or date-time (2026-12-01)")
    ap.add_argument("--max", type=int, default=50, help="stop before replaying more than this many (default 50)")
    args = ap.parse_args(argv)
    applier, store = build()
    if args.event_id:
        for event_id in args.event_id:
            record = store.get(event_id)
            if not record or record.get("type") != pa.CHANGED:
                out(f"{event_id}: not a MailPolicyChanged in this table")
                return 1
        ids = sorted(set(args.event_id))
    else:
        if ddb is None:  # pragma: no cover - needs AWS
            import boto3
            ddb = boto3.client("dynamodb")
        ids = find_unapplied(ddb, events_table or os.environ["EVENTS_TABLE"],
                             since=since_bound(args.since) if args.since else None)
    if len(ids) > args.max:
        out(f"{len(ids)} changes are unapplied, more than --max {args.max}; check why before raising it")
        return 1
    return replay(applier, store, ids, apply=args.apply, out=out)


if __name__ == "__main__":
    sys.exit(main())
