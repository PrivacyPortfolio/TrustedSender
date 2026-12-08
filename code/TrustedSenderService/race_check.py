"""race_check: prove on REAL DynamoDB that racing retries create exactly one event.

NOT RUN in the environment where this was written (no AWS access). moto cannot stand in for it: it does not apply
transactions atomically under threads. Run it once against a dev account before relying on the store.

    python race_check.py --create --table ts-race-check          # makes a temp table, runs, deletes it
    python race_check.py --table existing-dev-table --rounds 20  # uses a table made by dynamodb_store.create_table

Each round fires --threads simultaneous record_event calls with the SAME key and different candidate event ids.
It passes when, every round, exactly one call reports created, all calls agree on the same event id, the retry
binding exists, and exactly ONE of the candidate events exists in the table: every losing transaction must have
written nothing (that is what atomic means). Transaction conflicts that survive the store's own
retries are counted, not failed: in production the caller's retry resolves them.
"""
from __future__ import annotations

import argparse
import sys
import threading
import uuid

import boto3
from botocore.exceptions import ClientError

import dynamodb_store as ds
import idmint


def one_round(store, client, table, threads):
    key = f"race-{uuid.uuid4()}"
    results, errors, candidates = [], [], []
    barrier = threading.Barrier(threads)

    def go():
        eid, ms = idmint.mint_event_id()
        record = {"event_id": eid, "recorded_at_ms": ms, "type": "RaceCheck", "evidence": {}}
        candidates.append(eid)
        barrier.wait()
        try:
            results.append(store.record_event(key, "fp", record))
        except ClientError as exc:
            errors.append(exc.response["Error"]["Code"])

    ts = [threading.Thread(target=go) for _ in range(threads)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    created = [r for r in results if r[2]]
    ids = {r[0] for r in results}
    bound = client.get_item(TableName=table, Key={"pk": {"S": f"IDEM#{key}"}}, ConsistentRead=True).get("Item")
    existing = [e for e in candidates
                if client.get_item(TableName=table, Key={"pk": {"S": f"EVENT#{e}"}}, ConsistentRead=True).get("Item")]
    ok = (len(created) == 1 and len(ids) == 1 and bound is not None and bound["event_id"]["S"] in ids
          and len(existing) == 1 and existing[0] in ids)
    return ok, len(created), len(existing), errors


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--table", required=True)
    ap.add_argument("--create", action="store_true", help="create the table first and delete it afterwards")
    ap.add_argument("--threads", type=int, default=8)
    ap.add_argument("--rounds", type=int, default=10)
    ap.add_argument("--region")
    a = ap.parse_args()
    client = boto3.client("dynamodb", region_name=a.region)
    if a.create:
        ds.create_table(client, a.table)
    try:
        store = ds.DynamoDBStore(client, a.table)
        bad, conflicts = 0, 0
        for n in range(1, a.rounds + 1):
            ok, created, ids, errors = one_round(store, client, a.table, a.threads)
            conflicts += len(errors)
            print(f"round {n}: created={created} events_in_table={ids} unresolved_conflicts={len(errors)} {'ok' if ok else 'FAIL'}")
            bad += 0 if ok else 1
        print("PASS" if not bad else f"FAIL: {bad} of {a.rounds} rounds", f"(conflicts surfaced to callers: {conflicts})")
        return 1 if bad else 0
    finally:
        if a.create:
            client.delete_table(TableName=a.table)


if __name__ == "__main__":
    sys.exit(main())
