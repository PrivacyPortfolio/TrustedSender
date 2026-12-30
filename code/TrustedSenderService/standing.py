#!/usr/bin/env python3
"""standing: suspend a TrustedSender's registration, or give it back. Run by whoever runs the installation, with their AWS login.

    python standing.py suspend   <trusted-sender-id> --registry TABLE --events TABLE --system ENTITY_ID
    python standing.py reinstate <trusted-sender-id> --registry TABLE --events TABLE --system ENTITY_ID

A TrustedSender in good standing is never locked out: no list and no complaint blocks mail that is really theirs. This is the one way for the
Host to end that, so it belongs to a person. No API route does it and no agent may. From then on their mail is judged like anybody's."""
import argparse
import json
import os
import sys
import uuid

import trusted_sender_service as tss

MOVES = {"suspend": ("accepted", "suspended"), "reinstate": ("suspended", "accepted")}


class NotPossible(Exception):
    pass


def move(registry, service, system: str, what: str, tsid: str) -> str:
    """Returns the event-id. It is logged first: if the change then fails, doing it again logs it again and finishes it."""
    before, after = MOVES[what]
    try:
        now = registry.status(tsid)
    except KeyError:
        raise NotPossible("no such trusted-sender-id") from None
    if now != before:
        raise NotPossible(f"the registration is {now}, and only one that is {before} can become {after}")
    event_id = service.process_event({
        "type": "RegistrationStatusChanged", "idempotency_key": f"{what}:{tsid}:{uuid.uuid4()}", "actor_type": "system", "actor": system, "acted_for": system,
        "program": tsid, "evidence": {"fromStatus": before, "toStatus": after, "reason": "host-decision"}}, principal=tss.Principal(system, "system"))["event_id"]
    registry.set_status(tsid, after)
    return event_id


def main(argv=None, client=None) -> int:
    import registry as rg
    from dynamodb_store import DynamoDBStore
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("what", choices=sorted(MOVES))
    ap.add_argument("trusted_sender_id")
    for name in ("registry", "events", "system"):
        ap.add_argument(f"--{name}", required=True)
    args = ap.parse_args(argv)
    if client is None:  # pragma: no cover - needs AWS
        import boto3
        client = boto3.client("dynamodb")
    with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "data-dictionary", "dictionary.source.json"), encoding="utf-8") as f:
        dictionary = json.load(f)
    # a status is found by its trusted-sender-id, so the key that finds addresses is not needed
    people = rg.Registry(rg.DynamoItems(client, args.registry), b"not used")
    service = tss.TrustedSenderService(dictionary, DynamoDBStore(client, args.events), None)
    try:
        print(f"{MOVES[args.what][1]}. The event is {move(people, service, args.system, args.what, args.trusted_sender_id)}")
    except NotPossible as e:
        print(f"Not done: {e}.")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
