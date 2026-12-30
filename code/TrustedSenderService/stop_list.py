#!/usr/bin/env python3
"""stop_list: look at, stop or resume the Host's mail to one address. Run by whoever runs the installation, with their AWS login.

    python stop_list.py show   someone@example.com --registry TABLE --events TABLE --system ENTITY_ID --hash-key-secret ARN
    python stop_list.py stop   ...
    python stop_list.py resume ...

Resume is for somebody who asked the Host for its mail again. It is a person's decision: no API route does it and no agent may. What the
Host stops here covers every message, those of the TrustedSender Program included. An address that a phishing complaint closed is not on
this list, and resuming does not open it."""
import argparse
import json
import os
import sys

import trusted_sender_service as tss


def main(argv=None, client=None, secrets=None) -> int:
    import registry as rg
    import stops
    from dynamodb_store import DynamoDBStore
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("what", choices=("show", "stop", "resume"))
    ap.add_argument("address")
    for name in ("registry", "events", "system", "hash-key-secret"):
        ap.add_argument(f"--{name}", required=True)
    args = ap.parse_args(argv)
    if client is None:  # pragma: no cover - needs AWS
        import boto3
        client, secrets = boto3.client("dynamodb"), boto3.client("secretsmanager")
    with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "data-dictionary", "dictionary.source.json"), encoding="utf-8") as f:
        service = tss.TrustedSenderService(json.load(f), DynamoDBStore(client, args.events), None)
    people = rg.Registry(rg.DynamoItems(client, args.registry), rg.hash_key({"HASH_KEY_SECRET": args.hash_key_secret}, secrets))
    listed = stops.Stops(people, service, args.system)
    try:
        address = rg.normalize(args.address)[1]
    except ValueError as e:
        print(f"Not done: {e}.")
        return 1
    if args.what == "stop":
        listed.stop(people.resolve_or_create(address), None, "owner")
    elif args.what == "resume":
        listed.resume_by_host(address)
    row = listed.stopped(address)
    print(f"Stopped since {row['at']}, reason: {row['reason']}." if row else "Not stopped.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
