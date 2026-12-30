#!/usr/bin/env python3
"""send_one.py -- send one message through SES with the blind copy to the capture address, and log EmailSent.

    python send_one.py --to you@your-domain.example --subject "capture test" --text "hello"

It refuses any recipient outside OWN_DOMAINS and sends exactly one message per run. The send goes through
sent_log.send_and_log, so the EmailSent event carries the Message-ID that the stored blind copy will carry, and the
archive step finds it by that id.

Environment (set in the shell; nothing is read from a file):
  AWS_DEFAULT_REGION, TABLE_NAME (the events table), SYSTEM_ENTITY_ID (the actor on every event; see run_queue.py
  --new-entity), OWN_DOMAINS (comma-separated), SENDER (the From address), CAPTURE_BCC (the capture address),
  CONFIG_SET (an SES configuration set whose TlsPolicy is REQUIRE).

SEND_STORE_TABLE (optional, with SEND_STORE_DAYS, default 90) names the send store table of send-store-template.yaml. With it, the
SES id of the send is kept so a later bounce can be mapped back to it; without it the store is in memory and is lost when the
program ends. The EmailSent event is logged either way.
Prints the SES id and the event id, never a message body. An error from AWS is printed as AWS gives it, and may name an address.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import uuid

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import idmint  # noqa: E402
import sent_log  # noqa: E402
import stops  # noqa: E402
import transport_adapter as ta  # noqa: E402
import trusted_sender_service as tss  # noqa: E402

NEEDED = ("TABLE_NAME", "SYSTEM_ENTITY_ID", "OWN_DOMAINS", "SENDER", "CAPTURE_BCC", "CONFIG_SET")
SIMULATE = {"bounce": "bounce@simulator.amazonses.com", "complaint": "complaint@simulator.amazonses.com"}  # SES's own test mailboxes


def outside(addresses: list[str], own: list[str]) -> list[str]:
    """The addresses whose domain is not one of ours (a subdomain of an own domain counts as ours)."""
    bad = []
    for a in addresses:
        domain = a.rsplit("@", 1)[-1].strip().lower() if "@" in a else ""
        if not any(domain == d or domain.endswith("." + d) for d in own):
            bad.append(a)
    return bad


def main(argv=None, *, environ=None, ses_client=None, service=None, region: str | None = None, send_store=None) -> int:
    env = os.environ if environ is None else environ
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    who = ap.add_mutually_exclusive_group(required=True)
    who.add_argument("--to", nargs="+", help="one or more recipients, all in OWN_DOMAINS")
    who.add_argument("--simulate", choices=sorted(SIMULATE),
                     help="send to SES's test mailbox for a bounce or a complaint instead; needs SEND_STORE_TABLE")
    ap.add_argument("--subject", required=True)
    ap.add_argument("--text", required=True)
    a = ap.parse_args(argv)

    missing = [n for n in NEEDED if not env.get(n)]
    if missing:
        print(f"error: set {', '.join(missing)} (see the top of send_one.py)", file=sys.stderr)
        return 2
    own = [d.strip().lower() for d in env["OWN_DOMAINS"].split(",") if d.strip()]
    to = [SIMULATE[a.simulate]] if a.simulate else list(a.to)
    refused = outside([*(a.to or []), env["SENDER"]], own)
    if refused:
        print(f"error: {len(refused)} address(es) are outside OWN_DOMAINS; nothing was sent", file=sys.stderr)
        return 2
    if a.simulate and not (env.get("SEND_STORE_TABLE") or send_store):
        print("error: set SEND_STORE_TABLE; without it the notice cannot be matched to this send. Nothing was sent", file=sys.stderr)
        return 2

    try:
        if service is None:
            import boto3

            import dynamodb_store as ds
            with open(os.path.join(HERE, "..", "data-dictionary", "dictionary.source.json"), encoding="utf-8") as f:
                dictionary = json.load(f)
            store = ds.DynamoDBStore(boto3.client("dynamodb"), env["TABLE_NAME"])
            service = tss.TrustedSenderService(dictionary, store, None)
            region = region or boto3.session.Session().region_name
        if not region:
            print("error: set AWS_DEFAULT_REGION", file=sys.stderr)
            return 2
        if env.get("SEND_STORE_TABLE") and send_store is None:
            import boto3

            import dynamodb_send_store as dss
            send_store = dss.DynamoMappingStore(boto3.client("dynamodb"), env["SEND_STORE_TABLE"],
                                                int(env.get("SEND_STORE_DAYS") or dss.DEFAULT_DAYS))
        adapter = ta.SesAdapter(region, env["CONFIG_SET"], send_store or ta.InMemoryStore(), client=ses_client,
                                capture_bcc=env["CAPTURE_BCC"])
        message_id = idmint.mint_event_id()[0]            # a UUIDv7, which is the message-id format
        request = ta.SendRequest(task_id=str(uuid.uuid4()), message_id=message_id, idempotency_key=f"send-one|{message_id}",
                                 sender=env["SENDER"], to=to, subject=a.subject, text=a.text)
        request = stops.own_only(request, own, also=SIMULATE.values())
        sent, logged = sent_log.send_and_log(adapter, service, request, system_entity=env["SYSTEM_ENTITY_ID"], region=region)
    except Exception as exc:                              # the AWS client's own errors are short and carry no message text
        print(f"error: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1
    print(f"sent: SES id {sent.external_ref}; EmailSent {logged.get('event_id')} ({logged.get('status')})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
