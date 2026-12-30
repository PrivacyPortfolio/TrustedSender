#!/usr/bin/env python3
"""address_list: everything that counts for one address, in both directions, and the changes that only a person of the Host's makes.

    python address_list.py show   someone@example.com --stack ts-api
    python address_list.py stop   ...     no more mail from the Host to this address, of any kind
    python address_list.py resume ...     the Host's mail again, for somebody who asked for it
    python address_list.py reopen ...     an address that a phishing complaint closed by mistake, in both directions

Run by whoever runs the installation, with their AWS login. No API route does the last three and no agent may. To allow or block what comes
in, use AllowAddress and BlockAddress.

No list holds an address that can be read: each holds the keyed hash (registry.list_value), and so finds an address only for somebody who
knows it already. That is why this asks for one address and cannot print them all."""
import argparse
import json
import os
import sys

import policy_adapter as pa
import trusted_sender_service as tss


class AddressList:
    def __init__(self, people, stops, states, limits, heads, specs, owner: str):
        """people: the registry.Registry with its key. stops: a stops.Stops. The rest as the API has them."""
        self.people, self.stops, self.states, self.limits = people, stops, states, limits
        self._heads, self._specs, self._owner = heads, specs, owner

    def _entries(self):
        head = self._heads.get(self._owner, "addresses")
        text = self._specs.get("addresses", head["sha256"]) if head else None
        if head and text is None:
            raise RuntimeError("the current lists cannot be read")
        policy = pa.hashed(pa.parse_canonical(text), self.people.list_value) if text else pa.AddressPolicy()
        yield from ((name, value, {}) for name in ("allow", "hold", "block") for value in getattr(policy, name))
        yield from ((e["action"], e["value"], e) for e in policy.entry_dicts())

    def look(self, address: str) -> dict:
        """What counts for this address. Looking changes nothing and makes nobody known."""
        domain, identifier = address.rpartition("@")[2], self.people.find(address)
        labels = domain.split(".")
        own, exact = self.people.list_value(address), self.people.list_value("@" + domain)
        above = {self.people.list_value("@" + ".".join(labels[n:])) for n in range(1, len(labels) - 1)}
        listed = [f"{name}, {'the address' if value == own else 'its domain'}" for name, value, entry in self._entries()
                  if value in (own, exact) or (value in above and entry.get("includeSubdomains"))]
        stop = self.stops.stopped(address)
        return {"good standing": self.people.in_good_standing(address), "on the lists": listed, "closed": self.states.closed(self.people.sender_key(address)),
                "stopped": stop and stop["reason"],
                "limited": sorted({name for entity in (self.people.linked(address) if identifier else ()) for name in self.limits.in_force(entity)})}

    def reopen(self, address: str) -> bool:
        """False if it was not closed. What the complaint was about stays closed; every other message from the address is judged again as it was.
        Logged first: if it then fails, doing it again finishes it."""
        sender = self.people.sender_key(address)
        found = False
        while complaint := self.states.closed(sender):
            self.stops.log("SuppressionChanged", f"reopen:{sender}:{complaint}", {"change": "resumed", "scope": "all", "reason": "reopened", "causeEventId": complaint},
                           identifier=self.people.resolve_or_create(address))
            self.states.reopen(sender, complaint)
            found = True
        return found


def connect(session, stack: str) -> AddressList:
    """From the outputs and parameters of the API stack."""
    import limits
    import message_state
    import registry as rg
    import stops
    from dynamodb_store import DynamoDBStore
    from policy_stores import DynamoPolicyHeads, S3SpecStore
    found = session.client("cloudformation").describe_stacks(StackName=stack)["Stacks"][0]
    params, out = {p["ParameterKey"]: p["ParameterValue"] for p in found["Parameters"]}, {o["OutputKey"]: o["OutputValue"] for o in found["Outputs"]}
    db, owner, system = session.client("dynamodb"), params["OwnerEntityId"], params["SystemEntityId"]
    with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "data-dictionary", "dictionary.source.json"), encoding="utf-8") as f:
        service = tss.TrustedSenderService(json.load(f), DynamoDBStore(db, params["EventsTableName"]), None)
    people = rg.Registry(rg.DynamoItems(db, out["RegistryTableName"]), rg.hash_key({"HASH_KEY_SECRET": out["AddressHashKeyArn"]}, session.client("secretsmanager")))
    requests = rg.DynamoItems(db, out["RequestsTableName"])
    states, kept = message_state.MessageStates(requests), limits.Limits(service, requests, owner, system)
    return AddressList(people, stops.Stops(people, service, system, kept, states), states, kept, DynamoPolicyHeads(db, out["StateTableName"]),
                       S3SpecStore(session.client("s3"), out["PolicyBucketName"]), owner)


def main(argv=None, session=None) -> int:
    import registry as rg
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("what", choices=("show", "stop", "resume", "reopen"))
    ap.add_argument("address")
    ap.add_argument("--stack", required=True, help="the API stack")
    args = ap.parse_args(argv)
    try:
        address = rg.normalize_email(args.address)
    except ValueError as e:
        print(f"Not done: {e}.")
        return 1
    if session is None:  # pragma: no cover - needs AWS
        import boto3
        session = boto3.Session()
    book = connect(session, args.stack)
    if args.what == "stop":
        book.stops.stop(book.people.resolve_or_create(address), None, "owner")
    elif args.what == "resume":
        book.stops.resume_by_host(address)
    elif args.what == "reopen" and not book.reopen(address):
        print("It was not closed.")
    for name, value in book.look(address).items():
        print(f"  {name:14} {', '.join(value) if isinstance(value, list) and value else 'yes' if value is True else value or 'no'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
