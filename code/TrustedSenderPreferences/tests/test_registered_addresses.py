"""The registered addresses: each TrustedSender reads its own, the Host's side reads anyone's, every reading is logged, and nobody learns
from it that somebody else has the same address."""
import json
import unittest

import boto3
from moto import mock_aws

import support as s
import activity
import address_routes
import app
import dynamodb_store
import oauth_clients
import registered_addresses as ra
import test_request_routes as base

PATH, OWN, MAILER, GUESS = "/trusted-sender/addresses", "ann@shop.example", "news@mailer.example", "bob@else.example"


class World(base.Desk):
    def __init__(self):
        super().__init__()
        self.registry.seal = ra.MemorySeal()
        self.registry.bind(OWN, self.ts, added_by="registration-form", link_status="confirmed")
        self.registry.bind(MAILER, self.ts, added_by="ent_somebody")
        self.registry.bind(MAILER, self.ts2, added_by="contact")
        self.registry.add_found(GUESS, self.ts)
        self.deps.addresses = ra.RegisteredAddresses(self.service, self.registry, self.org, self.system, self.clock)
        self.router = s.Router([*base.request_routes.OPERATIONS, *address_routes.OPERATIONS], self.deps)

    def read(self, who, **query):
        r = self.req(who, "GET", PATH, query=query)
        return sorted((a["address"] for a in r.body["addresses"]), key=str) if r.status == 200 else (r.status, r.body["code"])


class Reading(unittest.TestCase):
    def setUp(self):
        self.w = World()

    def test_the_sign_in_decides_whose_addresses(self):
        self.assertEqual(self.w.read("sender"), [OWN, MAILER])
        self.assertEqual(self.w.read("sender2"), [MAILER])
        for who in ("owner", "helper"):
            self.assertEqual(self.w.read(who, trusted_sender=self.w.ts), [OWN, GUESS, MAILER])
            self.assertEqual(self.w.read(who), (400, "invalid_request"))
            self.assertEqual(self.w.read(who, trusted_sender="A" * len(self.w.ts))[0], 404)

    def test_the_oldest_comes_first(self):
        for day, address in ((2, "a@shop.example"), (1, "z@shop.example")):
            self.w.registry.bind(address, self.w.ts2, added_by="contact", at=f"2026-01-0{day}T00:00:00.000000Z")
        got = self.w.req("sender2", "GET", PATH).body["addresses"]
        self.assertEqual([a["address"] for a in got], ["z@shop.example", "a@shop.example", MAILER])

    def test_a_trusted_sender_cannot_name_anybody_not_even_itself(self):
        for whose in (self.w.ts, self.w.ts2):
            self.assertEqual(self.w.read("sender2", trusted_sender=whose), (403, "forbidden"))
        self.assertEqual(self.w.read("sender2", acted_for=self.w.sender), (400, "invalid_request"))

    def test_whoever_may_only_look_at_activity_gets_none(self):
        viewer = (self.w.client("viewer"), "agent", self.w.org)
        for who in (viewer, "recipient", (self.w.sender2, "human", self.w.sender)):
            self.assertEqual(self.w.read(who, **({"trusted_sender": self.w.ts} if who is viewer else {})), (403, "forbidden"))

    def test_somebody_without_a_registration_gets_a_plain_answer(self):
        nobody = s.idmint.mint_entity_id()
        self.assertEqual(self.w.read((nobody, "human", nobody)), (404, "unknown_trusted_sender"))

    def test_nothing_shows_that_somebody_else_has_the_address_or_who_added_it(self):
        text = json.dumps(self.w.req("sender", "GET", PATH).body)
        for hidden in (self.w.ts2, self.w.sender2, "ent_", "idn_", "sealed", GUESS):
            self.assertNotIn(hidden, text)
        self.assertIn('"representative"', text)

    def test_every_reading_is_logged_with_the_one_it_is_about_and_without_an_address(self):
        self.w.read("helper", trusted_sender=self.w.ts)
        self.w.read("helper", trusted_sender=self.w.ts)
        self.w.read("sender")
        got = self.w.events("RecordAccessed")
        self.assertEqual([e["subject"] for e in got], [self.w.helper, self.w.helper, self.w.sender])
        self.assertEqual({s.tss.about(e) for e in got}, {self.w.sender})
        self.assertEqual({e["evidence"]["recordKind"] for e in got}, {"registered-addresses"})
        self.assertNotIn("@", json.dumps(got) + json.dumps(self.w.logs))
        seen = activity.Activity(self.w.service, self.w.store, s.DICTIONARY, self.w.org, self.w.system, self.w.clock, self.w.registry)
        shown = seen.read(s.tss.Principal(self.w.sender, "human"), self.w.sender)["items"]
        self.assertEqual(sorted(e["evidence"]["readerSide"] for e in shown if e.get("evidence", {}).get("recordKind") == "registered-addresses"), ["host", "host", "self"])

    def test_nothing_is_shown_if_the_reading_cannot_be_logged(self):
        def fails(*a, **k):
            raise OSError
        self.w.service.process_event = fails
        self.assertEqual(self.w.read("sender"), (500, "server_error"))

    def test_an_address_that_is_no_longer_theirs_is_gone_and_so_is_its_copy(self):
        self.w.registry.reject(GUESS, self.w.ts)
        self.w.registry.unbind(MAILER, self.w.ts)
        self.assertEqual(self.w.read("owner", trusted_sender=self.w.ts), [OWN])
        self.assertEqual(sum(1 for r in self.w.registry.items.query(f"TS#{self.w.ts}", "ADDR#") if r.get("sealed")), 1)
        self.assertEqual(self.w.read("sender2"), [MAILER])
        self.w.registry.bind(MAILER, self.w.ts, added_by="contact")
        self.assertEqual(self.w.read("sender"), [OWN, MAILER])

    def test_a_link_made_without_a_copy_is_shown_as_such_and_never_costs_one_that_is_there(self):
        seal, self.w.registry.seal = self.w.registry.seal, None
        self.w.registry.bind("old@shop.example", self.w.ts, added_by="contact")
        self.w.registry.bind(OWN, self.w.ts, added_by="contact", use="reply-to")
        self.w.registry.seal = seal
        self.assertEqual(self.w.read("sender"), [None, OWN, OWN, MAILER])

    def test_a_deployment_without_it_says_so(self):
        self.w.deps.addresses = None
        self.assertEqual(self.w.read("sender"), (503, "addresses_unavailable"))


@mock_aws
class OnAws(unittest.TestCase):
    def test_from_the_link_to_the_answer_with_a_real_kind_of_key(self):
        kms, ddb = boto3.client("kms", region_name="us-east-1"), boto3.client("dynamodb", region_name="us-east-1")
        dynamodb_store.create_table(ddb, "events")
        oauth_clients.create_table(ddb, "state")
        for table in ("registry", "requests"):
            s.rg.DynamoItems.create_table(ddb, table)
        seal = ra.KmsSeal(kms, kms.create_key()["KeyMetadata"]["Arn"])
        people = s.rg.Registry(s.rg.DynamoItems(ddb, "registry"), b"k", seal=seal)
        host, system = s.idmint.mint_entity_id(), s.idmint.mint_entity_id()
        mine, other = people.add_trusted_sender("accepted"), people.add_trusted_sender("accepted")
        people.bind("Ann@Shop.example", mine, added_by="registration-form")
        router = app.build_router(app.build_deps(ddb=ddb, s3=None, events_table="events", state_table="state", bucket="-", dictionary=s.DICTIONARY, clock=s.Clock(),
                                                 log=lambda line: None, requests_table="requests", owner=host, system=system, registry=people))
        me = people.entity_of(mine)
        out = router.handle(s.api_event("GET", PATH, entity=me, scopes="preferences:read"))
        self.assertEqual([a["address"] for a in json.loads(out["body"])["addresses"]], [OWN])
        self.assertNotIn("shop.example", json.dumps(ddb.scan(TableName="registry")["Items"]))
        [row] = people.items.query(f"TS#{mine}", "ADDR#")
        with self.assertRaises(ra.CannotOpen):
            seal.open(row["sealed"], other)
        with self.assertRaises(ra.CannotOpen):
            _kept().open("sealed-0", other)


def _kept():
    seal = ra.MemorySeal()
    seal.seal(OWN, "somebody")
    return seal


if __name__ == "__main__":
    unittest.main()
