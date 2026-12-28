"""The same behaviour is checked in memory and on DynamoDB (mocked with moto; skipped without it)."""
import json
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))  # the code under test
import registry as rg

try:
    import boto3
    from moto import mock_aws
except ImportError:  # pragma: no cover
    boto3 = None

ADDR = "news@shop.example"


class Contract:
    def setUp(self):
        self.r = rg.Registry(self.make_items(), b"test-key")

    def sender(self, status="accepted", **bind):
        tsid = self.r.add_trusted_sender(status)
        self.r.bind(ADDR, tsid, added_by="maintainer", **bind)
        return tsid

    def cls(self):
        return self.r.lookup(ADDR).sender_class

    def test_address_is_normalized_and_created_once(self):
        first = self.r.resolve_or_create(" News@Shop.Example ")
        self.assertEqual(self.r.resolve_or_create(ADDR), first)
        self.assertNotEqual(self.r.resolve_or_create("news+a@shop.example"), first)
        with self.assertRaises(ValueError):
            self.r.resolve_or_create("Shop <news@shop.example>")

    def test_class_follows_registration_status(self):
        self.assertEqual(self.cls(), "UnknownSender")
        tsid = self.sender("pending")
        self.assertEqual(self.cls(), "VisitingSender")
        self.r.set_status(tsid, "accepted")
        self.assertEqual(self.cls(), "TrustedSender")
        self.r.set_status(tsid, "revoked")
        self.assertEqual(self.cls(), "VisitingSender")
        with self.assertRaises(ValueError):
            self.r.set_status(tsid, "accepted")

    def test_block_wins_and_can_be_lifted(self):
        self.sender()
        self.r.set_block(ADDR)
        self.assertEqual(self.cls(), "UnTrustedSender")
        self.r.set_block(ADDR, False)
        self.assertEqual(self.cls(), "TrustedSender")

    def test_verdicts_are_visible_only_once_confirmed(self):
        tsid = self.sender()
        self.assertIsNone(self.r.lookup(ADDR).visible_to)
        self.r.confirm(ADDR, tsid)
        self.assertEqual(self.r.lookup(ADDR).visible_to, tsid)

    def test_shared_address_is_shown_to_nobody(self):
        self.sender(confirmed=True)
        self.sender(confirmed=True)
        self.assertEqual(self.cls(), "TrustedSender")
        self.assertIsNone(self.r.lookup(ADDR).visible_to)

    def test_closed_binding_keeps_its_history(self):
        tsid = self.sender(at="2026-01-01T00:00:00.000000Z")
        self.r.unbind(ADDR, tsid)
        self.assertEqual(self.cls(), "VisitingSender")
        self.assertEqual(self.r.lookup(ADDR, at="2026-06-01T00:00:00.000000Z").sender_class, "TrustedSender")

    # -- found, declared, confirmed
    def test_a_found_address_carries_no_trust_until_confirmed(self):
        tsid = self.r.add_trusted_sender("accepted")
        self.assertTrue(self.r.add_found(ADDR, tsid))
        match = self.r.lookup(ADDR)
        self.assertEqual((match.sender_class, match.visible_to), ("VisitingSender", None))
        self.r.confirm(ADDR, tsid)
        match = self.r.lookup(ADDR)
        self.assertEqual((match.sender_class, match.visible_to), ("TrustedSender", tsid))

    def test_finding_an_address_again_changes_nothing(self):
        tsid = self.sender(confirmed=True)
        self.assertFalse(self.r.add_found(ADDR, tsid))
        self.assertEqual(self.r.recipient_status(ADDR), "confirmed")

    def test_a_rejected_address_is_not_found_again(self):
        tsid, other = self.r.add_trusted_sender("accepted"), self.r.add_trusted_sender("accepted")
        self.r.add_found(ADDR, tsid)
        self.r.reject(ADDR, tsid)
        self.assertEqual(self.r.recipient_status(ADDR), "unregistered")
        self.assertFalse(self.r.add_found(ADDR, tsid))
        self.assertTrue(self.r.add_found(ADDR, other))                 # only that contact's answer is remembered
        self.r.bind(ADDR, tsid, added_by="maintainer")                 # a person can still link it
        self.assertEqual(self.cls(), "TrustedSender")

    def test_a_guess_about_one_contact_does_not_hide_verdicts_from_another(self):
        tsid = self.sender(confirmed=True)
        self.r.add_found(ADDR, self.r.add_trusted_sender("accepted"))
        self.assertEqual(self.r.lookup(ADDR).visible_to, tsid)

    def test_recipient_status_is_the_strongest_accepted_link(self):
        self.assertEqual(self.r.recipient_status(ADDR), "unregistered")
        self.sender(status="pending", confirmed=True)
        self.assertEqual(self.r.recipient_status(ADDR), "unregistered")
        self.r.add_found(ADDR, self.r.add_trusted_sender("accepted"))
        self.assertEqual(self.r.recipient_status(ADDR), "found")
        self.sender(use="contact")
        self.assertEqual(self.r.recipient_status(ADDR), "declared")
        self.sender(confirmed=True)
        self.assertEqual(self.r.recipient_status(ADDR), "confirmed")
        self.assertEqual(self.r.recipient_status("not an address"), "unregistered")

    def test_sends_can_be_restricted_by_status(self):
        self.assertEqual(self.r.withhold_reason(ADDR), "unregistered-address")
        tsid = self.r.add_trusted_sender("accepted")
        self.r.add_found(ADDR, tsid)
        self.assertEqual(self.r.withhold_reason(ADDR), "unconfirmed-address")
        self.assertIsNone(self.r.withhold_reason(ADDR, send_to=("found", "declared", "confirmed")))
        self.r.bind(ADDR, tsid, added_by="maintainer")
        self.assertIsNone(self.r.withhold_reason(ADDR))
        self.assertEqual(self.r.withhold_reason(ADDR, send_to=("confirmed",)), "unconfirmed-address")

    def test_a_link_written_before_statuses_existed_still_works(self):
        for confirmed, status in ((False, "declared"), (True, "confirmed")):
            tsid = self.r.add_trusted_sender("accepted")
            address = f"{status}@shop.example"
            pk = "IDN#" + self.r.resolve_or_create(address)
            self.r.items.put((pk, "BIND#x", {"entity_id": self.r.entity_of(tsid), "use": "sent-from", "confirmed": confirmed,
                                             "valid_from": "2026-01-01T00:00:00.000000Z", "added_by": "maintainer"}))
            self.assertEqual(self.r.recipient_status(address), status)
            self.assertEqual(self.r.lookup(address).sender_class, "TrustedSender")

    def test_statuses_and_reasons_are_the_dictionarys(self):
        path = os.path.join(os.path.dirname(os.path.abspath(rg.__file__)), "..", "data-dictionary", "dictionary.source.json")
        with open(path, encoding="utf-8") as f:
            d = json.load(f)
        self.assertEqual(set(rg.LINK_STATUSES), set(d["identifier"]["linkStatuses"]))
        for reason in ("unconfirmed-address", "unregistered-address"):
            self.assertIn(reason, d["events"]["SendWithheld"]["meaning"])
        with self.assertRaises(ValueError):
            self.r.bind(ADDR, self.r.add_trusted_sender(), added_by="maintainer", link_status="certain")


class InMemory(Contract, unittest.TestCase):
    def make_items(self):
        return rg.MemoryItems()


@unittest.skipIf(boto3 is None, "needs boto3 and moto")
class OnDynamoDB(Contract, unittest.TestCase):
    def make_items(self):
        aws = mock_aws()
        aws.start()
        self.addCleanup(aws.stop)
        client = boto3.client("dynamodb", region_name="us-east-1")
        rg.DynamoItems.create_table(client, "registry")
        return rg.DynamoItems(client, "registry")


class OnAStoppedClock(InMemory):
    """Windows' clock can give two calls in a row the same time. Everything must still work."""
    def setUp(self):
        stopped = rg.now()
        patch = mock.patch.object(rg, "now", lambda: stopped)
        patch.start()
        self.addCleanup(patch.stop)
        super().setUp()


if __name__ == "__main__":
    unittest.main()
