"""The same behaviour is checked in memory and on DynamoDB (mocked with moto; skipped without it)."""
import os
import sys
import unittest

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


class InMemory(Contract, unittest.TestCase):
    def make_items(self):
        return rg.MemoryItems()


@unittest.skipIf(boto3 is None, "needs boto3 and moto")
class OnDynamoDB(Contract, unittest.TestCase):
    def make_items(self):
        mock = mock_aws()
        mock.start()
        self.addCleanup(mock.stop)
        client = boto3.client("dynamodb", region_name="us-east-1")
        rg.DynamoItems.create_table(client, "registry")
        return rg.DynamoItems(client, "registry")


if __name__ == "__main__":
    unittest.main()
