"""Uses payloads produced by the real registration page's collectFormData()."""
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))  # the code under test
import idmint
import registration_intake as ri
import registry as rg
import trusted_sender_service as tss

HERE = os.path.dirname(os.path.abspath(__file__))


def payload(name):
    with open(os.path.join(HERE, "fixtures", "registrations", name + ".json"), encoding="utf-8") as f:
        return json.load(f)


class Registrations(unittest.TestCase):
    def setUp(self):
        with open(os.path.join(HERE, "..", "..", "data-dictionary", "dictionary.source.json"), encoding="utf-8") as f:
            dictionary = json.load(f)
        self.registry = rg.Registry(rg.MemoryItems(), b"test-key")
        self.store = tss.MemoryStore()
        service = tss.TrustedSenderService(dictionary, self.store, tss.ListPublisher())
        self.intake = ri.Intake(self.registry, service, idmint.mint_entity_id())

    def look(self, address):
        return self.registry.lookup(address)

    def test_pending_until_verified(self):
        tsid = self.intake.submit(payload("marketing"))
        self.assertEqual(self.look("morgan@shop.example").sender_class, "VisitingSender")
        self.intake.accept(tsid)
        match = self.look("morgan@shop.example")
        self.assertEqual((match.sender_class, match.visible_to), ("TrustedSender", tsid))

    def test_two_contacts_at_one_organization_are_separate(self):
        a, b = self.intake.submit(payload("marketing")), self.intake.submit(payload("legal"))
        self.assertNotEqual(a, b)
        self.intake.accept(a)
        self.assertEqual(self.look("lee@shop.example").sender_class, "VisitingSender")
        self.assertEqual(self.look("anyone@shop.example").sender_class, "UnknownSender")  # domain grants nothing

    def test_resubmitting_and_reaccepting_change_nothing(self):
        tsid = self.intake.submit(payload("agent"))
        items = dict(self.registry.items.items)
        self.assertEqual(self.intake.submit(payload("agent")), tsid)
        self.assertEqual(self.registry.items.items, items)
        self.intake.accept(tsid)
        self.intake.accept(tsid)

    def test_honeypot_and_bad_input_store_nothing(self):
        self.assertIsNone(self.intake.submit(payload("bot")))
        with self.assertRaises(ri.Rejected):
            self.intake.submit(dict(payload("legal"), contactEmail="not-an-address"))
        self.assertEqual(self.registry.items.items, {})


if __name__ == "__main__":
    unittest.main()
