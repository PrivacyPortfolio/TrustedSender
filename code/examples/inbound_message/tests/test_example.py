import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))  # the code under test
import example as ex


class Inbound(unittest.TestCase):
    def setUp(self):
        self.p = ex.Pipeline()
        shop = self.p.registry.add_trusted_sender("accepted")
        self.p.registry.bind("News@Shop.example", shop, added_by="maintainer")
        self.original = ex.sample("news@shop.example", attach=True)

    def test_a_reader_gets_a_working_copy_and_original_is_unchanged(self):
        task = self.p.receive("m1", self.original, {})
        copy = self.p.fetch("reader", task)
        self.assertEqual(list(copy.iter_attachments()), [])
        self.assertIn("update for this week", copy.get_content())
        self.assertEqual(self.p.bucket["m1"], self.original)

    def test_only_a_reviewer_can_open_the_original(self):
        task = self.p.receive("m1", self.original, {})
        with self.assertRaises(PermissionError):
            self.p.fetch("reader", task, "original")
        self.assertEqual(self.p.fetch("reviewer", task, "original"), self.original)

    def test_forged_mail_is_held_and_withheld(self):
        task = self.p.receive("m1", self.original, {"dmarcVerdict": "FAIL"})
        self.assertEqual(self.p.tasks[task]["action"], "hold")
        with self.assertRaises(PermissionError):
            self.p.fetch("reader", task)

    def test_public_events_carry_no_result(self):
        self.p.receive("m1", self.original, {})
        published = repr(self.p.publisher.__dict__)
        self.assertIn("MessageClassified", published)
        for secret in ("allow", "TrustedSender\"", "shop.example", "senderClass"):
            self.assertNotIn(secret, published)


if __name__ == "__main__":
    unittest.main()
