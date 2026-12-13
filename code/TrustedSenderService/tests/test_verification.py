import os
import re
import sys
import unittest
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))  # the code under test
import verification as vf
import test_registration_intake as base
from test_registration_intake import payload


class Verifying(unittest.TestCase):
    def setUp(self):
        base.Registrations.setUp(self)
        self.outbox, self.now = [], datetime(2026, 12, 12, tzinfo=timezone.utc)
        self.v = vf.Verification(self.intake, vf.stub_send(self.outbox), clock=lambda: self.now)
        self.tsid = self.intake.submit(payload("marketing"))

    def token(self):
        return re.search(r"#token=([\w-]+)", self.outbox[-1]["body"]).group(1)

    def status(self):
        return self.registry.status(self.tsid)

    def test_link_accepts_once(self):
        self.assertTrue(self.v.request(self.tsid))
        self.assertEqual(self.outbox[0]["to"], "morgan@shop.example")
        self.assertEqual(self.status(), "pending")
        self.assertTrue(self.v.confirm(self.token()))
        self.assertEqual(self.status(), "accepted")
        self.assertFalse(self.v.confirm(self.token()))

    def test_token_is_not_stored_and_form_text_is_not_mailed(self):
        self.v.request(self.tsid)
        self.assertNotIn(self.token(), repr(self.registry.items.items))
        self.assertNotIn("Morgan", self.outbox[0]["body"])

    def test_expired_or_wrong_token_does_nothing(self):
        self.v.request(self.tsid)
        self.assertFalse(self.v.confirm("guess"))
        self.now += timedelta(hours=49)
        self.assertFalse(self.v.confirm(self.token()))
        self.assertEqual(self.status(), "pending")

    def test_resends_are_limited(self):
        self.assertTrue(self.v.request(self.tsid))
        self.assertFalse(self.v.request(self.tsid))
        self.now += timedelta(hours=2)
        self.assertTrue(self.v.request(self.tsid))
        self.assertEqual(len(self.outbox), 2)

    def test_revoked_registration_cannot_be_confirmed(self):
        self.v.request(self.tsid)
        self.registry.set_status(self.tsid, "revoked")
        self.assertFalse(self.v.confirm(self.token()))


if __name__ == "__main__":
    unittest.main()
