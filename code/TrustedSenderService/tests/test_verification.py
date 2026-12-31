import hashlib
import json
import os
import re
import sys
import unittest
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))  # the code under test
import confirm_handler
import verification as vf
import test_registration_intake as base
from test_registration_intake import payload


class Verifying(unittest.TestCase):
    def setUp(self):
        base.Registrations.setUp(self)
        self.outbox, self.now = [], datetime(2026, 12, 12, tzinfo=timezone.utc)
        self.v = vf.Verification(self.intake, self.outbox.append, clock=lambda: self.now)
        self.tsid = self.intake.submit(payload("marketing"))

    def token(self):
        return re.search(r"#token=([\w-]+)", self.outbox[-1]["text"]).group(1)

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
        for part in ("subject", "html", "text"):
            self.assertNotIn("Morgan", self.outbox[0][part])

    def test_the_message_is_the_versioned_template(self):
        self.v.request(self.tsid)
        m = self.outbox[0]
        self.assertEqual(m["subject"], "Confirm your registration with Example Host")
        for part in ("html", "text"):
            self.assertIn(f"{vf.PLACEHOLDER_URL}#token={self.token()}", m[part])
            self.assertIn(f"within {int(vf.LIFETIME.total_seconds() // 3600)} hours", m[part])
            self.assertNotIn("{{", m[part])
        self.assertNotIn("<", m["text"])
        path = os.path.join(vf.HERE, "..", "..", "artifacts", "templates", "registration-confirm-request.html")
        with open(path, "rb") as f:
            self.assertEqual(m["template"]["templateSha256"], hashlib.sha256(f.read()).hexdigest())

    def test_a_host_that_is_not_filled_in_sends_nothing_and_stores_no_link(self):
        before = dict(self.registry.items.items)
        self.v.host = {"CP_org_name": "Example Host"}
        with self.assertRaises(vf.template_render.Refused):
            self.v.request(self.tsid)
        self.assertEqual((self.outbox, self.registry.items.items), ([], before))

    def test_expired_or_wrong_token_does_nothing(self):
        self.v.request(self.tsid)
        self.assertFalse(self.v.confirm("guess"))
        self.now += timedelta(hours=49)
        self.assertFalse(self.v.confirm(self.token()))
        self.assertEqual(self.status(), "pending")

    def test_they_are_accepted_even_if_no_ticket_can_be_made(self):
        self.v.request(self.tsid)
        def fails(tsid):
            raise OSError
        self.v.ticket = fails
        out = confirm_handler.handle({"requestContext": {"http": {"method": "POST"}}, "body": json.dumps({"token": self.token()})}, self.v, "https://www.host.example")
        self.assertEqual((out["statusCode"], json.loads(out["body"]), self.status()), (200, {"ok": True}, "accepted"))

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
