import os
import sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))  # the code under test
import unittest

import compare_eml as ce

STORED = (b"From: Sender <s@example.org>\r\nTo: test@inbound-test.host.example\r\nSubject: Records\r\n"
          b"Date: Mon, 30 Nov 2026 10:00:00 -0800\r\nMessage-ID: <abc@example.org>\r\n"
          b"DKIM-Signature: v=1; a=rsa-sha256; d=example.org; s=sel;\r\n\tbh=abc=; b=xyz=\r\n\r\nhello\r\nworld\r\n")


def delivered(extra=b"", body=b"hello\r\nworld\r\n", sub=None):
    raw = STORED.split(b"\r\n\r\n", 1)[0] + b"\r\n" + extra + b"\r\n" + body
    for old, new in (sub or {}).items():
        raw = raw.replace(old, new)
    return raw


class CompareTests(unittest.TestCase):
    def test_only_receiving_server_headers_added_is_unaltered(self):
        extra = b"Received: by mx.google.com with SMTPS\r\nReturn-Path: <s@example.org>\r\nDelivered-To: me@host.example\r\nAuthentication-Results: mx.google.com; dkim=pass\r\n"
        r = ce.compare(STORED, delivered(extra))
        self.assertTrue(r["unaltered"]); self.assertEqual(r["body"], "identical"); self.assertEqual(r["added_beyond_expected"], [])

    def test_a_rewritten_message_id_is_altered_and_named(self):
        r = ce.compare(STORED, delivered(sub={b"<abc@example.org>": b"<new@email.amazonses.com>"}))
        self.assertFalse(r["unaltered"]); self.assertEqual(r["changed"], ["message-id"])

    def test_a_removed_dkim_signature_is_altered(self):
        raw = delivered().replace(b"DKIM-Signature: v=1; a=rsa-sha256; d=example.org; s=sel;\r\n\tbh=abc=; b=xyz=\r\n", b"")
        r = ce.compare(STORED, raw)
        self.assertFalse(r["unaltered"]); self.assertEqual(r["missing_in_delivered"], ["dkim-signature"])

    def test_a_changed_body_is_altered(self):
        r = ce.compare(STORED, delivered(body=b"hello\r\nWORLD\r\n"))
        self.assertEqual(r["body"], "DIFFERS"); self.assertFalse(r["unaltered"])

    def test_line_ending_differences_alone_are_reported_but_not_a_failure(self):
        r = ce.compare(STORED, delivered(body=b"hello\nworld\n"))
        self.assertEqual(r["body"], "identical apart from line endings"); self.assertTrue(r["unaltered"])

    def test_unusual_added_headers_are_flagged_without_failing(self):
        r = ce.compare(STORED, delivered(extra=b"X-Spam-Score: 0.1\r\n"))
        self.assertTrue(r["unaltered"]); self.assertEqual(r["added_beyond_expected"], ["x-spam-score"])

    def test_folded_dkim_signature_compares_equal_to_itself(self):
        self.assertEqual(ce.compare(STORED, STORED)["changed"], [])
        self.assertIn("UNALTERED", ce.report(ce.compare(STORED, STORED)))


if __name__ == "__main__":
    unittest.main()
