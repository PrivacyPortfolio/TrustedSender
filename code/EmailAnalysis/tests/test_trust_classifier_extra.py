"""More attacks on trust_classifier.py than test_trust_classifier.py makes: spoofed display names, look-alike domains,
a good signature hidden behind bad ones, DNS failing, and what the logged evidence may hold. Same offline setup."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import dkim

import test_trust_classifier as base
import trust_classifier as tc

decide, lists, msg, signed = base.decide, base.lists, base.msg, base.signed


class SpoofingTests(unittest.TestCase):
    def test_an_allowed_address_in_the_display_name_proves_nothing(self):
        raw = signed('"a@example.org" <z@unknown.test>', "unknown.test")
        d = decide(raw, lists(("allow", "address", "a@example.org")))
        self.assertEqual((d.action, d.reason_code), (tc.HOLD, "not-on-allow-list"))

    def test_matching_ignores_case(self):
        d = decide(signed("A@EXAMPLE.ORG", "example.org"), lists(("allow", "address", "a@example.org")))
        self.assertEqual(d.action, tc.ALLOW)

    def test_a_look_alike_domain_is_not_a_subdomain(self):
        ls = lists(("allow", "domain", "example.org", {"include_subdomains": True}))
        for sender, domain in (("x@notexample.org", "notexample.org"), ("x@example.org.evil.test", "example.org.evil.test")):
            self.assertEqual(decide(signed(sender, domain), ls).reason_code, "not-on-allow-list", sender)

    def test_a_signature_for_a_child_domain_does_not_vouch_for_the_parent(self):
        d = decide(signed("a@example.org", "mail.example.org"), lists(("allow", "address", "a@example.org")))
        self.assertEqual((d.action, d.reason_code), (tc.HOLD, "allowed-sender-unauthenticated"))
        self.assertIn("not aligned", d.dkim_summary)

    def test_a_blocked_address_on_the_own_domain_is_blocked_even_when_signed(self):
        d = decide(signed("bad@host.example", "host.example"), lists(("block", "address", "bad@host.example")))
        self.assertEqual(d.action, tc.BLOCK)

    def test_own_domain_matching_needs_the_dot(self):
        self.assertEqual(decide(signed("x@evil-host.example", "evil-host.example"), lists()).reason_code, "not-on-allow-list")


class SignatureTests(unittest.TestCase):
    def test_a_good_aligned_signature_after_a_bad_one_counts(self):
        good = signed("a@example.org", "example.org")
        bad = signed("a@example.org", "attacker.test")
        sig_bad = bad[: bad.index(b"\r\nFrom:") + 2]
        d = decide(sig_bad + good, lists(("allow", "address", "a@example.org")))
        self.assertEqual(d.action, tc.ALLOW)

    def test_only_the_first_few_signatures_are_examined(self):
        good = signed("a@example.org", "example.org")
        junk = b"".join(b"DKIM-Signature: v=1; a=rsa-sha256; d=junk.test; s=x; h=from; bh=AA==; b=AA==\r\n" for _ in range(tc.MAX_SIGNATURES))
        d = decide(junk + good, lists(("allow", "address", "a@example.org")))
        self.assertEqual((d.action, d.reason_code), (tc.HOLD, "allowed-sender-unauthenticated"))

    def test_dns_failing_holds_the_message_instead_of_raising(self):
        def broken(name, timeout=5):
            raise OSError("no network")
        d = tc.classify(signed("a@example.org", "example.org"), lists(("allow", "address", "a@example.org")),
                        own_domains=["host.example"], dnsfunc=broken)
        self.assertEqual((d.action, d.reason_code), (tc.HOLD, "allowed-sender-unauthenticated"))
        self.assertTrue(d.dkim_summary.startswith("fail"))

    def test_no_signature_is_said_plainly(self):
        self.assertTrue(decide(msg("a@example.org"), lists()).dkim_summary.startswith("none"))


class EvidenceTests(unittest.TestCase):
    def test_every_reason_code_has_an_approved_sentence_and_evidence_holds_no_address(self):
        d = decide(signed("secret.person@example.org", "example.org"), lists(("allow", "address", "secret.person@example.org")))
        self.assertEqual(d.evidence(), {"action": "allow", "reasonCode": "allowed"})
        self.assertEqual(d.reason, tc.REASONS["allowed"])
        for code in ("allowed", "allowed-sender-unauthenticated", "blocked", "own-domain-authenticated",
                     "own-domain-unauthenticated", "not-on-allow-list", "no-usable-from"):
            self.assertIn(code, tc.REASONS)

    def test_the_lists_hash_ignores_order_and_changes_with_an_expiry(self):
        a, b = tc.TrustLists(), tc.TrustLists()
        for ls, order in ((a, (1, 2)), (b, (2, 1))):
            for n in order:
                ls.add("allow", "address", f"u{n}@example.org", reason="t", added_by="t")
        self.assertEqual(a.sha256(), b.sha256())
        before = a.sha256()
        a.add("allow", "address", "u1@example.org", reason="t", added_by="t", expires_at="2099-01-01T00:00:00+00:00")
        self.assertNotEqual(a.sha256(), before)

    def test_entries_need_a_reason_and_a_valid_action(self):
        ls = tc.TrustLists()
        with self.assertRaises(ValueError):
            ls.add("allow", "address", "a@example.org", reason="", added_by="t")
        with self.assertRaises(ValueError):
            ls.add("hold", "address", "a@example.org", reason="t", added_by="t")
        with self.assertRaises(ValueError):
            ls.add("allow", "address", "a@example.org", reason="t", added_by="t", include_subdomains=True)

    def test_normalize_accepts_real_values_and_refuses_odd_ones(self):
        self.assertEqual(tc.normalize("address", " Craig.E@Example.ORG "), "craig.e@example.org")
        self.assertEqual(tc.normalize("domain", "Mail.Example.org"), "mail.example.org")
        for kind, value in (("address", "a b@example.org"), ("address", "a..b@example.org"), ("address", "ä@example.org"),
                            ("domain", "example.org."), ("domain", "-bad.example.org"), ("domain", "a_b.example.org")):
            with self.assertRaises(ValueError, msg=(kind, value)):
                tc.normalize(kind, value)


if __name__ == "__main__":
    unittest.main()
