"""SPF evaluation against a fake resolver."""
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

import spf_eval as S  # noqa: E402
from fakedns import FakeDns  # noqa: E402


def run(ip, records, **kw):
    return S.check(FakeDns(txt={k: [v] if isinstance(v, str) else v for k, v in records.items()}, **kw), ip, "x.example")


class Mechanisms(unittest.TestCase):
    def test_qualifiers_and_all(self):
        self.assertEqual(run("192.0.2.1", {"x.example": "v=spf1 -all"}), "fail")
        self.assertEqual(run("192.0.2.1", {"x.example": "v=spf1 ~all"}), "softfail")
        self.assertEqual(run("192.0.2.1", {"x.example": "v=spf1 ?all"}), "neutral")
        self.assertEqual(run("192.0.2.1", {"x.example": "v=spf1 +all"}), "pass")
        self.assertEqual(run("192.0.2.1", {"x.example": "v=spf1 ip4:10.0.0.0/8"}), "neutral")

    def test_ip4_and_ip6_ranges(self):
        recs = {"x.example": "v=spf1 ip4:192.0.2.0/24 ip6:2001:db8::/32 -all"}
        self.assertEqual(run("192.0.2.200", recs), "pass")
        self.assertEqual(run("192.0.3.1", recs), "fail")
        self.assertEqual(run("2001:db8::5", recs), "pass")
        self.assertEqual(run("2001:db9::5", recs), "fail")

    def test_a_and_mx_with_masks(self):
        a = {"x.example": "v=spf1 a/24 -all"}
        self.assertEqual(run("198.51.100.99", a, addrs={"x.example": ["198.51.100.7"]}), "pass")
        self.assertEqual(run("198.51.101.9", a, addrs={"x.example": ["198.51.100.7"]}), "fail")
        mx = {"x.example": "v=spf1 mx -all"}
        kw = dict(mx={"x.example": ["m1.example"]}, addrs={"m1.example": ["203.0.113.4"]})
        self.assertEqual(run("203.0.113.4", mx, **kw), "pass")
        self.assertEqual(run("203.0.113.5", mx, **kw), "fail")

    def test_include_passes_only_when_the_inner_record_passes(self):
        recs = {"x.example": "v=spf1 include:y.example -all", "y.example": "v=spf1 ip4:192.0.2.0/24 ~all"}
        self.assertEqual(run("192.0.2.1", recs), "pass")
        self.assertEqual(run("203.0.113.1", recs), "fail")          # inner softfail is no match
        self.assertEqual(run("192.0.2.1", {"x.example": "v=spf1 include:gone.example -all"}), "permerror")

    def test_redirect_applies_after_the_other_terms(self):
        recs = {"x.example": "v=spf1 redirect=y.example", "y.example": "v=spf1 ip4:192.0.2.1 -all"}
        self.assertEqual(run("192.0.2.1", recs), "pass")
        self.assertEqual(run("192.0.2.2", recs), "fail")
        self.assertEqual(run("192.0.2.2", {"x.example": "v=spf1 redirect=nowhere.example"}), "permerror")


class Rules(unittest.TestCase):
    def test_none_for_a_missing_name_or_record(self):
        self.assertEqual(run("192.0.2.1", {}), "none")
        self.assertEqual(run("192.0.2.1", {"x.example": ["something else"]}), "none")

    def test_two_records_is_an_error(self):
        self.assertEqual(run("192.0.2.1", {"x.example": ["v=spf1 +all", "v=spf1 -all"]}), "permerror")

    def test_more_than_ten_lookups_is_an_error(self):
        recs = {"x.example": "v=spf1 " + " ".join(f"include:i{n}.example" for n in range(11)) + " -all"}
        recs.update({f"i{n}.example": "v=spf1 -all" for n in range(11)})
        self.assertEqual(run("192.0.2.1", recs), "permerror")

    def test_a_loop_ends(self):
        recs = {"x.example": "v=spf1 include:y.example -all", "y.example": "v=spf1 include:x.example -all"}
        self.assertEqual(run("192.0.2.1", recs), "permerror")

    def test_what_cannot_be_decided_is_not_guessed(self):
        for term in ("exists:%{i}.bl.example", "ptr", "a:%{d}.example"):
            self.assertIsNone(run("192.0.2.1", {"x.example": f"v=spf1 {term} -all"}), term)

    def test_an_unknown_mechanism_or_bad_range_is_an_error(self):
        self.assertEqual(run("192.0.2.1", {"x.example": "v=spf1 frob:1 -all"}), "permerror")
        self.assertEqual(run("192.0.2.1", {"x.example": "v=spf1 ip4:not-an-ip -all"}), "permerror")

    def test_a_failed_lookup_is_temporary_not_a_verdict(self):
        self.assertEqual(run("192.0.2.1", {"x.example": "v=spf1 -all"}, broken=["x.example"]), "temperror")

    def test_a_bad_address_is_undecidable(self):
        self.assertIsNone(S.check(FakeDns(), "not-an-ip", "x.example"))


if __name__ == "__main__":
    unittest.main()
