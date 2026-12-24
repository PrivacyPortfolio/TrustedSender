"""SPF evaluation against a fake resolver."""
import ipaddress
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

import spf_eval as S  # noqa: E402
from fakedns import FakeDns  # noqa: E402


def verdict(ip, records, sender=None, helo=None, **kw):
    dns = FakeDns(txt={k: [v] if isinstance(v, str) else v for k, v in records.items()}, **kw)
    return S.check(dns, ip, "x.example", sender=sender, helo=helo)


def run(ip, records, **kw):
    return verdict(ip, records, **kw).result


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

    def test_what_cannot_be_decided_is_not_guessed_and_says_why(self):
        for term, word in (("ptr", "ptr"), ("a:%{p}.example", "reverse DNS")):
            v = verdict("192.0.2.1", {"x.example": f"v=spf1 {term} -all"})
            self.assertIsNone(v.result, term)
            self.assertIn(word, v.why)

    def test_an_unknown_mechanism_or_bad_range_is_an_error(self):
        self.assertEqual(run("192.0.2.1", {"x.example": "v=spf1 frob:1 -all"}), "permerror")
        self.assertEqual(run("192.0.2.1", {"x.example": "v=spf1 ip4:not-an-ip -all"}), "permerror")

    def test_a_failed_lookup_is_temporary_not_a_verdict(self):
        self.assertEqual(run("192.0.2.1", {"x.example": "v=spf1 -all"}, broken=["x.example"]), "temperror")

    def test_a_bad_address_is_undecidable(self):
        self.assertIsNone(S.check(FakeDns(), "not-an-ip", "x.example").result)


# RFC 7208 section 7.4: sender strong-bad@email.example.com, client 192.0.2.3, HELO mx.example.org
CTX = {"ip": ipaddress.ip_address("192.0.2.3"), "sender": "strong-bad@email.example.com", "helo": "mx.example.org"}


def expand(spec, ctx=CTX):
    return S.expand(spec, ctx, "email.example.com")


class Macros(unittest.TestCase):
    def test_the_examples_in_the_standard(self):
        for spec, want in {
            "%{s}": "strong-bad@email.example.com", "%{o}": "email.example.com", "%{d}": "email.example.com",
            "%{d4}": "email.example.com", "%{d3}": "email.example.com", "%{d2}": "example.com", "%{d1}": "com",
            "%{dr}": "com.example.email", "%{d2r}": "example.email", "%{l}": "strong-bad", "%{l-}": "strong.bad",
            "%{lr}": "strong-bad", "%{lr-}": "bad.strong", "%{l1r-}": "strong", "%{h}": "mx.example.org",
            "%{ir}.%{v}._spf.%{d2}": "3.2.0.192.in-addr._spf.example.com",
            "%{lr-}.lp._spf.%{d2}": "bad.strong.lp._spf.example.com",
            "%{lr-}.lp.%{ir}.%{v}._spf.%{d2}": "bad.strong.lp.3.2.0.192.in-addr._spf.example.com",
            "%{ir}.%{v}.%{l1r-}.lp._spf.%{d2}": "3.2.0.192.in-addr.strong.lp._spf.example.com",
            "%{d2}.trusted-domains.example.net": "example.com.trusted-domains.example.net",
        }.items():
            self.assertEqual(expand(spec), want, spec)

    def test_ipv6_is_32_dotted_nibbles(self):
        ctx = {**CTX, "ip": ipaddress.ip_address("2001:db8::cb01")}
        self.assertEqual(expand("%{ir}.%{v}._spf.%{d2}", ctx),
                         "1.0.b.c.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6._spf.example.com")

    def test_literals_and_escaping(self):
        self.assertEqual(expand("a%%b%_c%-d"), "a%b c%20d")
        self.assertEqual(expand("%{S}"), "strong-bad%40email.example.com")    # capital letters are URL-escaped

    def test_a_sender_with_no_local_part_is_postmaster(self):
        ctx = {**CTX, "sender": "email.example.com"}
        self.assertEqual((expand("%{l}", ctx), expand("%{s}", ctx), expand("%{o}", ctx)),
                         ("postmaster", "postmaster@email.example.com", "email.example.com"))

    def test_bad_macros_are_errors_and_missing_inputs_are_undecided(self):
        for bad in ("%x", "%{d0}", "%{c}", "%{r}", "%{t}"):
            with self.assertRaises(S.PermError, msg=bad):
                expand(bad)
        for needs, ctx in (("%{h}", {**CTX, "helo": None}), ("%{l}", {**CTX, "sender": None}), ("%{p}", CTX)):
            with self.assertRaises(S.Undecidable, msg=needs):
                expand(needs, ctx)

    def test_a_long_name_loses_its_left_labels_and_a_bad_label_is_an_error(self):
        long = ".".join(["a" * 60] * 5) + ".example.com"
        name = S._domain(long, CTX, "x.example")
        self.assertLessEqual(len(name), 253)
        self.assertTrue(name.endswith(".example.com"))
        with self.assertRaises(S.PermError):
            S._domain("a" * 64 + ".example.com", CTX, "x.example")
        with self.assertRaises(S.PermError):
            S._domain("a..example.com", CTX, "x.example")


class MacroRecords(unittest.TestCase):
    """The shape of a hosted SPF record: one include whose name is built from macros."""
    HOSTED = "v=spf1 include:%{i}._ip.%{h}._ehlo.%{d}._spf.hosted.example ~all"
    NAME = "198.51.100.7._ip.mail.sender.example._ehlo.x.example._spf.hosted.example"

    def test_a_hosted_record_is_followed(self):
        recs = {"x.example": self.HOSTED, self.NAME: "v=spf1 ip4:198.51.100.7 -all"}
        v = verdict("198.51.100.7", recs, sender="a@x.example", helo="mail.sender.example")
        self.assertEqual((v.result, v.why), ("pass", ""))

    def test_the_hosted_service_can_say_no(self):
        other = "198.51.100.7._ip.mail.sender.example._ehlo.x.example._spf.hosted.example"
        recs = {"x.example": self.HOSTED, other: "v=spf1 -all"}
        self.assertEqual(run("198.51.100.7", recs, sender="a@x.example", helo="mail.sender.example"), "softfail")

    def test_a_hosted_record_cannot_be_decided_without_the_helo_name(self):
        v = verdict("198.51.100.7", {"x.example": self.HOSTED}, sender="a@x.example")
        self.assertIsNone(v.result)
        self.assertIn("HELO", v.why)

    def test_a_missing_inner_record_is_an_error(self):
        v = verdict("198.51.100.7", {"x.example": self.HOSTED}, sender="a@x.example", helo="mail.sender.example")
        self.assertEqual(v.result, "permerror")

    def test_macros_in_a_and_mx_and_redirect(self):
        recs = {"x.example": "v=spf1 a:%{d}.hosts.example/24 -all"}
        kw = dict(addrs={"x.example.hosts.example": ["198.51.100.1"]})
        self.assertEqual(run("198.51.100.200", recs, **kw), "pass")
        recs = {"x.example": "v=spf1 redirect=_spf.%{d}", "_spf.x.example": "v=spf1 ip4:198.51.100.7 -all"}
        self.assertEqual(run("198.51.100.7", recs), "pass")


class Exists(unittest.TestCase):
    def test_exists_counts_toward_the_lookup_limit(self):
        many = {"x.example": "v=spf1 " + " ".join(f"exists:n{n}.example" for n in range(11)) + " -all"}
        v = verdict("198.51.100.7", many)
        self.assertEqual(v.result, "permerror")
        self.assertIn("ten", v.why)
        ten = {"x.example": "v=spf1 " + " ".join(f"exists:n{n}.example" for n in range(10)) + " -all"}
        self.assertEqual(run("198.51.100.7", ten), "fail")

    def test_exists_looks_for_an_a_record(self):
        recs = {"x.example": "v=spf1 exists:%{ir}.%{v}._allow.example -all"}
        name = "7.100.51.198.in-addr._allow.example"
        self.assertEqual(run("198.51.100.7", recs, addrs={name: ["127.0.0.2"]}), "pass")
        self.assertEqual(run("198.51.100.7", recs), "fail")
        self.assertEqual(run("198.51.100.7", recs, addrs={name: ["2001:db8::1"]}), "fail")   # AAAA does not count


if __name__ == "__main__":
    unittest.main()
