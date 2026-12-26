"""auth-spf and auth-dkim through the verifier, with a fake resolver. DKIM tests sign with a throwaway key and need
dkimpy and the openssl command; they skip if either is missing."""
import os
import sys
import unittest
from email.message import EmailMessage

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "..", "..", "tests"))

import checks as C  # noqa: E402
import verify_analysis as V  # noqa: E402
from fakedns import FakeDns  # noqa: E402

try:
    import dkim
    import test_trust_classifier as ttc
    ttc._key()
except (ImportError, OSError):  # pragma: no cover
    dkim = None


def mail(top_received, return_path="<bounce@mail.sender.example>", frm="news@sender.example"):
    m = EmailMessage()
    m["Return-Path"] = return_path
    m["Received"] = top_received
    m["From"], m["To"], m["Subject"] = frm, "me@mine.example", "Hi"
    m.set_content("hello")
    return m.as_bytes()


GOOD = "from relay.sender.example (relay.sender.example [93.184.216.10]) by mx.mine.example with SMTP; Wed, 28 Oct 2026 17:00:18 +0000"
SPF = {"mail.sender.example": ["v=spf1 ip4:93.184.216.0/24 -all"]}


def spf_obs(raw, txt=SPF, **kw):
    r = C.auth_spf(C.Parsed(raw, dns=FakeDns(txt=txt, **kw)))
    return None if isinstance(r, C.Undecided) else (r.value, r.provable)


def spf_why(raw, txt=SPF, **kw):
    r = C.auth_spf(C.Parsed(raw, dns=FakeDns(txt=txt, **kw)))
    return r.reason if isinstance(r, C.Undecided) else None


class Spf(unittest.TestCase):
    def test_a_pass_that_aligns_is_proof(self):
        self.assertEqual(spf_obs(mail(GOOD)), (True, True))

    def test_a_pass_that_does_not_align_is_false(self):
        self.assertEqual(spf_obs(mail(GOOD, "<b@bounce.vendor.example>", "news@sender.example"),
                                 txt={"bounce.vendor.example": ["v=spf1 +all"]}), (False, False))

    def test_a_fail_is_false_but_not_proof(self):
        self.assertEqual(spf_obs(mail(GOOD.replace("93.184.216.10", "8.8.4.4"))), (False, False))

    def test_it_cannot_decide_without_what_it_needs(self):
        self.assertIn("--live", C.auth_spf(C.Parsed(mail(GOOD))).reason)                         # no resolver
        self.assertIn("--ip", spf_why(mail("from a by b; Wed")))                                  # no address
        self.assertIn("--ip", spf_why(mail(GOOD.replace("93.184.216.10", "10.1.2.3"))))           # private address
        self.assertIn("null sender", spf_why(mail(GOOD, "<>")))
        self.assertIn("DNS lookup failed", spf_why(mail(GOOD), broken=["mail.sender.example"]))
        self.assertIn("ptr", spf_why(mail(GOOD), txt={"mail.sender.example": ["v=spf1 ptr -all"]}))

    def test_a_hosted_record_with_macros_is_followed(self):
        raw = mail("from mail02.sender.example (mail02.sender.example [93.184.216.10]) by mx; Wed")
        txt = {"mail.sender.example": ["v=spf1 include:%{i}._ip.%{h}._ehlo.%{d}._spf.hosted.example ~all"],
               "93.184.216.10._ip.mail02.sender.example._ehlo.mail.sender.example._spf.hosted.example": ["v=spf1 ip4:93.184.216.10 -all"]}
        self.assertEqual(spf_obs(raw, txt=txt), (True, True))
        self.assertEqual(spf_obs(raw, txt=txt | {"93.184.216.10._ip.mail02.sender.example._ehlo.mail.sender.example._spf.hosted.example": ["v=spf1 -all"]}), (False, False))

    def test_the_helo_name_can_be_given(self):
        raw = mail("from (unknown [93.184.216.10]) by mx; Wed")
        txt = {"mail.sender.example": ["v=spf1 include:%{h}.hosted.example -all"], "h.example.hosted.example": ["v=spf1 +all"]}
        self.assertIn("HELO", spf_why(raw, txt=txt))
        r = C.auth_spf(C.Parsed(raw, dns=FakeDns(txt=txt), helo="h.example"))
        self.assertEqual((r.value, r.provable), (True, True))

    def test_an_internal_line_without_a_sender_is_passed_over(self):
        m = EmailMessage()
        m["Return-Path"] = "<bounce@mail.sender.example>"
        m["Received"] = "by 2002:a17:505:81d2:: with SMTP id x; Wed, 28 Oct 2026 17:00:18 +0000"
        m["Received"] = GOOD
        m["From"] = "news@sender.example"
        self.assertEqual(spf_obs(m.as_bytes()), (True, True))

    def test_only_the_top_received_line_names_the_address(self):
        # a forged line lower down names a permitted address; the top line, which the receiver wrote, does not
        raw = mail(GOOD.replace("93.184.216.10", "8.8.4.4"))
        raw = raw.replace(b"From:", b"Received: from forged (forged [93.184.216.10]) by x; Wed\r\nFrom:", 1)
        self.assertEqual(spf_obs(raw), (False, False))

    def test_a_top_line_without_an_address_is_not_replaced_by_a_lower_one(self):
        raw = mail("from a by b; Wed").replace(b"From:", b"Received: from forged (forged [93.184.216.10]) by x; Wed\r\nFrom:", 1)
        self.assertIn("--ip", spf_why(raw))

    def test_the_ip_can_be_given(self):
        r = C.auth_spf(C.Parsed(mail("from a by b; Wed"), dns=FakeDns(txt=SPF), ip="93.184.216.77"))
        self.assertEqual((r.value, r.provable), (True, True))


def entry(**kw):
    base = {"answer": None, "label": None, "quote": None, "clues": None, "confidence": None, "disprove": None}
    base.update(kw)
    return base


class Verdicts(unittest.TestCase):
    def test_a_claim_a_check_cannot_reproduce_is_unconfirmed_not_contradicted(self):
        claim = {"factors": {"auth-spf": entry(answer=True, label="Observed", quote="Return-Path: <bounce@mail.sender.example>")}}
        raw = mail(GOOD.replace("93.184.216.10", "8.8.4.4"))
        out = {r["factor"]: r for r in V.verify(raw, claim, dns=FakeDns(txt=SPF))}
        self.assertEqual(out["auth-spf"]["status"], "UNCONFIRMED")
        ok = {r["factor"]: r for r in V.verify(mail(GOOD), claim, dns=FakeDns(txt=SPF))}
        self.assertEqual((ok["auth-spf"]["status"], ok["auth-spf"]["label"]), ("CONFIRMED", "Validated"))

    def test_a_provable_true_contradicts_a_false_claim(self):
        claim = {"factors": {"auth-spf": entry(answer=False, label="Observed", quote="Return-Path: <bounce@mail.sender.example>")}}
        out = {r["factor"]: r for r in V.verify(mail(GOOD), claim, dns=FakeDns(txt=SPF))}
        self.assertEqual(out["auth-spf"]["status"], "CONTRADICTED")

    def test_without_a_resolver_dns_factors_are_unverifiable(self):
        claim = {"factors": {"auth-spf": entry(answer=True, label="Observed", quote="Return-Path: <bounce@mail.sender.example>")}}
        out = {r["factor"]: r for r in V.verify(mail(GOOD), claim)}
        self.assertEqual(out["auth-spf"]["status"], "UNVERIFIABLE")


@unittest.skipIf(dkim is None, "dkimpy or openssl is not available")
class Dkim(unittest.TestCase):
    def signed(self, signer="sender.example", frm="news@sender.example", tamper=False):
        raw = mail(GOOD, frm=frm)
        raw = dkim.sign(raw, b"sel", signer.encode(), ttc._key()[0], include_headers=[b"from", b"to", b"subject"]) + raw
        return raw.replace(b"hello", b"altered") if tamper else raw

    def obs(self, raw, dns=None):
        r = C.auth_dkim(C.Parsed(raw, dns=dns or FakeDns(txt={"sel._domainkey.sender.example": [f"v=DKIM1; k=rsa; p={ttc._key()[1]}"],
                                                              "sel._domainkey.other.example": [f"v=DKIM1; k=rsa; p={ttc._key()[1]}"]})))
        return None if r is None else (r.value, r.provable)

    def test_an_aligned_valid_signature_is_proof(self):
        self.assertEqual(self.obs(self.signed()), (True, True))

    def test_other_cases_are_false_and_not_proof(self):
        self.assertEqual(self.obs(self.signed(tamper=True)), (False, False))               # body changed
        self.assertEqual(self.obs(self.signed(signer="other.example")), (False, False))   # not aligned
        self.assertEqual(self.obs(mail(GOOD)), (False, False))                             # no signature
        self.assertEqual(self.obs(self.signed(), FakeDns()), (False, False))               # key not published

    def test_without_a_resolver_it_cannot_decide(self):
        self.assertIn("--live", C.auth_dkim(C.Parsed(self.signed())).reason)


if __name__ == "__main__":
    unittest.main()
