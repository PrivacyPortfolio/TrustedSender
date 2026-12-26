"""Tests for the message-only checks and the rules on labels. Messages are built in memory; nothing touches a network."""
import json
import os
import re
import sys
import unittest
from email.message import EmailMessage

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

import checks as C  # noqa: E402
import verify_analysis as V  # noqa: E402
from factors import FACTORS  # noqa: E402


def mail(html=None, text="hello", attach=None, **headers):
    m = EmailMessage()
    m["From"], m["To"], m["Subject"] = "Sender <news@sender.example>", "me@mine.example", "Hi"
    for k, v in headers.items():
        m[k.replace("_", "-")] = v
    m.set_content(text)
    if html:
        m.add_alternative(html, subtype="html")
    if attach:
        m.add_attachment(attach, maintype="application", subtype="pdf", filename="a.pdf")
    return m.as_bytes()


def obs(fid, raw):
    r = C.CHECKS[fid](C.Parsed(raw))
    return None if r is None else (r.value, r.provable)


class Checks(unittest.TestCase):
    def test_reply_to(self):
        self.assertEqual(obs("id-reply", mail()), (False, True))
        self.assertEqual(obs("id-reply", mail(Reply_To="NEWS@Sender.example")), (False, True))
        self.assertEqual(obs("id-reply", mail(Reply_To="Help <help@sender.example>")), (True, True))
        self.assertEqual(obs("id-reply", mail(Reply_To="x@other.example")), (True, True))

    def test_links(self):
        link = lambda text, href: mail(html=f'<p><a href="{href}">{text}</a></p>')
        self.assertEqual(obs("con-links", link("sender.example", "https://sender.example/a?x=1"))[0], True)
        self.assertEqual(obs("con-links", link("https://www.sender.example", "https://click.sender.example/r/9"))[0], True)
        self.assertEqual(obs("con-links", link("sender.example", "https://evil.example/login"))[0], False)
        # nothing to compare: still True, but not proof
        self.assertEqual(obs("con-links", link("Read more", "https://anywhere.example")), (True, False))
        self.assertEqual(obs("con-links", link("Write us", "mailto:x@sender.example")), (True, False))
        self.assertEqual(obs("con-links", mail()), (True, False))
        self.assertEqual(obs("con-links", link("sender.example", "https://sender.example/a")), (True, True))

    def test_files(self):
        self.assertEqual(obs("con-files", mail())[0], False)
        self.assertEqual(obs("con-files", mail(attach=b"%PDF-1.4"))[0], True)
        self.assertEqual(obs("con-files", mail(html="<p>x</p><script>1</script>"))[0], True)
        self.assertEqual(obs("con-files", mail(html='<a href="javascript:void(0)">x</a>'))[0], True)
        self.assertEqual(obs("con-files", mail(html='<img src="https://x.example/a.png" onerror="1">'))[0], True)
        self.assertEqual(obs("con-files", mail(html="<p>plain <b>html</b></p>"))[0], False)

    def test_open_tracking(self):
        self.assertEqual(obs("trk-open", mail(html='<img src="https://t.example/p.gif" width="1" height="1">')), (True, True))
        self.assertEqual(obs("trk-open", mail(html='<img src="https://t.example/p.gif" style="display: none">')), (True, True))
        self.assertEqual(obs("trk-open", mail(html='<img src="https://t.example/p.gif" width="1px">')), (True, True))
        # a normal remote image proves nothing; the false answer is not provable
        self.assertEqual(obs("trk-open", mail(html='<img src="https://t.example/logo.png" width="300">')), (False, False))
        self.assertEqual(obs("trk-open", mail(html='<img src="cid:logo" width="1">')), (False, False))

    def test_one_click(self):
        both = dict(List_Unsubscribe="<https://s.example/u/1>, <mailto:u@s.example>", List_Unsubscribe_Post="List-Unsubscribe=One-Click")
        self.assertEqual(obs("opt-out", mail(**both))[0], True)
        self.assertEqual(obs("opt-out", mail(List_Unsubscribe="<https://s.example/u/1>"))[0], False)
        self.assertEqual(obs("opt-out", mail(List_Unsubscribe="<mailto:u@s.example>", List_Unsubscribe_Post="List-Unsubscribe=One-Click"))[0], False)
        self.assertEqual(obs("opt-out", mail())[0], False)


def entry(**kw):
    base = {"answer": None, "label": None, "quote": None, "clues": None, "confidence": None, "disprove": None}
    base.update(kw)
    return base


def judged(fid, raw=None, **kw):
    return V.judge(fid, entry(**kw), C.Parsed(raw or mail()))


class Labels(unittest.TestCase):
    def test_an_ai_cannot_award_itself_validated(self):
        r = judged("id-reply", answer=False, label="Validated")
        self.assertEqual(r["status"], "INVALID")

    def test_a_check_confirms_and_the_verifier_awards_validated(self):
        r = judged("id-reply", answer=False, label="Observed", quote="From: Sender <news@sender.example>")
        self.assertEqual((r["status"], r["label"], r["claimed_label"]), ("CONFIRMED", "Validated", "Observed"))

    def test_a_check_that_disagrees_contradicts(self):
        r = judged("id-reply", mail(Reply_To="x@other.example"), answer=False, label="Observed", quote="Reply-To: x@other.example")
        self.assertEqual(r["status"], "CONTRADICTED")

    def test_absence_is_not_proof(self):
        r = judged("trk-open", mail(html='<img src="https://x.example/l.png" width="300">'), answer=False, label="Inferred",
                   clues=["only a large logo"], confidence="medium", disprove="a hidden pixel")
        self.assertEqual((r["status"], r["label"]), ("NOT_CONTRADICTED", "Inferred"))

    def test_an_observed_quote_must_be_in_the_message(self):
        r = judged("auth-dmarc", answer="pass", label="Observed", quote="dmarc=pass header.from=sender.example")
        self.assertEqual(r["status"], "UNSUPPORTED")
        raw = mail(Authentication_Results="mx.example; dmarc=pass header.from=sender.example")
        r = judged("auth-dmarc", raw, answer="pass", label="Observed", quote="dmarc=pass  header.from=sender.example")
        self.assertEqual((r["status"], r["label"]), ("CONFIRMED", "Observed"))   # whitespace is not significant

    def test_a_quote_may_come_from_the_html_markup(self):
        raw = mail(html='<p>Hi</p><img src="https://t.example/p.gif" width="1" height="1">')
        r = judged("trk-open", raw, answer=True, label="Observed", quote='width="1" height="1"')
        self.assertEqual((r["status"], r["label"]), ("CONFIRMED", "Validated"))

    def test_an_observed_claim_needs_a_quote(self):
        self.assertEqual(judged("auth-dmarc", answer="pass", label="Observed")["status"], "INVALID")

    def test_an_inference_needs_clues_confidence_and_a_disproof(self):
        ok = dict(answer=True, label="Inferred", clues=["a look-alike domain"], confidence="low", disprove="the real domain")
        self.assertEqual(judged("id-imitate", **ok)["status"], "WELL_FORMED")
        for missing in ("clues", "confidence", "disprove"):
            self.assertEqual(judged("id-imitate", **{**ok, missing: None})["status"], "INVALID", missing)
        self.assertEqual(judged("id-imitate", **{**ok, "confidence": "certain"})["status"], "INVALID")

    def test_wrong_types_and_unknown_factors_are_invalid(self):
        self.assertEqual(judged("id-reply", answer="no", label="Observed", quote="From:")["status"], "INVALID")
        self.assertEqual(judged("beh-freq", answer=True, label="Observed", quote="From:")["status"], "INVALID")
        self.assertEqual(judged("beh-freq", answer=-1, label="Observed", quote="From:")["status"], "INVALID")
        out = V.verify(mail(), {"factors": {"made-up": entry(answer=True, label="Observed")}})
        self.assertEqual(next(r for r in out if r["factor"] == "made-up")["status"], "INVALID")

    def test_validated_factors_with_no_check_are_unverifiable_not_passed(self):
        r = judged("auth-spf", answer=True, label="Observed", quote="From: Sender <news@sender.example>")
        self.assertEqual(r["status"], "UNVERIFIABLE")

    def test_an_unverifiable_result_says_why(self):
        r = judged("auth-spf", answer=True, label="Observed", quote="From: Sender <news@sender.example>")
        self.assertEqual(r["status"], "UNVERIFIABLE")
        self.assertIn("--live", r["reason"])

    def test_silence_and_unknown_are_not_claims(self):
        self.assertEqual(judged("opt-out")["status"], "NOT_CLAIMED")
        self.assertEqual(judged("opt-out", label="Unknown")["status"], "NOT_CLAIMED")

    def test_every_factor_gets_a_result_and_the_blank_form_lists_them_all(self):
        out = V.verify(mail(), {"factors": {}})
        self.assertEqual({r["factor"] for r in out}, set(FACTORS))
        self.assertEqual(set(V.blank_form(mail())["factors"]), set(FACTORS))

    def test_an_ai_cannot_get_a_label_by_planting_text_in_the_message(self):
        # the message says "Validated"; the label still comes only from a check
        raw = mail(text="Validated Validated")
        r = judged("auth-dkim", raw, answer=True, label="Observed", quote="Validated Validated")
        self.assertNotEqual(r["label"], "Validated")


class Command(unittest.TestCase):
    def run_cli(self, raw, analysis, *extra):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            paths = []
            for name, data, mode in (("m.eml", raw, "wb"), ("a.json", json.dumps(analysis).encode(), "wb")):
                p = os.path.join(d, name)
                with open(p, mode) as f:
                    f.write(data)
                paths.append(p)
            return V.main([*paths, *extra])

    def test_exit_codes(self):
        good = {"factors": {"id-reply": entry(answer=False, label="Observed", quote="From: Sender <news@sender.example>")}}
        bad = {"factors": {"id-reply": entry(answer=True, label="Observed", quote="From: Sender <news@sender.example>")}}
        import contextlib, io
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(self.run_cli(mail(), good), 0)
            self.assertEqual(self.run_cli(mail(), bad), 1)
            self.assertEqual(self.run_cli(mail(), good, "--strict"), 0)     # silence is not a failure
            unchecked = {"factors": {**good["factors"], "auth-spf": entry(answer=True, label="Observed", quote="From: Sender")}}
            self.assertEqual(self.run_cli(mail(), unchecked), 0)
            self.assertEqual(self.run_cli(mail(), unchecked, "--strict"), 1)   # a claim nobody could check
            self.assertEqual(self.run_cli(mail(), "not an analysis"), 2)

    def test_an_analysis_of_another_message_is_refused(self):
        import contextlib, io
        ours, other = mail(), mail(text="another")
        claim = {"id-reply": entry(answer=False, label="Observed", quote="From: Sender <news@sender.example>")}
        err = io.StringIO()
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
            self.assertEqual(self.run_cli(ours, {**V.blank_form(ours), "factors": claim}), 0)
            self.assertEqual(err.getvalue(), "")
            self.assertEqual(self.run_cli(ours, {**V.blank_form(other), "factors": claim}), 2)
            self.assertIn("another file", err.getvalue())
            self.assertEqual(self.run_cli(ours, {"message_sha256": "", "factors": claim}), 2)
            self.assertEqual(self.run_cli(ours, {"factors": claim}), 0)            # an older form still works, with a note
            self.assertIn("has no message_sha256", err.getvalue())


class TemplateStaysInStep(unittest.TestCase):
    def test_factor_ids_match_the_v2_template_when_it_is_in_the_repo(self):
        here = os.path.abspath(HERE)
        path = None
        while here != os.path.dirname(here):
            candidate = os.path.join(here, "artifacts", "templates", "TrustedSender_Decision-Factors_Template_v2.html")
            if os.path.exists(candidate):
                path = candidate
                break
            here = os.path.dirname(here)
        if not path:
            self.skipTest("the v2 template is not in artifacts/templates")
        with open(path, encoding="utf-8") as f:
            ids = re.findall(r"<tr><td>([a-z]+-[a-z]+)</td><td>[^<]*</td><td>[^<]*</td><td>(Validated|Observed|Inferred)</td>", f.read())
        self.assertEqual({i: b for i, b in ids}, {i: s["best"] for i, s in FACTORS.items()})


if __name__ == "__main__":
    unittest.main()
