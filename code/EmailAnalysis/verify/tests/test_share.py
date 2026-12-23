"""Tests for the shareable report: private by default, and nothing leaves that is not on the allowlist."""
import os
import re
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

import share as S  # noqa: E402
from factors import FACTORS  # noqa: E402


def result(fid, status="CONFIRMED", label="Validated", answer=True, evidence=None, confidence=None):
    return {"factor": fid, "status": status, "label": label, "claimed_label": label, "answer": answer,
            "evidence": evidence, "confidence": confidence, "reason": "PRIVATE-REASON"}


def prefs(**kw):
    p = {"share": {}, "prohibitions": [], "approved": set(), "disputes_to": "privacy@mine.example"}
    p.update(kw)
    return p


class Report(unittest.TestCase):
    def test_nothing_is_shared_unless_marked_yes(self):
        r = S.build_report([result("id-reply"), result("opt-out")], prefs(share={"id-reply": "", "opt-out": "no", "con-files": "yes"}))
        self.assertEqual((r["findings"], r["withheld"]), ([], []))

    def test_only_the_five_fields_leave(self):
        r = S.build_report([result("id-reply", answer=False)], prefs(share={"id-reply": "yes"}))
        self.assertEqual(list(r["findings"][0]), ["factor", "label", "answer", "evidence", "confidence"])
        self.assertNotIn("PRIVATE-REASON", repr(r))
        self.assertNotIn("status", r["findings"][0])

    def test_unreliable_findings_are_withheld_not_shared(self):
        for status in ("CONTRADICTED", "UNSUPPORTED", "INVALID", "UNVERIFIABLE", "NOT_CLAIMED"):
            r = S.build_report([result("id-reply", status=status)], prefs(share={"id-reply": "yes"}))
            self.assertEqual((r["findings"], r["withheld"]), ([], [{"factor": "id-reply", "why": "not_reliable"}]), status)

    def test_an_inference_needs_the_owners_approval_and_confidence(self):
        inferred = result("id-imitate", "WELL_FORMED", "Inferred", True, "a look-alike domain", "high")
        p = prefs(share={"id-imitate": "yes"})
        self.assertEqual(S.build_report([inferred], p)["withheld"], [{"factor": "id-imitate", "why": "needs_review"}])
        p["approved"] = {"id-imitate"}
        self.assertEqual(len(S.build_report([inferred], p)["findings"]), 1)
        low = {**inferred, "confidence": "low"}
        self.assertEqual(S.build_report([low], p)["withheld"], [{"factor": "id-imitate", "why": "low_confidence"}])

    def test_the_owners_prohibitions_apply_to_every_finding(self):
        r = result("auth-dmarc", "WELL_FORMED", "Observed", "pass", "dmarc=pass header.from=clinic.example")
        p = prefs(share={"auth-dmarc": "yes"}, prohibitions=["Clinic"])
        self.assertEqual(S.build_report([r], p)["withheld"], [{"factor": "auth-dmarc", "why": "prohibited"}])

    def test_a_report_must_say_how_to_dispute(self):
        with self.assertRaises(ValueError):
            S.build_report([], prefs(disputes_to="  "))

    def test_unsafe_answer_shapes_are_withheld(self):
        r = result("id-platform", "WELL_FORMED", "Inferred", {"x": 1}, "clue", "high")
        p = prefs(share={"id-platform": "yes"}, approved={"id-platform"})
        self.assertEqual(S.build_report([r], p)["withheld"], [{"factor": "id-platform", "why": "unsafe_answer"}])


class Scrub(unittest.TestCase):
    def test_personal_data_and_tracking_ids_do_not_survive(self):
        text = ("From: Pat <pat.smith@clinic.example> call +1 (415) 555-0100 "
                "https://track.example/r/abc?uid=12345&token=ZXhhbXBsZXRva2VuMTIzNDU2 id=a1b2c3d4e5f6g7h8i9j0k1")
        out = S.scrub(text)
        for leaked in ("pat.smith", "555-0100", "uid=12345", "ZXhhbXBsZXRva2Vu", "/r/abc", "a1b2c3d4e5f6g7h8i9j0k1"):
            self.assertNotIn(leaked, out)
        self.assertIn("https://track.example", out)

    def test_long_text_is_cut(self):
        self.assertLessEqual(len(S.scrub("word " * 500)), S.MAX_TEXT)

    def test_evidence_in_a_shared_finding_is_scrubbed(self):
        r = result("auth-dmarc", "WELL_FORMED", "Observed", "pass", "from pat@clinic.example via https://t.example/x?u=1")
        out = S.build_report([r], prefs(share={"auth-dmarc": "yes"}))["findings"][0]["evidence"]
        self.assertNotIn("pat@", out)
        self.assertNotIn("u=1", out)


SHEET = """<html><body>
<table><tr><th>Factor</th></tr>
<tr><td>auth-spf</td><td>Q</td><td>E</td><td>Validated</td><td class="fill">high</td><td class="fill">hold</td><td class="fill">Yes</td></tr>
<tr><td>id-reply</td><td>Q</td><td>E</td><td>Validated</td><td class="fill"></td><td class="fill"></td><td class="fill"></td></tr>
<tr><td>opt-out</td><td>Q</td><td>E</td><td>Validated</td><td class="fill"></td><td class="fill"></td><td class="fill">no</td></tr>
<tr><td>not-a-factor</td><td>Q</td><td>E</td><td>Validated</td><td></td><td></td><td>yes</td></tr></table>
<table><tr><th>Do not show me</th></tr><tr><td class="fill">acme corp</td></tr><tr><td class="fill"></td></tr></table>
<p>Reviewer of flagged findings: me<br>Disputes go to: {disputes}</p></body></html>"""


class Worksheet(unittest.TestCase):
    def test_reads_share_prohibitions_and_disputes(self):
        p = S.prefs_from_worksheet(SHEET.format(disputes="privacy@mine.example"))
        self.assertEqual(p["share"], {"auth-spf": "yes", "id-reply": "", "opt-out": "no"})
        self.assertEqual(p["prohibitions"], ["acme corp"])
        self.assertEqual(p["disputes_to"], "privacy@mine.example")

    def test_a_blank_dispute_line_counts_as_missing(self):
        self.assertEqual(S.prefs_from_worksheet(SHEET.format(disputes="____________"))["disputes_to"], "")

    def test_an_empty_worksheet_shares_nothing(self):
        p = S.prefs_from_worksheet(SHEET.format(disputes="x").replace("Yes", "").replace("yes", ""))
        p["approved"] = set()
        out = S.build_report([result("auth-spf"), result("id-reply")], p)
        self.assertEqual(out["findings"], [])


if __name__ == "__main__":
    unittest.main()
