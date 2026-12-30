"""The report must not say that something is built when it is only mentioned, nor miss what is built."""
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))
import coverage  # noqa: E402


class Reading(unittest.TestCase):
    def test_a_name_counts_only_where_it_is_logged_or_asked(self):
        logged, asked = coverage.used(["""
A, B = "ByConstant", "OnlyDefined"
KINDS = {"KeyOnly": ("x", "InATable")}
LISTED = {"InASet"}
# {"type": "InAComment"}
def f(self, svc, r, prefs):
    if r["type"] == "Compared" or r["type"] in ("Listed",): return
    svc.process_event({"type": "ByDict", "evidence": {"kind": "NotAType"}})
    svc.process_event({"type": A})
    svc.process_event({"type": pa.ELSEWHERE})
    self.log("ByCall", "key")
    prefs.value(who, "asked-for"); prefs.other(who, "not-asked"); prefs.value(who, WANTED)
WANTED = "by-name"
""", 'ELSEWHERE = "FromAnotherModule"'])
        self.assertEqual({n for n in logged if n[0].isupper()}, {"ByConstant", "InATable", "ByDict", "FromAnotherModule", "ByCall"})
        self.assertEqual(asked, {"asked-for", "by-name"})


class Report(unittest.TestCase):
    def setUp(self):
        self.found = {kind: names for kind, (_, names) in coverage.report().items()}

    def test_what_is_known_to_work_and_known_not_to(self):
        for kind, name, want in (("event", "BounceReceived", True), ("event", "MailPolicyApplied", True), ("event", "WorkflowTimedOut", False),
                                 ("action", "FileComplaint", True), ("action", "RequestDeletion", False),
                                 ("preference", "agents-read-body", True), ("preference", "forwarding", False),
                                 ("route", "POST /trusted-sender/action", True)):
            self.assertIs(self.found[kind][name], want, name)

    def test_a_line_names_what_is_missing(self):
        self.assertEqual(coverage.lines({"event": ("logged", {"A": True, "B": False})}), ["event: 1 of 2 logged. Not: B"])


if __name__ == "__main__":
    unittest.main()
