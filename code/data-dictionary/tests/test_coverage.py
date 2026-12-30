"""The report must not say that something is built when it is only mentioned, nor miss what is built."""
import os
import subprocess
import sys
import tempfile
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


class Files(unittest.TestCase):
    def test_only_what_is_in_git_is_read(self):
        with tempfile.TemporaryDirectory() as root:
            for name, text in (("code/a/ours.py", "ours"), ("code/a/tests/helper.py", "a test"), ("code/a/test_x.py", "a test"),
                               ("code/a/gone.py", "deleted, not committed yet"), ("code/a/note.txt", "no code")):
                os.makedirs(os.path.dirname(os.path.join(root, name)), exist_ok=True)
                with open(os.path.join(root, name), "w", encoding="utf-8") as f:
                    f.write(text)
            for command in (["init", "-q"], ["add", "."]):
                subprocess.run(["git", *command], cwd=root, check=True, capture_output=True)
            os.remove(os.path.join(root, "code", "a", "gone.py"))
            with open(os.path.join(root, "code", "a", "mine.py"), "w", encoding="utf-8") as f:
                f.write("curl --request GET \\\n  https://host.example")          # somebody's own note, and no Python
            self.assertEqual(list(coverage.sources(root)), ["ours"])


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
