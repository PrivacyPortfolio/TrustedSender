"""A dictionary patch goes through, and one that breaks something leaves everything as it was. In a copy, with check.py stood in for by the one check
that depends on the dictionary: the real one runs these tests, and would never end."""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ROOT = os.path.dirname(os.path.dirname(HERE))
CHECK = """import subprocess, sys
p = subprocess.run([sys.executable, "-m", "unittest", "tests.test_worksheet"], cwd="code/data-dictionary", capture_output=True)
print(("FAIL" if p.returncode else "ok  ") + " worksheet test: x")
"""


class Patching(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(tmp.cleanup)
        self.root = tmp.name
        for name in ("code/data-dictionary", "code/TrustedSenderService", "artifacts"):
            shutil.copytree(os.path.join(ROOT, *name.split("/")), os.path.join(self.root, *name.split("/")), ignore=shutil.ignore_patterns("__pycache__", "node_modules"))
        with open(os.path.join(self.root, "check.py"), "w", encoding="utf-8") as f:
            f.write(CHECK.replace('cwd="code/data-dictionary"', f"cwd={os.path.join(self.root, 'code', 'data-dictionary')!r}"))
        self.dir = os.path.join(self.root, "code", "data-dictionary")

    def read(self, name):
        with open(os.path.join(self.dir, name), encoding="utf-8") as f:
            return f.read()

    def patch(self, **changes):
        with open(os.path.join(self.dir, "patches", "a-test.patch.json"), "w", encoding="utf-8") as f:
            json.dump(changes, f)
        return subprocess.run([sys.executable, "dictpatch.py", "patches/a-test.patch.json", "--apply"], cwd=self.dir, capture_output=True, text=True, encoding="utf-8")

    def test_a_good_one_is_merged_and_the_worksheet_goes_with_it(self):
        p = self.patch(**{"events.EmailReceived.meaning": "a new meaning"})
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn(f"(dictionary {json.loads(self.read('dictionary.source.json'))['dictionaryVersion']})", self.read("worksheet.md"))

    def test_a_bad_one_changes_nothing(self):
        before = self.read("dictionary.source.json"), self.read("worksheet.md")
        p = self.patch(**{"budget.maxActionTypes": 1})
        self.assertEqual((p.returncode, "refused" in p.stdout), (1, True), p.stdout + p.stderr)
        self.assertEqual((self.read("dictionary.source.json"), self.read("worksheet.md")), before)


if __name__ == "__main__":
    unittest.main()
