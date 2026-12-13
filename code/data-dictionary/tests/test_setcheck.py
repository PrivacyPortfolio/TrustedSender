import os
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))  # the code under test
import setcheck as sc

NAME = "demo@1.0.0"


class Sets(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = self.tmp.name
        os.makedirs(os.path.dirname(sc.manifest_path(self.root, NAME)))
        self.write("page.html", b"<p>one</p>\r\n")
        sc.save(self.root, NAME, {"set": "demo", "version": "1.0.0", "status": "draft",
                                  "members": {"page": {"version": "1.0.0", "path": "page.html"}}})
        sc.fill_hashes(self.root, NAME)

    def write(self, path, data):
        with open(os.path.join(self.root, path), "wb") as f:
            f.write(data)

    def git(self, *args):
        subprocess.run(["git", "-c", "user.email=t@example.com", "-c", "user.name=t", "-c", "core.autocrlf=false",
                        *args], cwd=self.root, check=True, capture_output=True)

    def release_and_tag(self):
        sc.release(self.root, NAME)
        self.git("init", "-q")
        self.git("add", "-A")
        self.git("commit", "-qm", "release")
        self.git("tag", "-a", sc.tag_of(NAME), "-m", NAME)

    def test_edited_draft_is_reported(self):
        self.assertEqual(sc.check(self.root), [])
        self.write("page.html", b"<p>two</p>")
        self.assertIn("does not match", sc.check(self.root)[0])

    def test_release_survives_later_edits_and_restores_the_old_bytes(self):
        self.release_and_tag()
        self.write("page.html", b"<p>two</p>")
        self.assertEqual(sc.check(self.root), [])
        out = os.path.join(self.root, "restored")
        sc.restore(self.root, NAME, out)
        with open(os.path.join(out, "page.html"), "rb") as f:
            self.assertEqual(f.read(), b"<p>one</p>\r\n")

    def test_released_set_cannot_be_rehashed(self):
        self.release_and_tag()
        with self.assertRaises(SystemExit):
            sc.fill_hashes(self.root, NAME)

    def test_changed_file_needs_a_new_version(self):
        self.release_and_tag()
        self.write("page.html", b"<p>two</p>")
        sc.save(self.root, "demo@1.1.0", {"set": "demo", "version": "1.1.0", "status": "draft",
                                          "members": {"page": {"version": "1.0.0", "path": "page.html"}}})
        sc.fill_hashes(self.root, "demo@1.1.0")
        self.assertIn("new version", sc.check(self.root)[0])


if __name__ == "__main__":
    unittest.main()
