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

    def test_a_changed_member_gets_a_new_id_and_its_tag_says_so(self):
        page = b'<head>\r\n<meta name="x-artifact" content="x"></head>'
        self.write("page.html", page)
        sc.fill_hashes(self.root, NAME)
        first = sc.load(self.root, NAME)["members"]["page"]["artifact_id"]
        with open(os.path.join(self.root, "page.html"), "rb") as f:
            self.assertEqual(f.read(), page.replace(b'"x"', f'"{first}"'.encode()))
        self.assertEqual(sc.check(self.root), [])
        sc.fill_hashes(self.root, NAME)                                              # nothing changed: the id stays
        self.assertEqual(sc.load(self.root, NAME)["members"]["page"]["artifact_id"], first)
        self.write("page.html", page.replace(b'"x"', f'"{first}"'.encode()) + b"new words")
        sc.fill_hashes(self.root, NAME)
        self.assertNotEqual(sc.load(self.root, NAME)["members"]["page"]["artifact_id"], first)

    def test_a_tag_that_is_not_the_members_id_is_reported(self):
        self.write("page.html", b'<meta name="x-artifact" content="x">')
        sc.fill_hashes(self.root, NAME)
        m = sc.load(self.root, NAME)
        m["members"]["page"]["artifact_id"] = "another"
        sc.save(self.root, NAME, m)
        self.assertTrue(any("x-artifact tag" in p for p in sc.check(self.root)))

    def test_a_file_in_two_sets_has_one_id(self):
        one = sc.load(self.root, NAME)
        two = {**one, "set": "other", "members": {"same": {"version": "1.0.0", "path": "page.html"}}}
        sc.save(self.root, "other@1.0.0", two)
        sc.fill_hashes(self.root, "other@1.0.0")
        got = sc.load(self.root, "other@1.0.0")
        self.assertEqual(got["members"]["same"]["artifact_id"], one["members"]["page"]["artifact_id"])
        got["members"]["same"]["artifact_id"] = "another"
        sc.save(self.root, "other@1.0.0", got)
        self.assertTrue(any("another artifact_id" in p for p in sc.check(self.root)))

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
