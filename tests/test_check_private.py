"""check_private: every private thing here is made up, and put together from pieces so that this file is not a finding itself."""
import contextlib
import io
import os
import subprocess
import sys
import tempfile
import unittest
import unittest.mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import check_private as cp


def w(n, word, stops=True):
    return f"line {n} of words.txt", cp.pattern(word), stops

KEY = "-----BEGIN " + "PRIVATE KEY-----\n" + "MIIEvQIBADANBgkqhkiG9w0BAQEF" + "\n"
ACCOUNT = "arn:aws:sqs:us-east-1:" + "482910" + "375516" + ":queue"


class Look(unittest.TestCase):
    def test_what_is_found_by_name_and_by_content(self):
        for name in ("a/mail.mbox", "x.EML", "site.har", "www_cookies.txt", "cookies-1.json", "host.pem", ".env", "a/.env.local", "id_ed25519",
                     "trustedsender-host.json", "agreement.docx", "lab.pdf"):
            self.assertTrue(cp.look(name, b"", []), name)
        for text in (KEY, "AKIA" + "ABCDEFGHIJ234567", "# Netscape HTTP " + "Cookie File\n", '"in_use_from"' + ': "2027-01', ACCOUNT):
            self.assertTrue(cp.look("a.txt", text.encode(), []), text)

    def test_ordinary_files_are_left_alone(self):
        for name, text in (("cookie_report.py", ""), ("keys.py", ""), ("a.md", "-----BEGIN PRIVATE KEY----- is how a key starts"), ("environment.txt", ""),
                           ("t.yaml", "arn:aws:sqs:us-east-1:123456789012:q arn:aws:sqs:us-east-1:000000000000:q 482910375516")):
            self.assertEqual(cp.look(name, text.encode(), []), [], name)

    def test_private_words_are_found_whole_in_any_case_and_across_lines_and_never_repeated(self):
        words = [w(3, "Blue Heron Clinic", True), w(5, "me@home.test", True)]
        self.assertEqual(cp.look("a.md", b"at the blue HERON\n  clinic today", words), ["your private word on line 3 of words.txt, at line 1"])
        self.assertEqual(len(cp.look("a.md", b"<me@home.test>", words)), 1)
        self.assertEqual(cp.look("a.md", b"blue heron clinical, some@home.test, blue clinic heron", words), [])
        self.assertEqual(len(cp.look("blue heron clinic/a.md", b"", words)), 1)

    def test_a_short_word_is_found_only_as_it_was_typed(self):
        for text in ("seen by QZ today", "QZ", "(QZ)", "QZ-12", "a\nQZ\nb"):
            self.assertEqual(len(cp.look("a.md", text.encode(), [w(4, "QZ", True)])), 1, text)
        for text in ("qz", "Qz", "QZX", "aQZ", "k+QZ/9=", "x=QZ", "QZ+1", "qz.look()", "import qz.path"):
            self.assertEqual(cp.look("a.md", text.encode(), [w(4, "QZ", True)]), [], text)

    def test_a_short_word_is_found_in_any_domain(self):
        for text in ("https://qz.org/a", "me@qz.org", "my.qz.org", "mail.qz.example.com", "qz-health.net", "my-qz.com.", "QZ.ORG"):
            self.assertEqual(len(cp.look("a.md", text.encode(), [w(4, "QZ", True)])), 1, text)
        for text in ("xqz.org", "qzx.org", "qz.organize()", "qz.com_port"):
            self.assertEqual(cp.look("a.md", text.encode(), [w(4, "QZ", True)]), [], text)

    def test_a_name_is_found_however_it_is_joined(self):
        for text in ("Blue Heron", "blue-heron.org", "BlueHeron", "BLUE_HERON", "test_blue_heron_x", "blue\n  heron", "my.blueheron.org"):
            self.assertEqual(len(cp.look("a.md", text.encode(), [w(4, "Blue Heron", True)])), 1, text)
        self.assertEqual(cp.look("a.md", b"blue herons, a blue sky, heron", [w(4, "Blue Heron", True)]), [])

    def test_the_place_is_given_and_what_is_public_on_purpose_is_told_apart(self):
        [found] = cp.look("a.md", b"x\nme@home.test\ny\n<me@home.test>", [w(2, "me@home.test", False)])
        self.assertEqual(found, cp.NOTE + " on line 2 of words.txt, at line 2, 4")
        self.assertIn("in the file name", cp.look("me@home.test.md", b"", [w(2, "me@home.test", True)])[0])


class Repository(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(tmp.cleanup)
        self.dir = os.path.realpath(tmp.name)
        self.root, self.remote = os.path.join(self.dir, "repo"), os.path.join(self.dir, "remote.git")
        os.makedirs(self.root)
        subprocess.run(["git", "init", "-q", "--bare", self.remote], check=True)
        self.git("init", "-q", "-b", "main")
        for k, v in (("user.name", "t"), ("user.email", "t@example.com"), ("core.autocrlf", "false")):
            self.git("config", k, v)
        self.git("remote", "add", "origin", self.remote)
        with open(cp.__file__, encoding="utf-8") as f:
            self.commit("check_private.py", f.read())
        self.git("push", "-q", "-u", "origin", "main")
        self.quiet(cp.make_folder, os.path.join(self.dir, "private"), root=self.root)
        with open(os.path.join(self.dir, "private", "words.txt"), "a", encoding="utf-8") as f:
            f.write("Blue Heron\nQz\nx\n")

    def git(self, *args, check=True):
        return subprocess.run(["git", *args], cwd=self.root, check=check, capture_output=True, text=True)

    def quiet(self, f, *args, **kw):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            f(*args, **kw)
        return out.getvalue()

    def commit(self, name, text, message="change"):
        with open(os.path.join(self.root, name), "w", encoding="utf-8", newline="") as f:
            f.write(text)
        self.git("add", "-A")
        self.git("commit", "-qm", message)

    def push(self, *args):
        p = self.git("push", *args, "origin", "main", check=False)
        return p.returncode, p.stdout + p.stderr

    def test_the_folder_has_a_place_for_each_thing_and_git_remembers_it_only_here(self):
        folder = os.path.join(self.dir, "private")
        self.assertLessEqual(set(cp.PLACES), set(os.listdir(folder)))
        self.assertEqual(os.listdir(os.path.join(folder, "store")), [])                     # the store starts empty
        self.assertEqual(os.path.realpath(cp.private_folder(self.root)), folder)
        self.assertEqual([p.pattern for _, p, _ in cp.private_words(self.root)], [cp.pattern("Blue Heron").pattern, cp.pattern("Qz").pattern])         # a single letter would be found everywhere
        self.assertNotIn("private", self.git("ls-files").stdout.replace("check_private.py", ""))
        with self.assertRaises(SystemExit):
            cp.make_folder(os.path.join(self.root, "inside"), root=self.root)

    def test_the_real_stop_words_never_leave_and_the_sample_may(self):
        with open(os.path.join(self.dir, "private", "stop-words", "stop_words.txt"), "w", encoding="utf-8") as f:
            f.write("# mine\n[health]\nbiopsy\nZebra Fever\nmoon pills\nglass knee\nblue lung\n")
        self.commit("words.md", "biopsy\nzebra fever\nand moon pills\n")                   # one that the sample has, one line, and a sentence
        self.assertEqual(self.push()[0], 0)
        for name, text in (("stop_words.txt", "x\n"), ("my-stop-words.csv", "x\n"), ("notes.md", "zebra  FEVER\nmoon pills\n  glass knee\n")):
            self.quiet(cp.install_hook, root=self.root)
            self.commit(name, text)
            code, said = self.push()
            self.assertNotEqual(code, 0, name)
            self.assertIn("stop words", said)
            self.assertNotRegex(said.lower(), "zebra|moon pills")
            self.git("reset", "-q", "--hard", "HEAD~1")
        self.assertEqual(cp.look("a/stop_words.sample.txt", b"biopsy", []), [])
        self.assertTrue(cp.look("a/stop_words.txt", b"", []))

    def test_the_sample_is_the_one_that_is_known(self):
        with open(os.path.join(cp.ROOT, "code", "EmailAnalysis", "intake", "stop_words.sample.txt"), encoding="utf-8") as f:
            self.assertEqual({line.strip() for line in f if line.strip() and not line.startswith(("#", "["))}, cp.SAMPLE_WORDS)

    def test_the_tree_gives_counts_and_no_names(self):
        for name in ("agreements/Blue Heron NDA.docx", "Heron/x"):
            path = os.path.join(self.dir, "private", *name.split("/"))
            os.makedirs(os.path.dirname(path), exist_ok=True)
            open(path, "w").close()
        out = self.quiet(cp.tree, self.root)
        self.assertRegex(out, r"agreements/ +1 files")
        self.assertRegex(out, r"mappings/ +0 files")
        self.assertNotIn("Heron", out)

    def test_a_push_with_something_private_is_stopped_and_an_ordinary_one_is_not(self):
        self.quiet(cp.install_hook, self.root)
        self.commit("a.md", "fine")
        self.assertEqual(self.push()[0], 0, self.push())
        self.commit("b.md", "a visit to Blue Heron")
        code, out = self.push()
        self.assertNotEqual(code, 0)
        self.assertIn("b.md: your private word on line", out)
        self.assertNotIn("Blue Heron", out)
        self.assertEqual(self.push("--no-verify")[0], 0)                                    # the last word is the person's

    def test_a_note_is_shown_and_does_not_stop_a_push(self):
        with open(os.path.join(self.dir, "private", "words.txt"), "a", encoding="utf-8") as f:
            f.write("note: me@home.test\n")
        self.quiet(cp.install_hook, self.root)
        self.commit("n.md", "write to me@home.test")
        code, out = self.push()
        self.assertEqual(code, 0, out)
        self.assertIn("n.md: something you publish on purpose", out)
        self.commit("o.md", "me@home.test saw Blue Heron")
        self.assertNotEqual(self.push()[0], 0)

    def patterns(self, *lines):
        with open(os.path.join(self.dir, "private", "patterns.txt"), "w", encoding="utf-8") as f:
            f.write("# about\n" + "\n".join(lines) + "\n")

    def test_patterns_are_found_by_line_and_never_repeated(self):
        self.patterns(r"\bMRN[ :#-]*\d{6,10}\b", r"note: (?i)^from the desk of", r"é{2}")
        self.quiet(cp.install_hook, self.root)
        self.commit("a.md", "fine\nFrom The Desk Of me\n")
        code, out = self.push()
        self.assertEqual(code, 0, out)
        self.assertIn("a.md: something you publish on purpose, on line 3 of patterns.txt, at line 2", out)
        self.commit("b.md", "MRN: 00123456")
        code, out = self.push()
        self.assertNotEqual(code, 0)
        self.assertIn("b.md: your private word on line 2 of patterns.txt, at line 1", out)
        self.assertNotIn("00123456", out)
        self.commit("b.md", "mrn 1234567 and éé")                                                   # capitals count, and so do accents
        self.assertIn(("b.md", "your private word on line 4 of patterns.txt, at line 1"), cp.in_repository(self.root))
        self.assertNotIn("line 2 of", str(cp.in_repository(self.root)))

    def test_a_pattern_that_does_not_work_stops_the_push_and_is_named(self):
        self.quiet(cp.install_hook, self.root)
        self.commit("a.md", "fine")
        for bad, words in (("(unclosed", "line 2 of patterns.txt is not"), ("x*", "line 2 of patterns.txt matches nothing at all")):
            self.patterns(bad)
            code, out = self.push()
            self.assertNotEqual(code, 0, bad)
            self.assertIn(words, out)
        self.patterns("(a+)+$")
        with unittest.mock.patch.object(cp, "TOO_SLOW_S", 1), self.assertRaisesRegex(SystemExit, "too slow"):
            cp.private_words(self.root)

    def test_the_folder_comes_with_an_example_that_does_nothing_yet(self):
        self.assertEqual(cp._lines(os.path.join(self.dir, "private"), "patterns.txt"), [])
        self.assertRegex(self.quiet(cp.tree, self.root), r"patterns.txt +0 patterns")

    def test_a_file_that_was_added_and_then_deleted_is_still_found(self):
        self.quiet(cp.install_hook, self.root)
        self.commit("k.txt", KEY)
        self.git("rm", "-q", "k.txt")
        self.git("commit", "-qm", "gone")
        self.assertEqual(cp.in_repository(self.root), [])
        code, out = self.push()
        self.assertNotEqual(code, 0)
        self.assertIn("k.txt: a private key", out)

    def test_a_commit_message_is_read_too(self):
        self.quiet(cp.install_hook, self.root)
        self.commit("c.md", "fine", message="after Blue Heron called")
        code, out = self.push()
        self.assertNotEqual(code, 0)
        self.assertIn("the message of commit", out)

    def test_what_is_already_public_is_not_reported_again(self):
        self.commit("d.md", "Blue Heron")
        self.git("push", "-q", "--no-verify", "origin", "main")
        self.quiet(cp.install_hook, self.root)
        self.commit("e.md", "fine")
        self.assertEqual(self.push()[0], 0)
        self.git("switch", "-qc", "another-branch")                                         # the remote knows the commits, not the branch
        self.assertEqual(self.git("push", "origin", "another-branch", check=False).returncode, 0)
        self.assertEqual([where for where, _ in cp.in_repository(self.root)], ["d.md"])

    def test_deleting_a_branch_and_another_hook(self):
        self.assertEqual(cp.in_push(["(delete) " + "0" * 40 + " refs/heads/x " + "1" * 40], self.root), [])
        path = os.path.join(self.root, ".git", "hooks", "pre-push")
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as f:
            f.write("#!/bin/sh\n")
        with self.assertRaisesRegex(SystemExit, "another"):
            cp.install_hook(self.root)


if __name__ == "__main__":
    unittest.main()
