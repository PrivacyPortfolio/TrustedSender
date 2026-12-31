"""Stop words: what is found, what is not, and that no word gets out."""
import contextlib
import io
import os
import sys
import tempfile
import time
import unittest
from email.message import EmailMessage
from unittest import mock

import boto3
from moto import mock_aws

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
import stop_words as sw
import safe_copy

LIST = "# mine\n\nBiopsy\nlab results\ndiagnos*\nCrohn's\ncafé\nclinic.example\n"


def mail(text="hello", subject="s", sender="ann@shop.example", html=None, name=None):
    m = EmailMessage()
    m["From"], m["Subject"] = sender, subject
    m.set_content(text)
    if html:
        m.add_alternative(html, subtype="html")
    if name:
        m.add_attachment(b"biopsy", maintype="application", subtype="pdf", filename=name)
    return safe_copy.read(m.as_bytes())


class Finding(unittest.TestCase):
    def setUp(self):
        self.words = sw.parse(LIST)

    def test_it_is_found_wherever_an_agent_would_see_it(self):
        for name, copy, line in (("text", mail("your BIOPSY is ready"), 3), ("subject", mail(subject="Biopsy"), 3), ("the sender's name", mail(sender="Biopsy Desk <a@b.example>"), 3),
                                 ("the sender's address", mail(sender="desk@biopsy.example"), 3), ("the name of an attachment", mail(name="biopsy_ann.pdf"), 3),
                                 ("a name written as one word", mail(name="AnnBiopsy2026.pdf"), 3), ("the other text", mail(html="<p>your <b>bi</b>opsy</p>"), 3),
                                 ("a web address", mail("see https://my.clinic.example/x"), 8), ("the far end of a long one", mail("word " * 100_000 + "biopsy"), 3)):
            self.assertEqual(self.words.lines(copy), [line], name)

    def test_how_it_may_be_written(self):
        for text, line in (("Lab\nResults", 4), ("lab-results", 4), ("LAB_RESULTS", 4), ("diagnosis", 5), ("diagnosed", 5), ("Crohn\u2019s", 6), ("CAFE\u0301", 7), ("cafe", 7),
                           ("bi\u200bopsy", 3), ("bi\u00adopsy", 3), ("\uff42\uff49\uff4f\uff50\uff53\uff59", 3)):
            self.assertEqual(self.words.lines(mail(text)), [line], text)

    def test_what_it_is_not(self):
        for text in ("biopsychosocial", "autobiopsy", "lab and results", "results lab", "lab", "a diagram", "crohn", "clinic", ""):
            self.assertFalse(self.words.found_in(mail(text)), text)
        self.assertFalse(self.words.found_in(mail(name="scan.pdf")), "an attachment is not opened")

    def test_many_words_and_a_long_message_take_no_time(self):
        words = sw.parse("\n".join(f"word{n} next{n}\nstart{n}*" for n in range(9_000)))
        begun = time.monotonic()
        self.assertFalse(words.found_in(mail("other words here " * 50_000)))
        self.assertLess(time.monotonic() - begun, 20)


class TheList(unittest.TestCase):
    def test_a_line_that_cannot_work_is_refused_by_number(self):
        for bad in ("***", "*", "ab*", "...", "diag*nosis", "zebra *", "*zebra"):
            with self.assertRaises(sw.BadList) as e:
                sw.parse(f"zebra\n{bad}\n")
            self.assertIn(": 2.", str(e.exception), bad)
            self.assertNotIn("zebra", str(e.exception))
        for empty in ("", "# only this\n\n"):
            with self.assertRaises(sw.BadList):
                sw.parse(empty)

    def test_health_words_stand_below_their_heading(self):
        words = sw.parse("divorce\n[Health]\nbiopsy\nlab results\n[other]\nstrike")
        for text, any_, health in (("biopsy", True, True), ("lab results and a biopsy", True, True), ("divorce", True, False), ("strike", True, False), ("biopsy, divorce", True, False), ("hello", False, False)):
            self.assertEqual((words.found_in(mail(text)), words.health_only(mail(text))), (any_, health), text)
        self.assertEqual(words.about_health, 2)
        self.assertFalse(sw.parse("biopsy").health_only(mail("biopsy")), "a word is about health only if the list says so")
        self.assertNotEqual(sw.parse("biopsy").fingerprint(b"k"), sw.parse("[health]\nbiopsy").fingerprint(b"k"))
        for bad in ("[helth]", "[health", "[]"):
            with self.assertRaises(sw.BadList):
                sw.parse(f"zebra\n{bad}\nbiopsy")

    def test_the_sample_works(self):
        with open(os.path.join(HERE, "..", "stop_words.sample.txt"), encoding="utf-8") as f:
            words = sw.parse(f.read())
        self.assertTrue(words.found_in(mail("Your lab results are in the patient portal")))

    def test_the_fingerprint_needs_the_key_and_changes_with_the_list(self):
        a, b = sw.parse("biopsy"), sw.parse("biopsy*")
        self.assertEqual(a.fingerprint(b"k"), sw.parse("# x\nBIOPSY").fingerprint(b"k"))
        self.assertEqual(len({a.fingerprint(b"k"), a.fingerprint(b"other"), b.fingerprint(b"k")}), 3)


class Kept(unittest.TestCase):
    def setUp(self):
        aws = mock_aws()
        aws.start()
        self.addCleanup(aws.stop)
        self.s3 = boto3.client("s3", region_name="us-east-1")
        self.s3.create_bucket(Bucket="kept")

    def test_there_and_back_encrypted(self):
        get = sw.S3StopWords(self.s3, "kept")
        self.assertIsNone(get())
        self.assertEqual(sw.put(self.s3, "kept", LIST), 6)
        self.assertEqual(self.s3.head_object(Bucket="kept", Key=sw.KEY)["ServerSideEncryption"], "AES256")
        self.assertTrue(get().found_in(mail("biopsy")))
        with self.assertRaises(sw.BadList):
            sw.put(self.s3, "kept", "ok word\n**\n")
        self.assertEqual(len(get()), 6)                                          # a bad list does not replace a good one
        key = "arn:aws:kms:us-east-1:123456789012:key/k"
        sw.put(self.s3, "kept", LIST, key)
        self.assertEqual(self.s3.head_object(Bucket="kept", Key=sw.KEY)["ServerSideEncryption"], "aws:kms")

    def test_trouble_is_not_the_same_as_no_list(self):
        with self.assertRaises(Exception):
            sw.S3StopWords(self.s3, "no-such-bucket")()
        for body in (b"", b"\xff\xfe\xff", b"a" * (sw.MAX_LIST + 1)):
            self.s3.put_object(Bucket="kept", Key=sw.KEY, Body=body)
            with self.assertRaises(ValueError):
                sw.S3StopWords(self.s3, "kept")()


class Commands(unittest.TestCase):
    def run_it(self, *argv, text=LIST):
        out = io.StringIO()
        with mock.patch.object(sw, "private_list", return_value=text), contextlib.redirect_stdout(out):
            sw.main(argv)
        return out.getvalue()

    def test_they_say_how_many_and_which_line_and_never_a_word(self):
        self.assertIn("6 words", self.run_it("check"))
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "m.eml")
            for raw, says in ((b"Subject: biopsy\r\n\r\nx", "line 3 of"), (b"Subject: x\r\n\r\nx", "Nothing on your list"), (b"Content-Type: application/pkcs7-mime\r\n\r\nx", "would be held")):
                with open(path, "wb") as f:
                    f.write(raw)
                said = self.run_it("try", path)
                self.assertIn(says, said)
                self.assertNotIn("iopsy", said)
        with self.assertRaises(SystemExit) as e:
            self.run_it("check", text="zebra\n*")
        self.assertNotIn("zebra", str(e.exception))


if __name__ == "__main__":
    unittest.main()
