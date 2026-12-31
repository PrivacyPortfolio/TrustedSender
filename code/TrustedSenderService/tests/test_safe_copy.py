"""A safe copy: the words come through, and nothing that loads, opens, hides or runs does."""
import json
import os
import sys
import unittest
import unittest.mock
from email.message import EmailMessage

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import safe_copy  # noqa: E402


def mail(text=None, html=None, **headers):
    m = EmailMessage()
    m["From"], m["Subject"], m["Date"] = headers.get("sender", "Ann <ann@shop.example>"), headers.get("subject", "Order"), "Thu, 31 Dec 2026 10:00:00 +0000"
    if text is not None:
        m.set_content(text)
    if html is not None:
        m.add_alternative(html, subtype="html") if text is not None else m.set_content(html, subtype="html")
    return m


class Copy(unittest.TestCase):
    def test_the_words_and_the_three_headers(self):
        got = safe_copy.make(mail("Hello,\n\nyour order is ready.\n", subject="Bestellung für Sie").as_bytes())
        self.assertEqual(got, {"from": "Ann <ann@shop.example>", "subject": "Bestellung für Sie", "date": "Thu, 31 Dec 2026 10:00:00 +0000",
                               "text": "Hello,\n\nyour order is ready.", "truncated": False, "attachments": 0})

    def test_nothing_that_runs_or_loads(self):
        got = safe_copy.make(mail(html='<html><head><title>T</title><style>p{x:y}</style></head><body><script>alert(1)</script><p>Dear <b>you</b></p>'
                                       '<img src="https://track.example/p.gif" alt="z"><iframe src="https://e.example">in</iframe><svg><text>s</text></svg>'
                                       '<p onclick="x()">Bye &lt;b&gt;</p></body></html>').as_bytes())["text"]
        self.assertEqual(got, "Dear you\n[picture]\nBye <b>")

    def test_a_link_shows_where_it_leads_and_is_none(self):
        got = safe_copy.make(mail("See https://pay.example/a?b=c or www.pay.example/x or HTTP://X.example.",
                                  '<a href="https://evil.example/login">https://bank.example</a> <a href="javascript:x()">click</a> <a href="https://[bad">y</a>').as_bytes())["text"]
        self.assertNotRegex(got, r"(?i)https?://|www\.|javascript|evil\.example|bank\.example")
        self.assertIn("hxxps://pay[.]example/a?b=c", got)
        self.assertIn("hxxps://bank[.]example [link to evil[.]example]", got)
        self.assertIn("click [link to something else]", got)

    def test_both_versions_are_shown_when_there_are_two(self):
        got = safe_copy.make(mail("the harmless one", "<p>the other one</p>").as_bytes())["text"]
        self.assertEqual(got, "the harmless one\n\nthe other one")

    def test_attachments_are_counted_and_not_named_or_opened(self):
        m = mail("see attached")
        m.add_attachment(b"MZ-secret", maintype="application", subtype="octet-stream", filename="invoice.exe")
        m.add_attachment("text-secret", filename="notes.txt")
        inner = mail("inner-secret")
        m.add_attachment(inner)
        got = safe_copy.make(m.as_bytes())
        self.assertEqual((got["attachments"], got["text"]), (3, "see attached"))
        self.assertNotRegex(json.dumps(got), "secret|invoice|notes")
        named = safe_copy.make(b'Content-Type: text/plain; name="a.txt"\r\nContent-Disposition: inline; filename="a.txt"\r\n\r\nsecret')
        self.assertEqual((named["attachments"], named["text"]), (1, ""))

    def test_what_hides_or_turns_text_is_left_out(self):
        got = safe_copy.make(mail("pay\u202eevil\u202c zero\u200bwidth \x07bell\x1b[31m", sender='"Bank\u202e" <a@b.example>').as_bytes())
        self.assertEqual(got["text"], "payevil zerowidth bell[31m")
        self.assertNotIn("\u202e", got["from"])
        two = safe_copy.make(b"From: a@b.example\r\nSubject: one\r\n two\r\n\r\nx")
        self.assertEqual(two["subject"], "one two")

    def test_it_ends(self):
        got = safe_copy.make(mail("a" * 50_000, subject="s" * 900).as_bytes())
        self.assertEqual((len(got["text"]), got["truncated"], len(got["subject"])), (safe_copy.MAX_TEXT, True, safe_copy.MAX_LINE))
        deep = b"Content-Type: text/plain\r\n\r\nx"
        for n in range(3000):
            deep = b"Content-Type: multipart/mixed; boundary=b%d\r\n\r\n--b%d\r\n" % (n, n) + deep
        wide = b"Content-Type: multipart/mixed; boundary=b\r\n\r\n" + b"--b\r\nContent-Type: text/plain\r\n\r\nx\r\n" * 5000 + b"--b--"
        self.assertEqual(safe_copy.make(wide)["text"].count("x"), safe_copy.MAX_PARTS)
        for raw in (deep, wide):
            try:
                self.assertLessEqual(len(safe_copy.make(raw)["text"]), safe_copy.MAX_TEXT)
            except safe_copy.Unreadable:
                pass

    def test_rubbish_is_shown_or_refused_and_never_an_error(self):
        for raw in (b"", b"\xff\xfe\x00", b"From: =?utf-8?q?=ZZ?=\r\n\r\nx", b"Content-Type: text/plain; charset=nonsense\r\n\r\n\xe9t\xe9", b"Content-Type: text/plain; charset=\"\x00\"\r\n\r\nx",
                    b"Content-Type: multipart/mixed\r\n\r\nx", b"Content-Type: text/html\r\n\r\n<a href='x'<<b></style></a></a>", b"Content-Transfer-Encoding: base64\r\n\r\n!!!"):
            try:
                self.assertIsInstance(safe_copy.make(raw)["text"], str)
            except safe_copy.Unreadable:
                pass

class Whole(unittest.TestCase):
    """What is searched, and what an agent gets."""

    def test_all_of_the_text_and_the_whole_subject(self):
        got = safe_copy.read(mail("a" * 50_000 + " end", subject="s" * 900 + " end").as_bytes())
        self.assertTrue(got["text"].endswith(" end") and got["subject"].endswith(" end"))
        self.assertIsNone(got["unread"])

    def test_an_attachment_is_described_and_never_decoded(self):
        m, inner = mail("hello"), mail("inner words", subject="inner subject")
        m.add_attachment(b"\x00secret" * 100, maintype="application", subtype="pdf", filename="r\u00e9sum\u00e9.pdf")
        m.add_attachment("secret text", subtype="plain", filename="notes.txt")
        m.add_attachment(inner)
        with unittest.mock.patch.object(safe_copy, "_text", side_effect=safe_copy._text) as decoded:
            got = safe_copy.read(m.as_bytes())
        self.assertEqual(decoded.call_count, 1)
        self.assertEqual([(a["name"], a["type"]) for a in got["attachments"]], [("r\u00e9sum\u00e9.pdf", "application/pdf"), ("notes.txt", "text/plain"), ("", "message/rfc822")])
        self.assertAlmostEqual(got["attachments"][0]["size"], 700, delta=3)
        self.assertEqual((got["text"], got["unread"]), ("hello", None))
        for secret in ("secret", "inner"):
            self.assertNotIn(secret, json.dumps(got))

    def test_what_could_not_be_read_in_full_says_so(self):
        many = b"Content-Type: multipart/mixed; boundary=b\r\n\r\n" + b"--b\r\nContent-Type: text/plain\r\n\r\nx\r\n" * (safe_copy.MAX_PARTS + 1) + b"--b--"
        nested = b"Content-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\n\r\nhello\r\n--b\r\nContent-Type: application/octet-stream; name=smime.p7m\r\n\r\nAAAA\r\n--b--"
        for name, raw, want in (("S/MIME", b"Content-Type: application/pkcs7-mime; smime-type=enveloped-data\r\n\r\nAAAA", "encrypted"),
                                ("PGP/MIME", b"Content-Type: multipart/encrypted; boundary=b\r\n\r\n--b\r\nContent-Type: application/pgp-encrypted\r\n\r\nVersion: 1\r\n--b--", "encrypted"),
                                ("PGP in the text", b"\r\nHi\r\n-----BEGIN PGP MESSAGE-----\r\nAAAA\r\n", "encrypted"), ("beside the text", nested, "encrypted"),
                                ("no way to tell the parts apart", b"Content-Type: multipart/mixed\r\n\r\nhello", "damaged"),
                                ("an unknown alphabet", b"Content-Type: text/plain; charset=nonsense\r\n\r\n\xe9t\xe9", "damaged"),
                                ("an unknown encoding", b"Content-Transfer-Encoding: x-odd\r\n\r\nhello", "damaged"),
                                ("broken base64", b"Content-Transfer-Encoding: base64\r\n\r\naGVsb", "damaged"), ("too many parts", many, "too-large")):
            self.assertEqual(safe_copy.read(raw)["unread"], want, name)
        longest, safe_copy.MAX_READ = safe_copy.MAX_READ, 10
        try:
            self.assertEqual(safe_copy.read(b"\r\n" + b"a" * 11)["unread"], "too-large")
        finally:
            safe_copy.MAX_READ = longest

    def test_ordinary_mail_counts_as_read(self):
        signed = b"Content-Type: multipart/signed; boundary=b\r\n\r\n--b\r\n\r\nhello\r\n--b\r\nContent-Type: application/pkcs7-signature; name=smime.p7s\r\n\r\nAAAA\r\n--b--"
        for name, raw in (("signed", signed), ("says ascii and is not", b"Content-Type: text/plain; charset=us-ascii\r\n\r\nJos\xe9 hello"), ("empty", b"From: a@b.example\r\n\r\n"),
                          ("only a picture", b"Content-Type: image/png\r\nContent-Transfer-Encoding: base64\r\n\r\nAAAA")):
            self.assertIsNone(safe_copy.read(raw)["unread"], name)

    def test_a_head_that_nobody_closed_hides_nothing(self):
        self.assertIn("hello", safe_copy.read(mail(html="<html><head><body><p>hello</p></body></html>").as_bytes())["text"])


if __name__ == "__main__":
    unittest.main()
