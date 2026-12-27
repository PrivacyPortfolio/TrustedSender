"""Tests for mbox_sender_analysis.py and sender_org_inference.py on made-up mailboxes, and for the history tests of
verify/ on the same files, so the two read a mailbox the same way."""
import contextlib
import csv
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, os.path.join(HERE, "..", "verify"))

import history_checks as H  # noqa: E402
import mbox_sender_analysis as A  # noqa: E402
import sender_org_inference as O  # noqa: E402

ME = "me@mine.test"
GATEWAY = ("mx.google.test;\n       dkim=pass header.i=@shop.example;\n"
           "       gateway.spf=pass (domain mine.test configured 192.0.2.1 as internal address) smtp.mailfrom=news@shop.example")
count = 0


def msg(frm="Shop <news@shop.example>", to=ME, labels="Inbox", **headers):
    global count
    count += 1
    h = {"X-Gmail-Labels": labels, "From": frm, "To": to, "Message-ID": f"<{count}@x>", "Date": "Fri, 25 Dec 2026 15:10:46 +0000",
         "Subject": "Hi", **{k.replace("_", "-"): v for k, v in headers.items()}}
    return ("".join(f"{k}: {v}\n" for k, v in h.items() if v is not None) + "\nhello\n").encode("utf-8")


class Case(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = tmp.name

    def path(self, name):
        return os.path.join(self.dir, name)

    def mbox(self, *messages, name="all.mbox"):
        with open(self.path(name), "wb") as f:
            for m in messages:
                f.write(b"From 1@xxx Fri Dec 25 15:10:46 2026\n" + m + b"\n")
        return self.path(name)

    def rows(self, *messages, me=()):
        senders, _, _ = A.analyze_mbox([self.mbox(*messages)], me)
        return {r["address"]: r for r in A.build_report(senders)}

    def main(self, *argv, module=A):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = module.main(list(argv))
        return code, out.getvalue(), err.getvalue()


class Verdicts(Case):
    def test_a_configured_gateway_is_not_an_spf_pass(self):
        row = self.rows(msg(Authentication_Results=GATEWAY))["news@shop.example"]
        self.assertEqual((row["auth_spf_verdicts_seen"], row["auth_dkim_verdicts_seen"]), (["unknown"], ["pass"]))
        real = self.rows(msg(Authentication_Results="mx; spf=softfail; dmarc=fail"))["news@shop.example"]
        self.assertEqual((real["auth_spf_verdicts_seen"], real["auth_dmarc_verdicts_seen"]), (["softfail"], ["fail"]))

    def test_a_lower_header_which_the_sender_can_write_is_not_read(self):
        raw = msg(Authentication_Results="mx; dkim=none").replace(b"\n\nhello", b"\nAuthentication-Results: forged; spf=pass; dkim=pass\n\nhello")
        row = self.rows(raw)["news@shop.example"]
        self.assertEqual((row["auth_spf_verdicts_seen"], row["auth_dkim_verdicts_seen"]), (["unknown"], ["none"]))


class WhoWroteToWhom(Case):
    def test_every_recipient_counts_not_only_the_first(self):
        sent = msg(frm=ME, to="friend@else.example, sales@shop.example", labels="Sent", Cc="news@shop.example")
        rows = self.rows(msg(), msg(frm="sales@shop.example"), sent)
        self.assertTrue(rows["news@shop.example"]["user_ever_sent_to_this_address"])
        self.assertTrue(rows["sales@shop.example"]["user_ever_sent_to_this_address"])
        self.assertNotIn(ME, rows)

    def test_writing_to_one_address_counts_for_the_company_but_not_at_a_shared_mail_service(self):
        rows = self.rows(msg(), msg(frm="a@gmail.com"), msg(frm=ME, to="sales@mail.shop.example, b@gmail.com", labels="Sent"))
        shop, stranger = rows["news@shop.example"], rows["a@gmail.com"]
        self.assertEqual((shop["user_ever_sent_to_this_address"], shop["user_ever_sent_to_this_company"]), (False, True))
        self.assertIn("another address at this company", shop["migration_candidate_bucket"])
        self.assertFalse(stranger["user_ever_sent_to_this_company"])

    def test_only_the_sent_label_means_sent(self):
        for labels, sent in (("Inbox,Sent to lawyer", False), ("Presentations", False), ('"Sent, later",Inbox', False), ("Sent", True),
                             ("Archived,Sent,Opened", True), ("=?UTF-8?Q?Sent,Caf=C3=A9?=", True)):
            self.assertEqual(bool(self.rows(msg(labels=labels))), not sent, labels)

    def test_imap_folders_and_own_addresses(self):
        for folder, sent in (("[Gmail]/Sent Mail", True), ("INBOX.Sent", True), ("Sent Items", True), ("SentItems", True), ("Presentations", False)):
            self.assertEqual(bool(self.rows(msg(labels=None, X_Source_Folder=folder))), not sent, folder)
        plain = msg(frm=f"Me <{ME.upper()}>", to="news@shop.example", labels=None)
        self.assertTrue(self.rows(msg(), plain, me=[ME])["news@shop.example"]["user_ever_sent_to_this_address"])


class Counting(Case):
    def test_spam_is_counted_apart_and_trash_is_not_spam(self):
        rows = self.rows(msg(), msg(labels="Trash"), msg(labels="Spam", List_Unsubscribe="<https://x.example>"), msg(frm="x@bad.example", labels="Spam"),
                         msg(labels=None, X_Source_Folder="Junk"))
        shop = rows["news@shop.example"]
        self.assertEqual((shop["message_count"], shop["spam_count"], shop["list_unsubscribe_present_count"]), (2, 2, 0))
        self.assertIn("only seen in spam", rows["x@bad.example"]["migration_candidate_bucket"])

    def test_an_unsubscribe_header_makes_it_bulk(self):
        rows = self.rows(msg(List_Unsubscribe="<https://x.example>"), msg(frm="p@person.example"), msg(frm="old@list.example", Precedence="Bulk"))
        self.assertIn("one-way/bulk", rows["news@shop.example"]["migration_candidate_bucket"])
        self.assertIn("one-way/bulk", rows["old@list.example"]["migration_candidate_bucket"])
        self.assertIn("review (", rows["p@person.example"]["migration_candidate_bucket"])

    def test_the_same_message_in_two_exports_is_one(self):
        raw, no_id = msg(), msg(Message_ID=None)
        one, two = self.mbox(raw, no_id, name="1.mbox"), self.mbox(raw, no_id, name="2.mbox")
        senders, total, _ = A.analyze_mbox([one, two])
        self.assertEqual((senders["news@shop.example"]["message_count"], total), (3, 3))       # without an id they cannot be told apart

    def test_raw_non_english_headers_do_not_stop_the_run(self):
        for headers in ({"labels": "Inbox,Café"}, {"frm": "Café <news@shop.example>"}, {"Subject": "Café"}, {"Reply_To": "Café <c@d.example>"},
                        {"Authentication_Results": "mx; spf=pass (café)"}, {"Date": "Fri, 99 Foo 2026"}, {"Precedence": "é"}):
            with self.subTest(headers):
                raw = msg(**headers)
                self.assertEqual(self.rows(raw)["news@shop.example"]["message_count"], 1)
                H.History([self.mbox(raw)], "shop.example")


class SameMailbox(Case):
    def test_the_history_tests_see_what_the_report_sees(self):
        path = self.mbox(msg(), msg(labels="Spam"), msg(labels="Inbox,Sent to lawyer"), msg(frm=ME, to="x@a.example, news@shop.example", labels="Sent"))
        history = H.History([path], "shop.example")
        senders, _, _ = A.analyze_mbox([path])
        self.assertEqual((len(history.received), len(history.sent)), (2, 1))
        self.assertEqual((senders["news@shop.example"]["message_count"], senders["news@shop.example"]["sent_to_address_count"]), (2, 1))


class Commands(Case):
    def test_a_company_summary_adds_up_its_addresses_and_writes_no_file(self):
        path = self.mbox(msg(Authentication_Results=GATEWAY, List_Unsubscribe="<https://x.example>"), msg(frm="sales@mail.shop.example"), msg(labels="Spam"),
                         msg(frm="x@other.example"), msg(frm=ME, to="sales@shop.example, news@shop.example", labels="Sent"), msg(frm=ME, to="help@shop.example", labels="Sent"))
        here = os.getcwd()
        os.chdir(self.dir)
        self.addCleanup(os.chdir, here)
        for asked in ("shop.example", "news@mail.SHOP.example"):
            code, out, err = self.main(path, "--sender", asked)
            self.assertEqual((code, err), (0, ""))
            lines = dict(ln.split(None, 1) for ln in out.splitlines() if ln.startswith(("messages", "SPF", "DKIM")))
            self.assertEqual(lines["messages"], "2, 2026-12-25 to 2026-12-25")
            self.assertEqual((lines["SPF"], lines["DKIM"]), ("none recorded 2", "pass 1, none recorded 1"))
            self.assertRegex(out, r"filed as spam +1 ")
            self.assertRegex(out, r"you wrote +2 message")                 # two messages, though one names two addresses
            self.assertNotIn("other.example", out)
        self.assertEqual(os.listdir(self.dir), ["all.mbox"])
        self.assertIn("No mail from absent.example", self.main(path, "--sender", "absent.example")[1])

    def test_a_folder_of_mailboxes_and_messages_is_read_whole(self):
        self.mbox(msg(), name="1.mbox")
        self.mbox(msg(), name="2.MBOX")
        with open(self.path("3.eml"), "wb") as f:
            f.write(msg())
        self.assertEqual(A.analyze_mbox([self.dir])[1], 3)

    def test_a_missing_mailbox_is_an_error_and_is_not_created(self):
        code, _, err = self.main(self.path("typo.mbox"), "--out", self.path("r.json"))
        self.assertEqual((code, os.listdir(self.dir)), (2, []))
        self.assertIn("no such mailbox", err)

    def test_the_two_scripts_work_together_with_names_windows_cannot_encode(self):
        path = self.mbox(msg(frm="Shop <нов@shop.example>"), msg(frm="nobody"), msg(frm="x@costco.example"))
        self.assertEqual(self.main(path, "--out", self.path("r.json"), "--csv", self.path("r.csv"))[0], 0)
        self.assertEqual(self.main(self.path("r.csv"), "--out", self.path("o.csv"), module=self.org())[0], 0)
        with open(self.path("o.csv"), encoding="utf-8", newline="") as f:
            guesses = {r["domain"]: r["org_guess"] for r in csv.DictReader(f)}
        self.assertEqual((guesses["shop.example"], guesses["costco.example"]), ("Shop", "Costco"))
        with open(self.path("r.json"), encoding="utf-8") as f:
            self.assertEqual(len(json.load(f)), len(guesses))

    @staticmethod
    def org():
        class Module:
            @staticmethod
            def main(argv):
                old, sys.argv = sys.argv, ["x", *argv]
                try:
                    return O.main()
                finally:
                    sys.argv = old
        return Module

    def test_the_second_script_says_whom_an_invitation_seems_to_be_for(self):
        path = self.mbox(msg(frm="a@acme.example"))
        self.main(path, "--out", self.path("r.json"), "--csv", self.path("r.csv"))
        for name, frm, says in (("1.eml", "no-reply@zoom.us", "Seems to be for Acme (acme.example), confidence low; you have mail from them"),
                                ("2.eml", "x@acme.example", "Nothing to add")):
            with open(self.path(name), "wb") as f:
                f.write(msg(frm=frm).replace(b"hello", b"Join Acme on Friday"))
            code, out, _ = self.main(self.path("r.csv"), "--message", self.path(name), "--out", self.path("o.csv"), module=self.org())
            self.assertEqual(code, 0)
            self.assertIn(says, out)
        self.assertFalse(os.path.exists(self.path("o.csv")))
        self.assertEqual(self.main(self.path("r.csv"), "--message", self.path("none.eml"), module=self.org())[0], 2)

    def test_the_second_script_refuses_what_is_not_a_report(self):
        with open(self.path("x.csv"), "w", encoding="utf-8") as f:
            f.write("a,b\n1,2\n")
        for name in ("x.csv", "none.csv"):
            self.assertEqual(self.main(self.path(name), "--out", self.path("o.csv"), module=self.org())[0], 2)
        self.assertFalse(os.path.exists(self.path("o.csv")))


class Names(unittest.TestCase):
    def test_company_names(self):
        for domain, name in (("costco.com", "Costco"), ("cisco.com", "Cisco"), ("acmecorp.com", "Acme"), ("acme-group-co.com", "Acme"),
                             ("mail.example.org.uk", "Example"), ("news.health.gov.uk", "Health"), ("zinc.com", "Zinc")):
            self.assertEqual(O.infer_organization(domain)[0], name, domain)

    def test_a_name_does_not_change_from_run_to_run(self):
        code = "import sender_org_inference as s; print([s.guess_org_name(n) for n in ('acmegroupco', 'acmecorpinc', 'acme-holdings-group')])"
        seen = {subprocess.run([sys.executable, "-c", code], cwd=os.path.dirname(HERE), capture_output=True, text=True, check=True,
                               env={**os.environ, "PYTHONHASHSEED": str(n)}).stdout for n in range(1, 6)}
        self.assertEqual(len(seen), 1, seen)


if __name__ == "__main__":
    unittest.main()
