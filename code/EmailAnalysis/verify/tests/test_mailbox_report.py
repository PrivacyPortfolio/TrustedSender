"""Tests for mailbox_index.py and mailbox_report.py on made-up mailboxes. DNS and the registry are fakes."""
import contextlib
import csv
import io
import os
import sys
import tempfile
import unittest
import unittest.mock
from datetime import datetime, timedelta, timezone
from email.utils import format_datetime

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

import mailbox_index as I  # noqa: E402
import mailbox_report as R  # noqa: E402
from dnsutil import DnsError  # noqa: E402
from factors import FACTORS  # noqa: E402
from fakedns import FakeDns  # noqa: E402
from mbox_sender_analysis import message_kind  # noqa: E402

DAY0 = datetime(2026, 1, 1, 12, tzinfo=timezone.utc)
ME = "me@mine.example"


def raw(day=0, frm="Ann <ann@shop.example>", to=ME, mid=None, text="hello", **headers):
    h = {"From": frm, "To": to, "Date": format_datetime(DAY0 + timedelta(days=day)), "Message-ID": mid or f"<{day}.{frm.split('<')[-1].strip('>')}>",
         "Subject": "Hi", "Content-Type": "text/plain; charset=utf-8", **{k.replace("_", "-"): v for k, v in headers.items()}}
    return ("".join(f"{k}: {v}\n" for k, v in h.items() if v is not None) + f"\n{text}\n").encode("utf-8")


def notice(day, about, action="failed", part="message/rfc822", **headers):
    original = f"\n--b\nContent-Type: {part}\n\nFrom: {ME}\nMessage-ID: {about}\nSubject: Private subject\n\nPrivate body\n" if about else ""
    return raw(day, "MAILER-DAEMON@relay.host.example", mid=f"<n{day}{about}{action}>", Content_Type='multipart/report; report-type=delivery-status; boundary="b"',
               text=f"--b\nContent-Type: text/plain\n\nSorry\n--b\nContent-Type: message/delivery-status\n\nReporting-MTA: dns; x\n\n"
                    f"Final-Recipient: rfc822; secret@person.example\nAction: {action}\nStatus: 5.1.1 (bad)\n{original}\n--b--", **headers)


class Case(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.mail, self.out = os.path.join(tmp.name, "mail"), os.path.join(tmp.name, "out")
        os.mkdir(self.mail)
        os.mkdir(self.out)

    def write(self, *messages):
        for n, m in enumerate(messages):
            with open(os.path.join(self.mail, f"{n:03}.eml"), "wb") as f:
                f.write(m)

    def report(self, *messages, args=(), **kw):
        self.write(*messages)
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            self.assertEqual(R.main([self.mail, "--me", ME, "--out", self.out, *args], **kw), 0, err.getvalue())
        self.stdout, self.stderr = out.getvalue(), err.getvalue()
        return self.rows("emails.csv")

    def rows(self, name):
        with open(os.path.join(self.out, name), encoding="utf-8", newline="") as f:
            return list(csv.DictReader(f))


class Kinds(unittest.TestCase):
    def test_kinds(self):
        from email import message_from_bytes
        for headers, kind in (({}, "personal"), ({"List_Unsubscribe": "<https://x.example>"}, "bulk"), ({"List_Id": "<l.example>"}, "bulk"),
                              ({"Precedence": "Bulk"}, "bulk"), ({"Auto_Submitted": "auto-generated"}, "service notice"), ({"Auto_Submitted": "no"}, "personal"),
                              ({"frm": "no-reply@shop.example"}, "service notice"), ({"Auto_Submitted": "auto-replied (vacation)"}, "auto-reply"),
                              ({"frm": "Mailer-Daemon@relay.example"}, "delivery notice"), ({"frm": "postmaster@shop.example"}, "personal")):
            self.assertEqual(message_kind(message_from_bytes(raw(**headers))), kind, headers)
        self.assertEqual(message_kind(message_from_bytes(notice(1, "<x>").replace(b"MAILER-DAEMON", b"bounces"))), "delivery notice")


class Emails(Case):
    def test_every_email_has_a_row_with_every_factor_and_mine_do_not(self):
        rows = self.report(raw(0), raw(1, "x@else.example", X_Gmail_Labels="Spam"), raw(2, "nobody"), raw(3, ME, to="ann@shop.example"), raw(0))
        self.assertEqual([(r["from_address"], r["spam"]) for r in rows], [("ann@shop.example", "no"), ("x@else.example", "yes"), ("nobody", "no")])
        for r in rows:
            for fid in FACTORS:
                self.assertIn(r[f"{fid} label"], ("Validated", "Observed", "Inferred", "Unknown"), fid)

    def test_an_email_is_judged_on_what_had_arrived_by_then(self):
        rows = self.report(*[raw(d) for d in (0, 1, 2)], raw(3, "x@else.example"))
        self.assertEqual([r["beh-freq"] for r in rows], ["1", "2", "3", "1"])

    def test_a_look_alike_is_noticed_only_after_the_real_one_has_written(self):
        rows = self.report(raw(0, "a@modem-shop.com"), raw(1, "a@modern-shop.com"))
        self.assertEqual([r["id-imitate"] for r in rows], ["", "yes"])

    def test_no_subject_body_link_or_recipient_reaches_a_file(self):
        self.report(raw(0, text="Please confirm your private-word at https://link.example/private-link", Subject="private-subject"), notice(1, "<gone>"))
        with open(os.path.join(self.out, "emails.csv"), encoding="utf-8") as f:
            text = f.read()
        for secret in ("private", "Private", "secret@", "link.example"):
            self.assertNotIn(secret, text)
        self.assertEqual(self.rows("emails.csv")[0]["con-ask"], "yes")

    def test_a_cell_never_starts_a_formula(self):
        rows = self.report(raw(0, "=cmd@shop.example"))
        self.assertEqual(rows[0]["from_address"], "'=cmd@shop.example")

    def test_one_odd_message_does_not_stop_the_run(self):
        real = R.F.V.CHECKS["con-type"]

        def breaks(p):
            if "x@else.example" in str(p.msg["From"]):
                raise RuntimeError("odd")
            return real(p)
        with unittest.mock.patch.dict(R.F.V.CHECKS, {"con-type": breaks}):
            rows = self.report(raw(0), raw(1, "x@else.example"))
        self.assertEqual([r["con-type label"] for r in rows], ["Unknown", "Test failed"])
        self.assertIn("con-type test broke on 1", self.stderr)

    def test_live_asks_once_for_each_domain_and_only_when_told(self):
        dns, asked = FakeDns(broken=["_mta-sts.bad.example"]), []

        class Rdap:
            def domain(self, name):
                asked.append(name)
                return None
        messages = [raw(d) for d in range(3)] + [raw(d, "x@bad.example") for d in range(3)]
        self.report(*messages, dns=dns, rdap=Rdap())
        self.assertEqual((dns.asked, asked), ([], []))
        with unittest.mock.patch.object(R.time, "sleep"):
            rows = self.report(*messages, args=["--live"], dns=dns, rdap=Rdap())
        self.assertEqual(sorted(asked), ["bad.example", "shop.example"])
        self.assertEqual(sum("_mta-sts.bad.example" in str(q) for q in dns.asked), 1)                 # a failure is remembered too
        self.assertEqual({r["inf-policy label"] for r in rows if r["from_domain"] == "bad.example"}, {"Unknown"})

    def test_the_output_folder_and_the_mail_must_exist(self):
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(R.main([self.mail, "--me", ME, "--out", os.path.join(self.out, "none")]), 2)
            self.assertEqual(R.main([os.path.join(self.mail, "none.mbox"), "--me", ME, "--out", self.out]), 2)


class DeliveryNotices(Case):
    def test_a_notice_is_matched_with_the_message_it_is_about(self):
        rows = self.report(raw(0, ME, to="secret@person.example", mid="<mine>"), notice(1, "<mine>"), notice(2, "<other>"), notice(3, None),
                           notice(4, "<mine>", part="text/rfc822-headers"), notice(5, "<mine>", action="delayed"))
        self.assertEqual([(r["delivery_action"], r["delivery_status"], r["delivery_about"]) for r in rows],
                         [("failed", "5.1.1", "yours"), ("failed", "5.1.1", "not in sent"), ("failed", "5.1.1", "cannot tell"),
                          ("failed", "5.1.1", "yours"), ("delayed", "5.1.1", "yours")])
        self.assertIn("delivery failures, yours: 2", self.stdout)
        self.assertIn("delivery failures, not in sent: 1", self.stdout)

    def test_a_notice_with_no_report_uses_its_one_reference(self):
        plain = raw(1, "MAILER-DAEMON@relay.example", In_Reply_To="<mine>")
        two = raw(2, "MAILER-DAEMON@relay.example", References="<mine> <b>")
        rows = self.report(raw(0, ME, to="a@b.example", mid="<mine>"), plain, two)
        self.assertEqual([r["delivery_about"] for r in rows], ["yours", "cannot tell"])


if __name__ == "__main__":
    unittest.main()
