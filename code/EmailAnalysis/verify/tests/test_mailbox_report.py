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
from sender_org_inference import organization_behind  # noqa: E402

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

    def test_a_failure_among_the_responses(self):
        self.report(raw(0, ME, to="a@b.example", mid="<mine>", text="Can you help?"), notice(1, "<mine>"), raw(2, ME, to="a@b.example", mid="<late>", text="And?"),
                    notice(3, "<late>", action="delayed"))
        self.assertEqual([r["outcome"] for r in self.rows("responses.csv")], ["delivery failed", "nothing"])


def sent(day, mid, text="Can you help?", to="Help <help@shop.example>", **h):
    return raw(day, ME, to=to, mid=mid, text=text, **h)


class Responses(Case):
    def outcomes(self, *messages):
        self.report(*messages)
        return [(r["outcome"], r["days_to_answer"], r["days_to_first_automatic"]) for r in self.rows("responses.csv")]

    def test_the_four_outcomes_are_measured_from_what_comes_back(self):
        got = self.outcomes(sent(0, "<a>"), raw(2, In_Reply_To="<a>"), sent(3, "<b>", Subject="B"), raw(3.5, "no-reply@shop.example", References="<b>"),
                            sent(5, "<c>", Subject="C"), raw(9, "x@else.example"))
        self.assertEqual(got, [("answered", "2.0", ""), ("automatic only", "", "0.5"), ("nothing", "", "")])
        self.assertEqual([r["days_waiting"] for r in self.rows("responses.csv")], ["", "6.0", "4.0"])

    def test_a_ticket_that_is_followed_up_is_answered_and_one_that_is_not_is_not(self):
        receipt = raw(0.1, "help@shop.example", In_Reply_To="<a>", Auto_Submitted="auto-generated", Subject="[Ticket #48213] Hi", mid="<r>")
        self.assertEqual(self.outcomes(sent(0, "<a>"), receipt, raw(3, "agent@shop.example", Subject="Your case 99999"), raw(4, "agent@shop.example", Subject="Ticket #48213 update")),
                         [("answered", "4.0", "0.1")])
        self.assertEqual(self.outcomes(sent(0, "<a>"), receipt, raw(3, "agent@shop.example", Subject="Your case 99999"), raw(4, "agent@shop.example", Subject="Other")),
                         [("automatic only", "", "0.1")])

    def test_an_answer_that_names_only_the_receipt_counts(self):
        receipt = raw(0.1, "help@shop.example", In_Reply_To="<a>", Auto_Submitted="auto-generated", mid="<r>")
        self.assertEqual(self.outcomes(sent(0, "<a>"), receipt, raw(2, Subject="Other", References="<r>"))[0][0], "answered")

    def test_the_same_subject_counts_only_from_whom_it_was_sent_to_and_only_without_another_reference(self):
        subject = {"Subject": "Broken login"}
        for reply, outcome in ((raw(1, Subject="RE: Broken login"), "answered"), (raw(1, "x@else.example", Subject="Re: Broken login"), "nothing"),
                               (raw(1, Subject="Re: Broken login", In_Reply_To="<other>"), "nothing"), (raw(90, Subject="Re: Broken login"), "nothing"),
                               (raw(1, Subject="Broken login", List_Unsubscribe="<https://x.example>"), "nothing")):
            self.assertEqual(self.outcomes(sent(0, "<a>", **subject), reply)[0][0], outcome, reply)
        self.assertEqual(self.outcomes(sent(0, "<a>"), raw(1))[0][0], "nothing")                       # both are only "Hi"
        self.assertEqual(self.outcomes(sent(0, "<a>", **subject), raw(1, Subject="[#4821] Re: Broken login"))[0][0], "answered")

    def test_engagement_in_one_direction_is_not_called_two_way(self):
        self.report(sent(0, "<a>"), raw(1, In_Reply_To="<a>"), raw(2, "bo@other.example", mid="<b>"), sent(3, "<c>", "Thanks", to="bo@other.example", In_Reply_To="<b>"))
        self.assertEqual([(r["counterparty"], r["engagement"]) for r in self.rows("engagement.csv")],
                         [("shop.example", "they answer you"), ("other.example", "you answer them")])

    def test_what_a_message_asks(self):
        for text, asks in (("How am I doing as a customer?", "question"), ("Please send the invoice.", "request"), ("I would like a refund", "request"),
                           ("Please find the form attached.", "no"), ("Thanks, all good.", "no"), ("See https://x.example/?a=1", "no"),
                           ("Thanks\n> Can you help?", "no"), ("Thanks\n\nOn Mon, Jan 5, 2026 at 3:00 PM Ann <a@b.example>\nwrote:\n\nCan you help?", "no"),
                           ("Thanks\n-- \nQuestions? Call me", "no")):
            self.write(sent(0, "<a>", text))
            self.assertEqual(I.Mailbox([self.mail], [ME]).sent[0].asks, asks, text)

    def test_engagement_is_measured_in_both_directions(self):
        self.report(sent(0, "<a>"), raw(1, In_Reply_To="<a>", mid="<b>"), sent(3, "<c>", "Thanks", In_Reply_To="<b>"), sent(4, "<d>"),
                    sent(5, "<e>", to="x@quiet.example"), raw(6, "news@list.example", List_Unsubscribe="<https://x.example>"),
                    sent(7, "<f>", to="ann@gmail.com"), raw(8, "bob@gmail.com"))
        rows = {r["counterparty"]: r for r in self.rows("engagement.csv")}
        shop = rows["shop.example"]
        self.assertEqual([shop[c] for c in ("engagement", "you_sent", "you_asked", "they_answered", "no_response", "their_median_days", "they_wrote_personal",
                                            "you_answered", "your_median_days")], ["two-way", "3", "2", "1", "2", "1.0", "1", "1", "2.0"])
        self.assertEqual({p: r["engagement"] for p, r in rows.items() if p != "shop.example"},
                         {"quiet.example": "you write, no answer", "list.example": "automatic or bulk only", "ann@gmail.com": "you write, no answer",
                          "bob@gmail.com": "they write to you"})                       # two strangers at one mail service
        self.assertEqual(self.rows("engagement.csv")[0]["counterparty"], "shop.example")

    def test_beh_response_in_a_row_uses_only_what_had_come_by_then(self):
        rows = self.report(raw(0), sent(1, "<a>"), raw(5, mid="<n>"), raw(9, In_Reply_To="<a>"))
        self.assertEqual([r["beh-response"] for r in rows], ["", "", "yes"])

    def test_a_mailbox_with_no_dated_mail(self):
        rows = self.report(raw(0, Date=None))
        self.assertEqual((len(rows), rows[0]["beh-freq label"]), (1, "Unknown"))


class WhoIsBehind(Case):
    KNOWN = ("acme.example", "globex.example", "target.example")

    def behind(self, message, known=KNOWN):
        return organization_behind(message, known, {"mine.example"})

    def test_a_webinar_invitation_is_traced_to_the_company_in_the_body(self):
        found = self.behind(raw(0, "Zoom <no-reply@zoom.us>", text="You are registered. Your host is Acme, see https://acme.example/webinar"))
        self.assertEqual((found.organization, found.domain, found.known, found.confidence), ("Acme", "acme.example", True, "low"))
        self.assertEqual(found.clues, ["body", "link or address in the body"])

    def test_two_kinds_of_clue_make_it_medium_and_nothing_makes_it_more(self):
        found = self.behind(raw(0, "Acme Webinars <no-reply@zoom.us>", Reply_To="events@acme.example", Subject="Acme demo", text="Acme https://acme.example/"))
        self.assertEqual((found.domain, found.confidence), ("acme.example", "medium"))
        self.assertEqual(self.behind(raw(0, "Acme Webinars <no-reply@zoom.us>")).confidence, "low")       # one clue

    def test_a_calendar_invitation_names_its_organizer(self):
        ics = "BEGIN:VCALENDAR\nORGANIZER;CN=\"Pat, Globex\":mailto:pat@glo\n bex.example\nEND:VCALENDAR"
        found = self.behind(raw(0, "calendar-notification@google.com", Content_Type="text/calendar; charset=utf-8", text=ics))
        self.assertEqual((found.domain, found.clues[:2], found.confidence), ("globex.example", ["calendar organizer", "calendar organizer's name"], "medium"))

    def test_a_company_the_owner_has_no_mail_from_can_be_named_but_is_marked(self):
        found = self.behind(raw(0, "no-reply@zoom.us", Reply_To="host@newco.example"))
        self.assertEqual((found.domain, found.known, found.confidence), ("newco.example", False, "low"))

    def test_a_stranger_is_looked_at_and_a_known_sender_or_a_personal_mailbox_is_not(self):
        text = "From your friends at Acme"
        self.assertEqual(self.behind(raw(0, "x@acme-events.example", text=text)).domain, "acme.example")
        for frm in ("x@globex.example", "x@mail.globex.example", "x@gmail.com", "nobody"):
            self.assertIsNone(self.behind(raw(0, frm, text=text)), frm)

    def test_a_tie_names_nobody(self):
        self.assertIsNone(self.behind(raw(0, "no-reply@zoom.us", text="Acme and Globex invite you")))

    def test_an_ordinary_word_is_not_a_company_and_neither_is_part_of_a_word(self):
        for text in ("our target is growth", "Targeted offers", "write to x@Target-shop.test", "nothing here"):
            self.assertIsNone(self.behind(raw(0, "no-reply@zoom.us", text=text)), text)
        self.assertIsNone(self.behind(raw(0, "no-reply@zoom.us", text="Ibm invites you"), known=("ibm.example",)))   # too short to trust

    def test_the_owner_the_service_and_shared_mail_are_never_the_answer(self):
        message = raw(0, "no-reply@zoom.us", Reply_To="me@mine.example, x@gmail.com, y@zoom.us, z@calendly.com", text="Zoom https://zoom.us/j/1 me@mine.example")
        self.assertIsNone(self.behind(message, known=("zoom.us", "mine.example", "gmail.com")))

    def test_the_report_uses_only_companies_known_by_then_and_prints_no_text(self):
        invite = "no-reply@zoom.us", dict(text="Acme invites you to private-topic")
        rows = self.report(raw(0, invite[0], **invite[1], mid="<1>"), raw(1, "a@acme.example"), raw(2, invite[0], **invite[1], mid="<2>"),
                           sent(3, "<3>", to="a@globex.example"), raw(4, "x@webinars.example", text="Globex invites you"))
        self.assertEqual([r["seems_to_be_for_domain"] for r in rows], ["", "", "acme.example", "globex.example"])
        self.assertNotIn("private-topic", str(rows))


if __name__ == "__main__":
    unittest.main()
