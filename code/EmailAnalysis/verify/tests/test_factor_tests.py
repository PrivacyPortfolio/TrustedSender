"""One test or more for every v2 factor, plus the labels and the command. Mail and history are made in memory or in a
temporary folder, and DNS and the registry are fakes: nothing touches a network."""
import base64
import contextlib
import hashlib
import io
import json
import mailbox
import os
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from email.utils import format_datetime

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

import checks as C  # noqa: E402
import factor_tests as F  # noqa: E402
import history_checks as H  # noqa: E402
import live_checks as L  # noqa: E402
import verify_analysis as V  # noqa: E402
from dnsutil import DnsError  # noqa: E402
from factors import FACTORS  # noqa: E402
from fakedns import FakeDns  # noqa: E402

DAY0 = datetime(2026, 1, 1, 12, tzinfo=timezone.utc)
ME, SENDER = "me@mine.example", "news@sender.example"


def mail(text="hello", html=None, day=None, frm=f"Sender <{SENDER}>", to=ME, subject="Hi", mid=None, **headers):
    m = EmailMessage()
    m["From"], m["To"], m["Subject"] = frm, to, subject
    if day is not None:
        m["Date"] = format_datetime(DAY0 + timedelta(days=day))
        m["Message-ID"] = mid or f"<{hashlib.md5(f'{frm}{to}{day}{subject}'.encode()).hexdigest()}@x>"
    for k, v in headers.items():
        m[k.replace("_", "-")] = v
    m.set_content(text)
    if html:
        m.add_alternative(html, subtype="html")
    return m.as_bytes()


def link(url, text="Read"):
    return mail(html=f'<a href="{url}">{text}</a>')


def got(fid, raw, **kw):
    return next(f for f in F.run(raw, **kw)["findings"] if f["factor"] == fid)


class Message(unittest.TestCase):
    def check(self, fid, raw, value, label=None, confidence=None):
        f = got(fid, raw)
        self.assertEqual((f["value"], f["label"]), (value, label or ("Unknown" if value is None else FACTORS[fid]["best"])), f)
        if confidence:
            self.assertEqual(f["confidence"], confidence)
        return f

    def test_auth_dmarc_reads_only_the_topmost_result(self):
        self.check("auth-dmarc", mail(Authentication_Results="mx.a; dkim=pass; dmarc=FAIL (p=NONE)"), "fail")
        m = EmailMessage()
        m["Authentication-Results"] = "mx.receiver; spf=pass"
        m["Authentication-Results"] = "forged; dmarc=pass"
        m["From"] = SENDER
        self.check("auth-dmarc", m.as_bytes(), None)
        self.check("auth-dmarc", mail(), None)

    def test_id_imitate(self):
        self.assertIn("does not rule it out", self.check("id-imitate", mail(), None)["why"])
        f = self.check("id-imitate", mail(frm='"bigbank.com support" <x@other.net>'), True, confidence="medium")
        self.assertIn("bigbank.com", f["why"])
        self.check("id-imitate", mail(frm='"Big Bank (bigbank.com)" <x@mail.bigbank.com>'), None)
        self.check("id-imitate", mail(frm="x@xn--bgbank-dva.com"), True)
        look = mail(frm="x@paypa1.com", html='<a href="https://www.paypal.com/">Help</a>')
        self.assertIn("looks like paypal.com", self.check("id-imitate", look, True)["why"])

    def test_id_platform(self):
        self.check("id-platform", mail(Return_Path="<b@em1.sendgrid.net>", DKIM_Signature="v=1; d=amazonses.com; s=x"), ["Amazon SES", "SendGrid"])
        self.check("id-platform", mail(Message_ID="<1@mta.mailgun.net>"), ["Mailgun"])
        self.check("id-platform", mail(Return_Path="<b@notsendgrid.net>"), None)
        self.check("id-platform", mail(text="sent with sendgrid.net"), None)                          # the body does not count

    def test_con_type(self):
        self.check("con-type", mail("50% off, shop now"), "marketing", confidence="medium")
        self.check("con-type", mail("Your invoice"), "transactional", confidence="low")
        self.check("con-type", mail("Your lab results are in the patient portal"), "PHI")
        self.check("con-type", mail("Send your social security number"), "SPI", confidence="low")
        self.check("con-type", mail("Your lab results. Shop now"), "mix: marketing, PHI")
        self.check("con-type", mail("See you on Tuesday"), None)

    def test_con_ask(self):
        self.check("con-ask", mail("Hello. Please confirm your address by Friday. Thanks."), "confirm your address by Friday")
        self.check("con-ask", mail("Nothing is needed. We only wrote to say hello."), None)
        self.check("con-ask", mail(html='<a href="https://x.example/">Pay now</a>'), "Pay now")

    def test_trk_click(self):
        for mark in (ME, ME.replace("@", "%40"), base64.b64encode(ME.encode()).decode(), hashlib.md5(ME.encode()).hexdigest(),
                     hashlib.sha256(ME.encode()).hexdigest()):
            f = self.check("trk-click", link(f"https://t.example/c?u={mark}"), True, confidence="high")
            self.assertNotIn(ME, f["why"])
        odd = mail(to="aa~~k@mine.example", html='<a href="https://t.example/c?u=%s">x</a>' % base64.b64encode(b"aa~~k@mine.example").decode())
        self.check("trk-click", link("https://t.example/c?u=home@mine.example"), None)                  # another address, ending like yours
        broken = mail(to="a?>~b@mine.example", html='<a href="https://t.example/YT8x">x</a>')
        self.check("trk-click", broken, None)                                                          # "a?" is not an address
        self.check("trk-click", odd, True, confidence="high")                                          # its code holds + or /
        self.check("trk-click", link("https://t.example/c/a8f7d6e5c4b3a2918273"), True, confidence="low")
        self.check("trk-click", link("https://t.example/2026/our-new-spring-range-of-shoes-2026"), None)
        self.check("trk-click", mail(), None)

    def test_inf_tls(self):
        line = "from a.sender.example (a.sender.example [93.184.216.10]) by mx.mine.example {}; Wed, 28 Oct 2026 17:00:18 +0000"
        for said, value in (("with ESMTPS id 1 (version=TLS1_3 cipher=TLS_AES_128_GCM_SHA256)", "TLSv1.3"), ("(using TLSv1.2 with cipher X)", "TLSv1.2"),
                            ("with ESMTPS (TLS1) id 1", "TLSv1.0"), ("with ESMTPS id 1", "encrypted, version not recorded")):
            self.check("inf-tls", mail(Received=line.format(said)), value)
        self.check("inf-tls", mail(Received=line.format("with ESMTP id 1")), None)                     # silence is not "none"
        m = EmailMessage()
        m["Received"] = line.format("with ESMTP id 1")
        m["Received"] = line.format("(using TLSv1.3 with cipher X)")                                    # below the receiver's own line
        m["From"] = SENDER
        self.check("inf-tls", m.as_bytes(), None)

    def test_con_ask_reads_buttons_and_linked_images(self):
        self.check("con-ask", link("https://x.example/", "Learn more"), "Learn more")
        self.check("con-ask", link("https://x.example/", '<img src="https://x.example/a.png" alt="Use our app" width="300">'), "Use our app")
        self.check("con-ask", link("https://x.example/", "A researcher says one leak remains"), None)
        self.check("con-ask", link("https://x.example/", "How to connect your account"), None)
        self.check("con-ask", mail("We use it to learn how you get on."), None)                         # button words count only in links

    def test_trk_open_a_slightly_larger_pixel_is_still_a_pixel(self):
        for attrs in ("width='2' height='2'", 'style="width: 1px; height: 1px"', 'height="1" width="600"'):
            self.check("trk-open", mail(html=f'<img src="https://t.example/p" {attrs}>'), True)
        for attrs in ('width="33"', 'height="3" width="600"', 'height="2"', 'style="max-width: 1px0; min-height:21px"', 'style="border-width:1px"', 'width="25" height="21"'):
            self.check("trk-open", mail(html=f'<img src="https://t.example/p" {attrs}>'), None)

    def test_the_seven_older_checks_run_too(self):
        self.check("id-reply", mail(Reply_To="x@other.example"), True)
        self.check("con-links", link("https://evil.example/", "sender.example"), False)
        self.check("con-links", link("https://x.example/", "Read"), None)                              # nothing to compare: not a pass
        self.check("con-files", mail(), False)
        self.check("trk-open", mail(html='<img src="https://t.example/p" width="1">'), True)
        self.check("trk-open", mail(), None)                                                           # none found is not proof
        self.check("opt-out", mail(), False)
        self.assertIn("--live", self.check("auth-spf", mail(), None)["why"])
        self.assertIn("--live", self.check("auth-dkim", mail(), None)["why"])


class History(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = tmp.name

    def src(self, *messages, request=None, aliases=()):
        for n, raw in enumerate(messages):
            with open(os.path.join(self.dir, f"{n}.eml"), "wb") as f:
                f.write(raw)
        return C.Sources(H.History([self.dir], "sender.example", [ME], aliases), None, request and DAY0 + timedelta(days=request), aliases)

    def got(self, fid, *messages, raw=None, **kw):
        return got(fid, raw or mail(), src=self.src(*messages, **kw))

    def test_beh_freq_counts_the_senders_domain_once_per_message(self):
        other = mail(day=3, frm="x@else.example")
        f = self.got("beh-freq", mail(day=0), mail(day=60, frm="shop@mail.sender.example"), mail(day=0), other, mail(day=1, frm=ME, to=SENDER))
        self.assertEqual((f["value"], f["label"]), (2, "Validated"), f)

    def test_an_mbox_file_reads_the_same(self):
        path = os.path.join(self.dir, "all.mbox")
        box = mailbox.mbox(path)
        for day in (0, 5):
            box.add(mail(day=day))
        box.close()
        h = H.History([path], "sender.example", [ME])
        self.assertEqual(len(h.received), 2)
        with self.assertRaises(OSError):
            H.History([os.path.join(self.dir, "missing.mbox")], "sender.example")

    def test_beh_after(self):
        few = [mail(day=d) for d in (0, 20)]
        f = self.got("beh-after", *few, *[mail(day=d) for d in range(31, 61, 3)], request=30)
        self.assertEqual((f["value"], f["label"], f["confidence"]), (True, "Inferred", "medium"), f)
        self.assertIn("--event-date", self.got("beh-after", *few)["why"])

    def test_beh_after_an_event_is_not_a_request_to_stop(self):
        promos = [mail("Shop now", day=d) for d in range(0, 121, 5)]
        src = self.src(*promos)
        src.event_date = DAY0 + timedelta(days=60)
        self.assertIs(got("beh-after", mail(), src=src)["value"], False)
        self.assertIsNone(got("beh-honor", mail(), src=src)["value"])                                   # nobody was asked to stop

    def test_beh_after_without_a_change_and_with_too_little(self):
        self.assertIs(self.got("beh-after", *[mail(day=d) for d in range(0, 61, 5)], request=30)["value"], False)
        self.assertIsNone(self.got("beh-after", *[mail(day=d) for d in range(0, 61, 5)], request=55)["value"])

    def test_beh_after_a_busy_week_on_one_side_is_not_enough(self):
        self.assertIsNone(self.got("beh-after", *[mail(day=d) for d in range(0, 61)], request=55)["value"])

    ASK = dict(frm=ME, to=SENDER, text="Under the CCPA, delete my data.", mid="<ask@mine>")

    def test_beh_response_any_answered_message_counts(self):
        plain = dict(frm=ME, to=SENDER, text="Here is the form.", mid="<ask@mine>")
        f = self.got("beh-response", mail(day=10, **plain), mail(day=12, In_Reply_To="<ask@mine>"))
        self.assertEqual((f["value"], f["label"]), (True, "Observed"), f)
        self.assertIn("1 of your 1 messages", f["why"])

    def test_beh_response_an_automatic_reply_is_not_an_answer(self):
        auto = mail(day=10, In_Reply_To="<ask@mine>", Auto_Submitted="auto-replied")
        f = self.got("beh-response", mail(day=10, **self.ASK), auto, mail(day=80))
        self.assertEqual((f["value"], f["label"]), (False, "Observed"), f)
        self.assertIn("1 had only an automatic reply", f["why"])

    def test_beh_response_needs_time_and_something_asked(self):
        self.assertIsNone(self.got("beh-response", mail(day=10, **self.ASK), mail(day=20))["value"])
        self.assertIs(self.got("beh-response", mail(day=10, **self.ASK), mail(day=25))["value"], False)

    def test_beh_response_words_quoted_from_them_are_not_a_request(self):
        quoted = mail(day=1, frm=ME, to=SENDER, text="Thanks!\nOn Monday, 1 January, Sender <x> wrote: please unsubscribe here?")
        self.assertIn("none of your messages", self.got("beh-response", quoted, mail(day=80))["why"])

    def test_beh_honor(self):
        promo = lambda day: mail("Shop now", day=day)
        ask = mail(day=10, **self.ASK)
        f = self.got("beh-honor", promo(0), ask, promo(20), promo(40))
        self.assertEqual((f["value"], f["confidence"]), (False, "medium"), f)
        self.assertIn("1 marketing", f["why"])                      # day 20 is inside the 21 days

    def test_beh_honor_when_it_stopped(self):
        promo, ask = mail("Shop now", day=0), mail(day=10, **self.ASK)
        f = self.got("beh-honor", promo, ask, mail("Your receipt", day=90))
        self.assertEqual((f["value"], f["confidence"]), (True, "low"), f)

    def test_beh_honor_cannot_tell(self):
        ask = mail(day=10, **self.ASK)
        self.assertIsNone(self.got("beh-honor", mail("Shop now", day=0), ask, mail("Your receipt", day=40))["value"])      # too soon

    def test_beh_honor_there_was_nothing_to_stop(self):
        self.assertIsNone(self.got("beh-honor", mail(day=0), mail(day=10, **self.ASK), mail("Your receipt", day=90))["value"])

    def test_data_share(self):
        alias = "me+sender@mine.example"
        mine = mail(day=1, to=alias)
        self.assertIsNone(self.got("data-share", mine, mail(day=2, frm="x@else.test"), aliases=(alias,))["value"])
        f = self.got("data-share", mine, mail(day=2, frm="x@else.test", to=alias), aliases=(alias,))
        self.assertEqual((f["value"], f["label"]), (True, "Inferred"), f)
        self.assertIn("else.test", f["why"])
        self.assertNotIn(alias, json.dumps(f))
        self.assertIn("--alias", self.got("data-share", mine)["why"])

    def test_data_merge(self):
        both = "Refill your prescription. Shop now"
        self.assertIsNone(got("data-merge", mail("How lab results reach a patient portal. Shop now"))["value"])   # not about the reader
        self.assertIs(got("data-merge", mail(both))["value"], True)
        self.assertIsNone(got("data-merge", mail("Shop now"))["value"])
        self.assertIs(self.got("data-merge", mail(both, day=1))["value"], True)

    def test_id_imitate_knows_who_has_written_before(self):
        f = self.got("id-imitate", mail(day=1, frm="x@modern-shop.com"), raw=mail(frm="x@modem-shop.com"))
        self.assertIs(f["value"], True, f)


def two(first, second, fid):
    return got(fid, mail(html=first), src=C.Sources(other_copy=C.Parsed(mail(html=second, to="also-me@mine.example"))))


class TwoCopies(unittest.TestCase):
    PAGE = '<a href="https://t.example/{0}">Read</a><a href="https://s.example/">Home</a><a href="https://s.example/u/{1}">Unsubscribe</a>'

    def test_links_that_differ_are_unique_to_the_recipient(self):
        f = two(self.PAGE.format("aaa", 1), self.PAGE.format("bbb", 2), "trk-click")
        self.assertEqual((f["value"], f["label"], f["confidence"]), (True, "Inferred", "high"), f)
        self.assertIn("1 of 2 links differ", f["why"])
        self.assertIn("t.example", f["why"])

    def test_a_code_both_copies_share_is_not_unique_and_the_unsubscribe_link_does_not_count(self):
        shared = "a8f7d6e5c4b3a2918273"
        f = two(self.PAGE.format(shared, 1), self.PAGE.format(shared, 2), "trk-click")
        self.assertEqual((f["value"], f["confidence"]), (False, "medium"), f)

    def test_copies_that_do_not_line_up_are_not_compared(self):
        self.assertIsNone(two(self.PAGE.format("aaa", 1), '<a href="https://t.example/b">Other</a>', "trk-click")["value"])

    def test_an_image_with_another_address_in_each_copy_tracks_opens(self):
        page = '<img src="https://s.example/logo.png" width="300"><img src="https://t.example/{}" width="600">'
        self.assertEqual(two(page.format("a"), page.format("b"), "trk-open")["value"], True)
        self.assertIsNone(two(page.format("a"), page.format("a"), "trk-open")["value"])

    def test_the_command_refuses_a_copy_of_something_else(self):
        with tempfile.TemporaryDirectory() as d:
            def save(name, raw):
                with open(os.path.join(d, name), "wb") as f:
                    f.write(raw)
                return os.path.join(d, name)
            this = save("a.eml", mail())
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(F.main([this, "--compare", save("b.eml", mail(to="also-me@mine.example"))]), 0)
                self.assertEqual(F.main([this, "--compare", save("c.eml", mail(to="also-me@mine.example", subject="Other"))]), 2)
                self.assertEqual(F.main([this, "--compare", save("d.eml", mail(to="also-me@mine.example", frm="x@else.example"))]), 2)
                self.assertEqual(F.main([this, "--compare", this]), 2)


class FakeRdap:
    def __init__(self, record=None, error=None):
        self.record, self.error, self.asked = record, error, []

    def domain(self, name):
        self.asked.append(name)
        if self.error:
            raise self.error
        return self.record


RECORD = {"events": [{"eventAction": "expiration", "eventDate": "2030-01-01T00:00:00Z"}, {"eventAction": "registration", "eventDate": "2001-03-04T05:06:07Z"}],
          "entities": [{"roles": ["registrar"], "vcardArray": ["vcard", [["version", {}, "text", "4.0"], ["fn", {}, "text", "Good Names Inc."]]]}]}
RAW = mail(frm="news@mail.sender.example")


class Live(unittest.TestCase):
    def test_inf_policy(self):
        sts = {"_mta-sts.mail.sender.example": ["v=STSv1; id=1"]}
        for dns, value in ((FakeDns(txt=sts), True), (FakeDns(ds=["sender.example"]), True), (FakeDns(), False),
                           (FakeDns(txt={"_mta-sts.mail.sender.example": ["v=spf1 -all"]}), False)):
            f = got("inf-policy", RAW, dns=dns)
            self.assertEqual((f["value"], f["label"]), (value, "Validated"), f)
        self.assertIsNone(got("inf-policy", RAW, dns=FakeDns(broken=["sender.example"]))["value"])

    def test_inf_rep_an_error_code_is_never_a_listing(self):
        zone = "sender.example.dbl.spamhaus.org"
        for codes, value in ((["127.0.1.2"], True), (["127.0.1.102"], True), ([], False), (["127.255.255.254"], None),
                             (["127.0.1.255"], None), (["10.0.0.1"], None)):
            f = got("inf-rep", RAW, dns=FakeDns(addrs={zone: codes}))
            self.assertEqual((f["value"], f["label"]), (value, "Unknown" if value is None else "Validated"), f)
        self.assertIsNone(got("inf-rep", RAW, dns=FakeDns(broken=[zone]))["value"])

    def test_inf_domain(self):
        rdap = FakeRdap(RECORD)
        f = got("inf-domain", RAW, dns=FakeDns(), src=C.Sources(rdap=rdap))
        self.assertEqual(f["label"], "Validated")
        self.assertIn("registered 2001-03-04 through Good Names Inc.", f["value"])
        self.assertEqual(rdap.asked, ["sender.example"])
        for bad in (FakeRdap(None), FakeRdap({"events": []}), FakeRdap({"events": "x"}), FakeRdap(error=DnsError("HTTP 429"))):
            self.assertIsNone(got("inf-domain", RAW, dns=FakeDns(), src=C.Sources(rdap=bad))["value"])

    def test_nothing_is_asked_without_live_or_about_a_name_that_is_not_a_domain(self):
        rdap = FakeRdap(RECORD)
        got("inf-domain", RAW, src=C.Sources(rdap=rdap))
        for frm in ("x@localhost", "x@[127.0.0.1]", "x@a.example/../b", "x@a_b.example?q=1"):
            dns = FakeDns()
            for fid in L.CHECKS:
                self.assertIsInstance(L.CHECKS[fid](C.Parsed(mail(frm=frm), dns=dns, src=C.Sources(rdap=rdap))), C.Undecided)
            self.assertEqual(dns.asked, [])
        self.assertEqual(rdap.asked, [])

    def test_a_redirect_away_from_https_is_refused(self):
        import urllib.error
        with self.assertRaises(urllib.error.URLError):
            L._HttpsOnly().redirect_request(None, None, 302, "", {}, "http://registry.example/domain/x")


class LabelsAndCommand(unittest.TestCase):
    def test_every_factor_has_a_check_and_none_gets_more_than_its_best_label(self):
        self.assertEqual(set(V.CHECKS), set(FACTORS))
        raws = [mail(), RAW, mail("Your lab results. Shop now. Please confirm.", html='<img src="https://t.example/p" width="1">',
                                  Authentication_Results="mx; dmarc=pass", Return_Path="<b@sendgrid.net>")]
        for raw in raws:
            report = F.run(raw, dns=FakeDns(), src=C.Sources(rdap=FakeRdap(RECORD)))
            self.assertEqual([f["factor"] for f in report["findings"]], list(FACTORS))
            for f in report["findings"]:
                self.assertIn(f["label"], (FACTORS[f["factor"]]["best"], "Unknown"))
                self.assertEqual(f["value"] is None, f["label"] == "Unknown", f)
                self.assertTrue(f["why"], f)
                if f["value"] is not None:
                    self.assertTrue(V.valid(f["type"], f["value"]), f)
                if f["label"] == "Inferred":
                    self.assertTrue(f["confidence"] in V.CONFIDENCE and f["disprove"], f)

    def test_an_analysis_that_agrees_with_an_inference_is_not_validated(self):
        claim = dict(answer=True, label="Inferred", quote=None, clues=["a code"], confidence="low", disprove="another copy")
        r = V.judge("trk-click", claim, C.Parsed(link("https://t.example/c/a8f7d6e5c4b3a2918273")))
        self.assertEqual((r["status"], r["label"]), ("NOT_CONTRADICTED", "Inferred"))

    def test_the_command_prints_the_hash_and_every_factor_and_finding_something_is_not_a_failure(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "m.eml")
            raw = mail(Reply_To="x@other.example", day=1)
            with open(path, "wb") as f:
                f.write(raw)
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                self.assertEqual(F.main([path, "--json", "--history", d, "--me", ME, "--request-date", "2026-01-05"]), 0)
                self.assertEqual(F.main([path]), 0)
            text = out.getvalue()
            report, end = json.JSONDecoder().raw_decode(text)
            self.assertEqual(report["message_sha256"], hashlib.sha256(raw).hexdigest())
            self.assertEqual(next(f["value"] for f in report["findings"] if f["factor"] == "beh-freq"), 1)
            self.assertEqual(len(text[end:].strip().splitlines()), 1 + len(FACTORS))
            with open(path, "wb") as f:
                f.write(mail("Please confirm \x1b[2J now \u2014 thanks"))
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                self.assertEqual(F.main([path]), 0)
            self.assertIn("confirm ?[2J now ? thanks", out.getvalue())                                  # no terminal codes
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(F.main([os.path.join(d, "none.eml")]), 2)
                self.assertEqual(F.main([path, "--history", os.path.join(d, "none.mbox")]), 2)


if __name__ == "__main__":
    unittest.main()
