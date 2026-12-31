"""The three ways to unsubscribe: the real pages in a browser stand-in, the real endpoints, the real sending code. Only SES is made up."""
import json
import os
import re
import sys
import unittest
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))  # the code under test
sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "EmailAnalysis", "intake"))
import held_mail
import idmint
import limits
import message_state
import registration_intake as ri
import registry as rg
import stop_words
import test_registration_set as pages
import transport_adapter as ta
import trusted_sender_service as tss
import unsubscribe as un
import unsubscribe_handler as uh
import verification as vf

try:
    import boto3
    from moto import mock_aws
except ImportError:  # pragma: no cover
    boto3 = None

SITE, API = "https://host.example", "https://api.host.example/unsubscribe"
PAT, STRANGER, PHONE = "pat@home.example", "sam@elsewhere.example", "+14085550123"


class Ses:
    def __init__(self):
        self.sent = []

    def send_email(self, **k):
        self.sent.append(k)
        return {"MessageId": f"ses-{len(self.sent)}"}


class Case(unittest.TestCase):
    def items(self):
        return rg.MemoryItems()

    def setUp(self):
        self.registry, self.store = rg.Registry(self.items(), b"test-key"), tss.MemoryStore()
        with open(os.path.join(pages.ROOT, "code", "data-dictionary", "dictionary.source.json"), encoding="utf-8") as f:
            self.service = tss.TrustedSenderService(json.load(f), self.store, None)
        self.system, self.outbox, self.asked, self.lines, self.now = idmint.mint_entity_id(), [], [], [], datetime.now(timezone.utc)
        self.intake = ri.Intake(self.registry, self.service, self.system)
        self.checks = vf.Verification(self.intake, self.asked.append, url=SITE + "/registration-confirm.html", clock=lambda: self.now)
        self.leave = un.Unsubscribe(self.registry, self.service, self.system, self.outbox.append, one_click_url=API + "/one-click",
                                    confirm_url=SITE + "/universal-unsubscribe-confirm.html", host=vf.MADE_UP_HOST, clock=lambda: self.now,
                                    limits=limits.Limits(self.service, rg.MemoryItems(), idmint.mint_entity_id(), self.system),
                                    states=message_state.MessageStates(rg.MemoryItems()), stop_words=lambda: stop_words.parse("biopsy"), held=held_mail.HeldMail(rg.MemoryItems(), None, "none"))
        self.ses = Ses()
        self.adapter = ta.SesAdapter("us-east-1", "tls", ta.InMemoryStore(), client=self.ses, capture_bcc="capture@host.example")

    def register(self, address=PAT):
        payload = {"formType": "trusted-sender-registration", "artifactId": idmint.mint_event_id()[0], "contactName": "Pat", "contactEmail": address,
                   "entityRepresented": "person"} if not hasattr(self, "same") else self.same
        self.same = payload
        tsid = self.intake.submit(payload)
        sent = self.checks.request(tsid)
        if sent:
            self.assertTrue(self.checks.confirm(self.asked[-1]["text"].split("#token=")[1].split()[0]))
        return tsid

    def mail(self, *to, program=False, **more):
        """Who a message really went to, and its headers. None if to nobody."""
        message_id = idmint.mint_event_id()[0]
        out = self.leave.send(self.adapter, ta.SendRequest(task_id="t", message_id=message_id, idempotency_key=message_id, sender="host@host.example",
                                                           to=list(to), subject="s", text="t", **more), region="us-east-1", program=program)
        if out is None:
            return None
        last = self.ses.sent[-1]
        self.headers = {h["Name"]: h["Value"] for h in last["Content"]["Simple"]["Headers"]}
        return [a for group in ("ToAddresses", "CcAddresses", "BccAddresses") for a in last["Destination"].get(group, []) if a != "capture@host.example"]

    def token(self, address):
        self.assertEqual(self.mail(address), [address])
        return re.fullmatch(r"<\S+\?token=([\w-]+)>", self.headers["List-Unsubscribe"]).group(1)

    def http(self, method, path, body=None, query=None, **more):
        return uh.handle({"rawPath": "/unsubscribe" + path, "queryStringParameters": query, "body": body if body is None or isinstance(body, str) else json.dumps(body),
                          "requestContext": {"http": {"method": method, "sourceIp": "192.0.2.1"}}}, self.leave, SITE, SITE + "/general-unsubscribe.html",
                         log=self.lines.append, **more)

    def events(self, kind):
        return [e for e in self.store._events.values() if e["type"] == kind]                 # in the order they were logged


class OneClick(Case):
    def test_the_header_and_the_click_as_the_standard_has_them(self):
        token = self.token(STRANGER)
        self.assertEqual(self.headers["List-Unsubscribe-Post"], "List-Unsubscribe=One-Click")
        r = self.http("POST", "/one-click", "List-Unsubscribe=One-Click", {"token": token})
        self.assertEqual(r["statusCode"], 200)
        self.assertNotIn("Location", r["headers"])
        self.assertIsNone(self.mail(STRANGER))
        [posted], [stopped], [withheld] = (self.events(k) for k in ("UnsubscribeTokenPosted", "SuppressionChanged", "SendWithheld"))
        self.assertEqual(stopped["evidence"], {"change": "stopped", "scope": "all", "reason": "unsubscribe", "causeEventId": posted["event_id"]})
        self.assertEqual((withheld["evidence"]["reason"], withheld["evidence"]["causeEventId"], withheld["to_identifier"]),
                         ("suppressed", posted["event_id"], stopped["identifier"]))

    def test_opening_the_link_changes_nothing_and_leads_to_the_page(self):
        token = self.token(STRANGER)
        r = self.http("GET", "/one-click", query={"token": token})
        self.assertEqual((r["statusCode"], r["headers"]["Location"]), (302, f"{SITE}/general-unsubscribe.html?token={token}"))
        self.assertEqual(self.mail(STRANGER), [STRANGER])
        self.assertEqual(self.http("GET", "/one-click", query={"token": "a&b=c\r\nX: y"})["headers"]["Location"], SITE + "/general-unsubscribe.html?token=a%26b%3Dc%0D%0AX%3A%20y")

    def test_twice_is_once_and_an_unknown_or_old_token_is_refused(self):
        token = self.token(STRANGER)
        for _ in range(2):
            self.assertEqual(self.http("POST", "/one-click", query={"token": token})["statusCode"], 200)
        self.assertEqual(len(self.events("SuppressionChanged")), 1)
        self.assertEqual([self.http("POST", "/one-click", query=q)["statusCode"] for q in ({"token": "x" * 43}, {}, None)], [400] * 3)
        other = self.token("else@elsewhere.example")
        self.now += timedelta(days=366)
        self.assertEqual(self.http("POST", "/one-click", query={"token": other})["statusCode"], 400)

    def test_nobody_else_is_stopped_and_the_message_still_goes_to_them(self):
        self.leave.one_click(self.token(STRANGER))
        colleague = "ann@elsewhere.example"
        self.assertEqual(self.mail(STRANGER, colleague), [colleague])
        self.assertEqual(self.mail(STRANGER, cc=[colleague]), [colleague])
        self.assertEqual(self.mail(f"Sam <{STRANGER.upper()}>", bcc=[colleague]), [colleague])
        self.assertIsNone(self.mail(STRANGER, cc=[STRANGER]))

    def test_no_link_where_it_could_not_say_who_or_where_there_must_be_none(self):
        self.register()
        self.mail(PAT, STRANGER)
        self.assertNotIn("List-Unsubscribe", self.headers)
        self.assertEqual(self.mail(PAT, program=True), [PAT])
        self.assertNotIn("List-Unsubscribe", self.headers)

    def test_a_registered_contact_stays_registered(self):
        tsid = self.register()
        self.leave.one_click(self.token(PAT))
        self.assertIsNone(self.mail(PAT))
        self.assertEqual((self.mail(PAT, program=True), self.registry.status(tsid)), ([PAT], "accepted"))

    def test_the_token_is_not_kept(self):
        token = self.token(STRANGER)
        self.leave.one_click(token)
        self.assertNotIn(token, str(getattr(self.registry.items, "items", "")) + str(self.store._events))


class General(Case):
    def test_an_address_or_a_number_stops_at_once(self):
        for body in ({"formVersion": "1.0.0", "submitterEmail": STRANGER.upper(), "reasons": ["org-declines"]}, {"formVersion": "1.0.0", "submitterPhone": PHONE}):
            self.assertEqual(self.http("POST", "/general", body)["statusCode"], 200)
        self.assertIsNone(self.mail(STRANGER))
        self.assertTrue(self.leave.stops.stopped("+1 (408) 555-0123"))
        self.assertEqual(self.events("FormSubmitted")[0]["evidence"], {"reasons": ["org-declines"]})
        self.assertNotIn("elsewhere", str(self.store._events))
        self.assertNotIn("4085550123", str(self.store._events))

    def test_the_real_page_says_what_happens_and_sends_what_the_endpoint_takes(self):
        page = pages.read("artifacts", "forms", "general-unsubscribe.html")
        self.assertIn("takes effect as soon as you submit", page)
        token = self.token(STRANGER)
        for url, values in ((f"{SITE}/g.html?token={token}", {}),):
            seen = pages.browse(html=page, url=url, set=values, submit="form", answer={"status": 200, "body": "{}"})
            self.assertEqual(self.http("POST", "/general", seen["sent"][0]["body"])["statusCode"], 200, (seen, self.lines))
        self.assertIsNone(self.mail(STRANGER))

    def test_the_answer_is_the_same_for_everybody_and_a_registration_stays(self):
        tsid = self.register()
        answers = [self.http("POST", "/general", {"formVersion": "1.0.0", "submitterEmail": a}) for a in (PAT, STRANGER, STRANGER)]
        self.assertEqual(answers[0], answers[1])
        self.assertEqual(answers[1], answers[2])
        self.assertEqual((self.registry.status(tsid), self.mail(PAT), self.mail(PAT, program=True)), ("accepted", None, [PAT]))

    def test_what_is_refused(self):
        for body in ({}, {"submitterEmail": "x"}, {"submitterPhone": "408"}, {"submitterEmail": PHONE}, {"unsubscribeToken": "y" * 43}, [], "no json",
                     {"submitterEmail": STRANGER, "extra": "1"}, {"submitterEmail": STRANGER, "reasons": ["Free text!"]}, {"submitterEmail": [STRANGER]},
                     {"submitterEmail": STRANGER, "artifactId": "x"}, "x" * 30_000):
            self.assertEqual(self.http("POST", "/general", body)["statusCode"], 400, body)
        self.assertEqual(self.http("POST", "/general", {"submitterEmail": STRANGER, "website": "x"})["statusCode"], 200)      # a robot learns nothing
        self.assertEqual(self.mail(STRANGER), [STRANGER])
        self.assertNotIn("elsewhere", str(self.lines))

    def test_a_token_of_the_other_kind_is_no_use_here(self):
        self.register()
        self.leave.universal({"formType": "universal-unsubscribe", "contactEmail": PAT})
        token = re.search(r"#token=(\S+)", self.outbox[-1]["text"]).group(1)
        self.assertFalse(self.leave.one_click(token))
        self.assertFalse(self.leave.universal_confirm(self.token(PAT)))
        ends_a_registration = un.ut.mint_registration(idmint.mint_event_id()[0], self.leave._tokens)
        self.assertFalse(self.leave.one_click(ends_a_registration))


class Universal(Case):
    ASK = {"formType": "universal-unsubscribe", "formVersion": "1.0", "contactEmail": PAT}

    def link(self):
        return re.search(r"https://\S+", self.outbox[-1]["text"]).group(0)

    def test_from_the_page_to_the_end_of_the_registration(self):
        tsid = self.register()
        page = pages.vf.template_render.with_endpoint(pages.read("artifacts", "pages", "universal-unsubscribe.html"), API + "/universal")
        seen = pages.browse(html=page, url=SITE + "/u.html", script=pages.read("code", "TransFormeR", "generic_form_submission_handler.js"),
                            set={"contactEmail": PAT}, submit="form", answer={"status": 200, "body": '{"ok": true}'})
        self.assertEqual(self.http("POST", "/universal", seen["sent"][0]["body"])["statusCode"], 200, self.lines)
        self.assertEqual(self.outbox[-1]["to"], PAT)
        confirm = pages.vf.template_render.with_endpoint(pages.read("artifacts", "pages", "universal-unsubscribe-confirm.html"), API + "/universal/confirm")
        self.assertEqual(pages.browse(html=confirm, url=self.link(), answer={"status": 200, "body": "{}"})["sent"], [])       # opened, not pressed
        self.assertEqual(self.registry.status(tsid), "accepted")
        pressed = pages.browse(html=confirm, url=self.link(), click="#go", answer={"status": 200, "body": "{}"})["sent"][0]
        self.assertEqual((pressed["url"], self.http("POST", "/universal/confirm", pressed["body"])["statusCode"]), (API + "/universal/confirm", 200))
        shown = re.search(r'name="x-artifact" content="([^"]+)"', confirm).group(1)
        kinds = [e["type"] for e in self.store._events.values()]
        self.assertEqual(self.events("FormSubmitted")[-1]["evidence"], {"artifactId": shown})              # the page they pressed it on
        self.assertEqual(kinds[kinds.index("UnsubscribeTokenPosted") - 1], "FormSubmitted")                # and before what it led to
        self.assertEqual((self.registry.status(tsid), self.registry.lookup(PAT).sender_class), ("revoked", "VisitingSender"))
        self.assertEqual((self.mail(PAT), self.mail(PAT, program=True)), (None, None))
        self.assertEqual([e["evidence"]["reason"] for e in self.events("SendWithheld")], ["suppressed", "unregistered-address"])
        ended = self.events("RegistrationStatusChanged")[-1]
        self.assertEqual((ended["program"], ended["evidence"]), (tsid, {"fromStatus": "accepted", "toStatus": "revoked", "reason": "unsubscribe"}))
        self.assertEqual(self.http("POST", "/universal/confirm", pressed["body"])["statusCode"], 400)                          # it works once

    def test_the_answer_is_the_same_for_everybody_and_only_a_contact_gets_mail(self):
        tsid = self.register()
        self.registry.bind("agency@esp.example", tsid, added_by="maintainer", confirmed=True)
        answers = [self.http("POST", "/universal", dict(self.ASK, contactEmail=a)) for a in (STRANGER, "agency@esp.example", PAT, PAT)]
        self.assertEqual(answers, [answers[0]] * 4)
        self.assertEqual([m["to"] for m in self.outbox], [PAT])                 # and not twice within ten minutes
        self.now += timedelta(minutes=11)
        self.http("POST", "/universal", self.ASK)
        self.assertEqual(len(self.outbox), 2)

    def test_a_link_that_may_not_be_sent_shows_nobody_why(self):
        self.register()

        def withheld(message):
            raise un.stops.Withheld()
        self.leave._send = withheld
        self.assertEqual(self.http("POST", "/universal", {"formType": "universal-unsubscribe", "contactEmail": PAT})["statusCode"], 200)
        self.assertEqual([e for e in self.events("FormSubmitted") if e.get("identifier")], [])

    def test_a_missing_or_odd_page_id_stops_nobody_from_leaving(self):
        for n, more in enumerate(({}, {"artifactId": "x"}, {"artifactId": ["a"]}, {"artifactId": None})):
            address = f"p{n}@home.example"
            self.__dict__.pop("same", None)
            tsid = self.register(address)
            self.leave.universal(dict(self.ASK, contactEmail=address))
            self.assertEqual(self.http("POST", "/universal/confirm", {"token": self.link().split("=")[1], **more})["statusCode"], 200)
            self.assertEqual((self.registry.status(tsid), self.events("FormSubmitted")[-1]["evidence"]), ("revoked", {}))

    def test_a_refused_press_is_not_logged(self):
        self.http("POST", "/universal/confirm", {"token": "x" * 43, "artifactId": idmint.mint_event_id()[0]})
        self.assertEqual(self.store._events, {})

    def test_the_link_expires(self):
        tsid = self.register()
        self.leave.universal(self.ASK)
        self.now += timedelta(hours=1)
        self.assertFalse(self.leave.universal_confirm(self.link().split("=")[1]))
        self.assertEqual(self.registry.status(tsid), "accepted")

    def test_a_crash_in_the_middle_is_finished_by_the_same_link(self):
        for name in ("set_status", "stop"):
            with self.subTest(name):
                self.setUp()
                self.__dict__.pop("same", None)
                tsid = self.register()
                self.leave.universal(self.ASK)
                token, thing = self.link().split("=")[1], self.registry if name == "set_status" else self.leave.stops
                real = getattr(thing, name)

                def crash(*a, **k):
                    setattr(thing, name, real)
                    raise ConnectionError
                setattr(thing, name, crash)
                with self.assertRaises(ConnectionError):
                    self.leave.universal_confirm(token)
                self.assertTrue(self.leave.universal_confirm(token))
                self.assertEqual((self.registry.status(tsid), self.mail(PAT)), ("revoked", None))
                self.assertEqual(len([e for e in self.events("RegistrationStatusChanged") if e["evidence"]["toStatus"] == "revoked"]), 1)

    def test_what_is_refused(self):
        for body in ({}, dict(self.ASK, contactEmail="x"), dict(self.ASK, formType="other"), dict(self.ASK, more="x")):
            self.assertEqual(self.http("POST", "/universal", body)["statusCode"], 400)
        for body in ({}, {"token": 5}, {"token": "x"}):
            self.assertEqual(self.http("POST", "/universal/confirm", body)["statusCode"], 400)


class ComingBack(Case):
    def test_registering_again_is_the_way_back_even_with_the_very_same_form(self):
        first = self.register()
        self.leave.universal(Universal.ASK)
        self.assertTrue(self.leave.universal_confirm(re.search(r"#token=(\S+)", self.outbox[-1]["text"]).group(1)))
        self.assertIsNone(self.mail(PAT))
        second = self.register()                                                # at once: the limit on confirmation emails is not in the way
        self.assertNotEqual(first, second)
        self.assertEqual((self.registry.status(first), self.registry.status(second)), ("revoked", "accepted"))
        self.assertEqual((self.mail(PAT), self.mail(PAT, program=True)), ([PAT], [PAT]))
        resumed = self.events("SuppressionChanged")[-1]["evidence"]
        self.assertEqual((resumed["change"], self.store.get(resumed["causeEventId"])["evidence"]["toStatus"]), ("resumed", "accepted"))
        self.assertEqual(self.intake.submit(self.same), second)                 # and sending it once more makes no third

    def stop(self, reason):
        cause = idmint.mint_event_id()[0]
        self.assertTrue(self.leave.stops.stop(self.registry.resolve_or_create(PAT), cause, reason))
        return cause

    def test_whoever_marks_a_message_as_spam_gets_nothing_more_until_they_register_again(self):
        for reason in ("complaint", "bounce"):
            tsid = self.register()
            self.assertEqual((self.mail(PAT), self.mail(PAT, program=True)), ([PAT], [PAT]))
            cause = self.stop(reason)
            self.assertEqual((self.mail(PAT), self.mail(PAT, program=True), self.mail(STRANGER, PAT)), (None, None, [STRANGER]), reason)
            withheld = self.events("SendWithheld")[-1]["evidence"]
            self.assertEqual((withheld["reason"], withheld["causeEventId"]), ("suppressed", cause))
            self.assertEqual(self.registry.status(tsid), "accepted")                                   # their registration, and their own mail, stay as they are
            self.assertTrue(self.registry.in_good_standing(PAT))
            self.now += timedelta(hours=2)
            self.assertEqual(self.register(), tsid)                                                    # the same form, sent again and confirmed
            self.assertEqual((self.mail(PAT), self.mail(PAT, program=True)), ([PAT], [PAT]), reason)
            self.now += timedelta(hours=2)

    def test_an_unsubscribe_becomes_a_spam_report_and_not_the_other_way_round(self):
        self.register()
        self.stop("unsubscribe")
        self.assertEqual((self.mail(PAT), self.mail(PAT, program=True)), (None, [PAT]))
        self.stop("complaint")
        self.assertIsNone(self.mail(PAT, program=True))
        who = self.registry.find(PAT)
        for reason in ("unsubscribe", "bounce", "complaint"):
            self.assertFalse(self.leave.stops.stop(who, "x", reason))
        self.assertEqual(self.leave.stops.stopped(PAT)["reason"], "complaint")

    def test_nobody_who_gets_our_mail_is_sent_a_link_they_did_not_need(self):
        self.register()
        self.now += timedelta(hours=2)
        self.assertFalse(self.checks.request(self.intake.submit(self.same)))

    def test_filling_in_the_form_is_not_enough(self):
        self.leave.general({"submitterEmail": PAT})
        self.intake.submit({"formType": "trusted-sender-registration", "artifactId": idmint.mint_event_id()[0], "contactName": "Not Pat",
                            "contactEmail": PAT, "entityRepresented": "person"})
        self.assertIsNone(self.mail(PAT))

    def test_the_owners_own_stop_is_not_theirs_to_lift(self):
        self.stop("owner")
        self.register()
        self.assertEqual((self.mail(PAT), self.mail(PAT, program=True)), (None, None))


class Endpoints(Case):
    def test_limits_do_not_apply_to_one_click(self):
        class Full:
            def visitor(self, ip): return False
            def total(self): return False
        token = self.token(STRANGER)
        self.assertEqual([self.http("POST", p, {"submitterEmail": PAT}, limits=Full())["statusCode"] for p in ("/general", "/universal", "/universal/confirm")], [429] * 3)
        self.assertEqual(self.http("POST", "/one-click", query={"token": token}, limits=Full())["statusCode"], 200)

    def test_methods_and_paths(self):
        self.assertEqual([self.http(m, p)["statusCode"] for m, p in (("GET", "/general"), ("OPTIONS", "/general"), ("PUT", "/one-click"), ("POST", "/other"))],
                         [405, 204, 405, 404])

    def test_a_stop_that_could_not_be_logged_is_in_force_and_logged_later(self):
        real = self.service.process_event

        def fail(event, *, principal):
            if event["type"] == "SuppressionChanged":
                raise ConnectionError
            return real(event, principal=principal)
        self.service.process_event = fail
        with self.assertRaises(ConnectionError):
            self.leave.general({"submitterEmail": STRANGER})
        self.service.process_event = real
        self.assertIsNone(self.mail(STRANGER))
        self.assertEqual(self.events("SuppressionChanged"), [])
        self.leave.general({"submitterEmail": STRANGER})
        self.assertEqual(len(self.events("SuppressionChanged")), 1)


class InDynamoDB:
    def items(self):
        aws = mock_aws()
        aws.start()
        self.addCleanup(aws.stop)
        client = boto3.client("dynamodb", region_name="us-east-1")
        rg.DynamoItems.create_table(client, "registry")
        return rg.DynamoItems(client, "registry")


@unittest.skipUnless(boto3, "needs boto3 and moto")
class OneClickOnDynamoDB(InDynamoDB, OneClick):
    pass


@unittest.skipUnless(boto3, "needs boto3 and moto")
class ComingBackOnDynamoDB(InDynamoDB, ComingBack):
    pass


class Limited(Case):
    """What a TrustedSender told the owner not to use (limits.py) is kept when a message is sent."""

    def setUp(self):
        super().setUp()
        self.tsid = self.register()
        self.registry.bind("lee@home.example", self.tsid, added_by="contact")
        self.entity = self.registry.entity_of(self.tsid)
        self.kept = limits.Limits(self.service, rg.MemoryItems(), idmint.mint_entity_id(), self.system, {"Example Mail Service": "ses", "Other Post": "other"})
        self.leave.stops._limits = self.kept
        self.request = idmint.mint_event_id()[0]

    def test_email_stops_for_the_contact_and_for_nobody_else(self):
        self.assertEqual(self.mail(PAT, "lee@home.example"), [PAT, "lee@home.example"])
        self.kept.run({"channels": ["email"]}, self.request, self.entity)
        self.assertEqual(self.mail(PAT, "lee@home.example", STRANGER), ["lee@home.example", STRANGER])
        self.assertIsNone(self.mail(PAT))
        withheld = self.events("SendWithheld")[-1]
        self.assertEqual((withheld["evidence"]["reason"], withheld["evidence"]["causeEventId"], withheld["to_identifier"]),
                         ("suppressed", self.request, self.registry.find(PAT)))

    def test_only_what_was_limited(self):
        self.kept.run({"channels": ["sms"], "intermediaries": ["Other Post"]}, self.request, self.entity)
        self.assertEqual(self.mail(PAT), [PAT])
        self.kept.run({"intermediaries": ["Example Mail Service"]}, self.request, self.entity)
        self.assertIsNone(self.mail(PAT))

    def test_a_message_of_the_program_still_goes(self):
        self.kept.run({"channels": ["email"], "allIntermediaries": True}, self.request, self.entity)
        self.assertEqual(self.mail(PAT, program=True), [PAT])

    def test_it_ends_with_the_registration(self):
        self.kept.run({"channels": ["email"]}, self.request, self.entity)
        self.assertIsNone(self.mail(PAT))
        self.registry.set_status(self.tsid, "revoked")
        self.assertEqual(self.mail(PAT), [PAT])                       # leaving itself would have stopped it: that is the stop list's work

    def test_the_real_one_is_handed_over(self):
        self.assertIs(un.Unsubscribe(self.registry, self.service, self.system, limits=self.kept).stops._limits, self.kept)


if __name__ == "__main__":
    unittest.main()
