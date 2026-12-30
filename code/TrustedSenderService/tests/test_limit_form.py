"""The public page that limits the use of sensitive information: the real pages in a browser stand-in, the real endpoints and the real request
desk. Only the mail is made up. What the limit does to a message is in code/EmailAnalysis/intake/tests/test_message_reader.py."""
import json
import os
import re
import sys
import unittest
from datetime import datetime, timedelta, timezone

import jsonschema

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))  # the code under test
import idmint
import limit_form as lf
import limit_form_handler as handler
import limits
import registry as rg
import request_desk
import test_registration_set as pages
import trusted_sender_service as tss
import verification as vf

try:
    import boto3
    from moto import mock_aws
except ImportError:  # pragma: no cover
    boto3 = None

SAM, SITE, API = "sam@elsewhere.example", "https://host.example", "https://api.host.example"
PAGE, CONFIRM = "limit-sensitive-information", "limit-sensitive-information-confirm"


class Case(unittest.TestCase):
    def items(self):
        return rg.MemoryItems()

    def setUp(self):
        self.registry, self.store, roles = rg.Registry(self.items(), b"test-key"), tss.MemoryStore(), tss.MemoryRepresentations()
        with open(os.path.join(pages.ROOT, "code", "data-dictionary", "dictionary.source.json"), encoding="utf-8") as f:
            dictionary = json.load(f)
        self.service = tss.TrustedSenderService(dictionary, self.store, None, roles)
        self.owner, self.person, self.system = (idmint.mint_entity_id() for _ in range(3))
        roles.add(self.person, self.owner, "owner", 0)
        self.outbox, self.lines, self.now, requests = [], [], datetime.now(timezone.utc), self.items()
        self.limits = limits.Limits(self.service, requests, self.owner, self.system)
        self.desk = request_desk.RequestDesk(self.service, requests, self.owner, self.system, dictionary["requests"]["statuses"], registry=self.registry,
                                             limits=self.limits, clock_ms=self.service._clock)
        self.form = lf.LimitForm(self.registry, self.service, self.desk, self.system, self.outbox.append, confirm_url=f"{SITE}/{CONFIRM}.html",
                                 host=vf.MADE_UP_HOST, clock=lambda: self.now)

    def post(self, path, body, method="POST", **more):
        return handler.handle({"rawPath": "/forms" + path, "body": body if isinstance(body, str) else json.dumps(body),
                               "requestContext": {"http": {"method": method, "sourceIp": "192.0.2.1"}}}, self.form, SITE, log=self.lines.append, **more)

    def send(self, choice="limit", email=SAM, **more):
        return self.post("/limit", {"formType": PAGE, "choice": choice, "email": email, **more})["statusCode"]

    def held(self, email=SAM):
        identifier = self.registry.find(email)
        return bool(identifier and self.limits.sensitive(identifier))

    def token(self):
        return re.search(r"#token=(\S+)", self.outbox[-1]["text"]).group(1)

    def events(self, kind):
        return [e for e in self.store._events.values() if e["type"] == kind]

    def owner_sees(self):
        caller = self.desk.caller(tss.Principal(self.person, "human"), self.owner)
        return [self.desk.get(caller, r["requestId"]) for r in self.desk.list(caller)["items"]]


class ThePage(Case):
    def fill_in(self, answer=None, **values):
        self.page = pages.host_page(PAGE, "/forms/limit")
        return pages.browse(html=self.page, url=f"{SITE}/{PAGE}.html", script=pages.read("code", "TransFormeR", "generic_form_submission_handler.js"),
                            set=values, submit="form", answer=answer or {"status": 200, "body": '{"ok": true}'})

    def artifact(self, page):
        return re.search(r'name="x-artifact" content="([^"]+)"', page).group(1)

    def test_from_the_page_to_the_limit_and_back(self):
        seen = self.fill_in(email=SAM)
        [sent] = seen["sent"]
        payload = json.loads(sent["body"])
        self.assertEqual((sent["url"], payload["choice"], payload["artifactId"]), (API + "/forms/limit", "limit", self.artifact(self.page)))
        jsonschema.validate(payload, json.loads(pages.read("artifacts", "forms", PAGE + ".schema.json")))
        self.assertIn("The limit is in force", seen["shown"])
        self.assertNotIn("Check your email", seen["shown"])
        self.assertEqual(self.post("/limit", sent["body"])["statusCode"], 200, self.lines)
        self.assertTrue(self.held())
        self.assertEqual(self.outbox, [], "giving a limit sends nobody anything")

        seen = self.fill_in(email=SAM, choice="withdraw")
        self.assertIn("Check your email", seen["shown"])
        self.assertNotIn("The limit is in force", seen["shown"])
        self.assertEqual(self.post("/limit", seen["sent"][0]["body"])["statusCode"], 200)
        self.assertEqual((self.outbox[-1]["to"], self.held()), (SAM, True))
        link, confirm = re.search(r"https://\S+", self.outbox[-1]["text"]).group(0), pages.host_page(CONFIRM, "/forms/limit/confirm")
        opened = pages.browse(html=confirm, url=link, answer={"status": 200, "body": "{}"})
        self.assertEqual((opened["sent"], "token" in opened["address"]), ([], False))                      # a mail scanner that opens it does nothing
        [pressed] = pages.browse(html=confirm, url=link, click="#go", answer={"status": 200, "body": "{}"})["sent"]
        self.assertEqual((pressed["url"], self.post("/limit/confirm", pressed["body"])["statusCode"]), (API + "/forms/limit/confirm", 200))
        self.assertFalse(self.held())
        self.assertEqual(self.post("/limit/confirm", pressed["body"])["statusCode"], 400, "it works once")
        self.assertEqual([e["evidence"]["artifactId"] for e in self.events("FormSubmitted")], [self.artifact(self.page)] * 2 + [self.artifact(confirm)])

    def test_it_does_not_claim_success_when_it_was_refused(self):
        seen = self.fill_in({"status": 400, "body": '{"ok": false}'}, email=SAM)
        self.assertNotIn("The limit is in force", seen["shown"])
        self.assertIn("Could not submit. Check your entry and try again.", seen["shown"])
        self.assertEqual(self.fill_in()["sent"], [], "an address is needed")

    def test_the_description_for_agents_is_the_published_schema(self):
        text = pages.read("artifacts", "pages", PAGE + ".html").split('id="form-schema">')[1].split("</script>")[0]
        self.assertEqual(json.loads(text), json.loads(pages.read("artifacts", "forms", PAGE + ".schema.json")))


class Giving(Case):
    def test_it_is_a_request_that_the_owner_sees_and_cannot_change(self):
        self.send()
        [seen] = self.owner_sees()
        self.assertEqual((seen["action"], seen["parameters"], seen["status"], seen["outcome"], seen["waitingOn"]),
                         ("LimitProcessing", {"sensitiveInformation": True}, "accepted", "applied", "nobody"))
        self.assertNotIn("elsewhere", json.dumps(seen))
        caller = self.desk.caller(tss.Principal(self.person, "human"), self.owner)
        for status in ("withdrawn", "refused", "done"):
            with self.assertRaises(request_desk.Refused):
                self.desk.answer(caller, seen["requestId"], status, "no")
        self.assertTrue(self.held())

    def test_the_log(self):
        self.send()
        [form], [asked], [answered] = (self.events(k) for k in ("FormSubmitted", "RequestRecorded", "RequestStatusChanged"))
        identifier = self.registry.find(SAM)
        self.assertEqual({e["identifier"] for e in (form, asked, answered)}, {identifier})
        self.assertEqual((asked["evidence"]["sourceEventId"], asked["evidence"]["channel"], asked["evidence"]["waitingOn"]), (form["event_id"], "form", "nobody"))
        self.assertEqual((answered["evidence"]["requestEventId"], answered["evidence"]["toStatus"], answered["evidence"]["decidedBy"]), (asked["event_id"], "accepted", "rule"))
        self.assertNotIn("elsewhere", json.dumps(list(self.store._events.values()), default=str) + str(self.lines))

    def test_twice_is_once_and_only_that_address(self):
        self.send(), self.send(email=" Sam@Elsewhere.example ")
        self.assertEqual(len(self.owner_sees()), 1)
        self.assertEqual((self.held(), self.held("pat@elsewhere.example")), (True, False))

    def test_a_missing_or_odd_page_id_stops_nobody(self):
        for n, more in enumerate(({}, {"artifactId": "x"}, {"artifactId": ["a"]}, {"artifactId": None})):
            self.assertEqual((self.send(email=f"p{n}@elsewhere.example", **more), self.held(f"p{n}@elsewhere.example")), (200, True))
        self.assertEqual([e["evidence"] for e in self.events("FormSubmitted")], [{}] * 4, "whatever was typed there stays out of the log")

    def test_a_crash_is_finished_by_sending_it_again(self):
        for thing, name in ((self.desk, "_store"), (self.limits, "run"), (self.desk, "_step")):
            with self.subTest(name):
                email, real = f"{name.strip('_')}@elsewhere.example", getattr(thing, name)
                setattr(thing, name, lambda *a, **k: (_ for _ in ()).throw(ConnectionError()))
                with self.assertRaises(ConnectionError):
                    self.send(email=email)
                setattr(thing, name, real)
                before = len(self.events("RequestRecorded"))
                self.send(email=email)
                self.assertTrue(self.held(email))
                self.assertEqual(len(self.events("RequestRecorded")), before)
        self.assertEqual({r["status"] for r in self.owner_sees()}, {"accepted"})

    def test_what_is_refused(self):
        good = {"formType": PAGE, "choice": "limit", "email": SAM}
        for body in ("", "[]", "no json", {}, {**good, "email": "x"}, {**good, "email": [SAM]}, {**good, "email": "+14085550123"}, {**good, "choice": "x"},
                     {**good, "formType": "other"}, {**good, "health": "private"}, "x" * 30_000):
            self.assertEqual(self.post("/limit", body)["statusCode"], 400, body)
        self.assertNotIn("private", str(self.lines))
        self.assertEqual(self.send(website="x"), 200)                  # a robot learns nothing
        self.assertFalse(self.held())
        self.assertEqual([self.post(p, good, m)["statusCode"] for m, p in (("GET", "/limit"), ("OPTIONS", "/limit"), ("POST", "/other"))], [405, 204, 404])


class TakingBack(Case):
    def test_the_answer_is_the_same_for_everybody(self):
        self.registry.resolve_or_create("known@elsewhere.example")
        self.send()
        ask = lambda email: self.post("/limit", {"formType": PAGE, "choice": "withdraw", "email": email})
        answers = [ask(a) for a in ("new@elsewhere.example", "known@elsewhere.example", SAM, SAM)]
        self.assertEqual(answers, [answers[0]] * 4)
        self.assertEqual([m["to"] for m in self.outbox], [SAM], "and not twice within ten minutes")
        self.assertIsNone(self.registry.find("new@elsewhere.example"))
        self.now += timedelta(minutes=11)
        ask(SAM)
        self.assertEqual(len(self.outbox), 2)

    def test_a_link_that_may_not_be_sent_shows_nobody_why(self):
        import stops

        def withheld(message):
            raise stops.Withheld()
        self.send()
        self.form._send = withheld
        self.assertEqual((self.send("withdraw"), self.held()), (200, True))

    def test_asking_changes_nothing_and_the_link_expires(self):
        self.send(), self.send("withdraw")
        self.assertTrue(self.held())
        self.now += timedelta(hours=1)
        self.assertFalse(self.form.confirm(self.token()))
        self.assertTrue(self.held())
        for body in ({}, {"token": 5}, {"token": "x" * 43}):
            self.assertEqual(self.post("/limit/confirm", body)["statusCode"], 400)

    def test_it_is_logged_and_can_be_given_and_taken_back_again(self):
        for _ in range(2):
            self.send()
            self.assertTrue(self.held())
            self.send("withdraw")
            self.assertTrue(self.form.confirm(self.token()))
            self.assertFalse(self.held())
        self.assertEqual([(e["evidence"]["toStatus"], e["evidence"]["decidedBy"]) for e in self.events("RequestStatusChanged")],
                         [("accepted", "rule"), ("withdrawn", "counterparty")] * 2)
        self.assertEqual([r["status"] for r in self.owner_sees()], ["withdrawn"] * 2)

    def test_a_crash_leaves_the_limit_and_the_same_link_finishes(self):
        for thing, name in ((self.desk, "_step"), (self.limits, "lift")):
            with self.subTest(name):
                self.send(), self.send("withdraw")
                real = getattr(thing, name)
                setattr(thing, name, lambda *a, **k: (_ for _ in ()).throw(ConnectionError()))
                with self.assertRaises(ConnectionError):
                    self.form.confirm(self.token())
                self.assertTrue(self.held())
                setattr(thing, name, real)
                self.assertTrue(self.form.confirm(self.token()))
                self.assertFalse(self.held())
        self.assertEqual([e["evidence"]["toStatus"] for e in self.events("RequestStatusChanged")], ["accepted", "withdrawn"] * 2)

    def test_too_many(self):
        class Full:
            def __init__(self, visitor): self.v = visitor
            def visitor(self, ip): return self.v
            def total(self): return False
        body = {"formType": PAGE, "choice": "limit", "email": SAM}
        self.assertEqual(self.post("/limit", body, limits=Full(False))["statusCode"], 429)
        self.assertEqual(self.post("/limit", body, limits=Full(True))["statusCode"], 200, "only what sends an email counts there")
        self.assertEqual(self.post("/limit", {**body, "choice": "withdraw"}, limits=Full(True))["statusCode"], 429)


class InDynamoDB:
    def items(self):
        if not hasattr(self, "client"):
            aws = mock_aws()
            aws.start()
            self.addCleanup(aws.stop)
            self.client, self.tables = boto3.client("dynamodb", region_name="us-east-1", aws_access_key_id="x", aws_secret_access_key="x"), 0
        self.tables += 1
        rg.DynamoItems.create_table(self.client, f"t{self.tables}")
        return rg.DynamoItems(self.client, f"t{self.tables}")


if boto3 is not None:
    class GivingInDynamoDB(InDynamoDB, Giving):
        pass

    class TakingBackInDynamoDB(InDynamoDB, TakingBack):
        pass


if __name__ == "__main__":
    unittest.main()
