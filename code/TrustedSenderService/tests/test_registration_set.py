"""One registration from the page to the accepted TrustedSender: the real pages in a browser stand-in (jsdom), the real handlers, the
real template. Only the mail and the web between them are made up."""
import json
import os
import re
import subprocess
import sys
import unittest
from html.parser import HTMLParser
from unittest import mock

import jsonschema

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))  # the code under test
import confirm_handler
import message_state
import registration_handler as rh
import registration_intake as ri
import registry as rg
import sign_in_tickets
import stops
import test_registration_intake as base
import transport_adapter as ta
import trusted_sender_service as tss
import verification as vf

ROOT = os.path.realpath(os.path.join(vf.HERE, "..", ".."))
MANIFESTS = os.path.join(ROOT, "code", "data-dictionary", "manifests")
API, SITE = "https://api.host.example", "https://host.example"
PERSON = {"respondentType": "human", "entityRepresented": "person", "contactName": "Pat Example", "contactEmail": "pat@home.example"}
AGENT = {"respondentType": "agent", "entityRepresented": "organization", "contactName": "Lee Example", "contactEmail": "lee@shop.example",
         "organizationName": "Shop Example", "agentIdentifier": "shop-agent", "senderDomains": "shop.example, mail.shop.example",
         "agentEndpoint": "https://shop.example/a2a", "preferences": "Weekly at most."}


def read(*parts):
    with open(os.path.join(ROOT, *parts), encoding="utf-8") as f:
        return f.read()


def host_page(name, endpoint):
    page = vf.template_render.render(*vf.template_render.load(os.path.join(MANIFESTS, f"page-{name}@1.0.0.manifest.json")), host=vf.MADE_UP_HOST)
    return vf.template_render.with_endpoint(page, API + endpoint)


def browse(**kw):
    p = subprocess.run(["node", os.path.join("tests", "run_page.js")], cwd=os.path.join(ROOT, "code", "TransFormeR"), input=json.dumps(kw).encode(), capture_output=True)
    if p.returncode or not p.stdout:
        raise AssertionError(p.stderr.decode()[-1500:])
    return json.loads(p.stdout)


def post(body):
    return {"requestContext": {"http": {"method": "POST"}}, "body": body}


class Registration(unittest.TestCase):
    def setUp(self):
        base.Registrations.setUp(self)
        self.outbox, self.lines = [], []
        self.checks = vf.Verification(self.intake, self.outbox.append, url=SITE + "/registration-confirm.html")
        self.page = host_page("registration", "/registrations")
        self.artifact = re.search(r'name="x-artifact" content="([^"]+)"', self.page).group(1)

    def handle(self, event, known=None):
        return rh.handle(event, self.intake, self.checks, SITE, known={self.artifact} if known is None else known, log=self.lines.append)

    def fill_in(self, values, answer=None):
        return browse(html=self.page, url=SITE + "/registration.html", script=read("code", "TransFormeR", "generic_form_submission_handler.js"),
                      set=values, submit="form", answer=answer or {"status": 200, "body": '{"ok": true}'})

    def test_from_the_page_to_the_accepted_trustedsender(self):
        for values in (PERSON, AGENT):
            with self.subTest(values["contactEmail"]):
                seen = self.fill_in(values)
                [sent] = seen["sent"]
                self.assertEqual((sent["url"], sent["method"]), (API + "/registrations", "POST"))
                self.assertIn("Registration received", seen["shown"])
                payload = json.loads(sent["body"])
                self.assertEqual(payload["artifactId"], self.artifact)
                jsonschema.validate(payload, json.loads(read("artifacts", "forms", "trustedsender-registration.schema.json")))
                self.assertEqual(self.handle(post(sent["body"]))["statusCode"], 200)
                self.assertEqual(self.registry.lookup(values["contactEmail"]).sender_class, "VisitingSender")       # not yet
                mail = self.outbox[-1]
                self.assertEqual(mail["to"], values["contactEmail"])
                link = re.search(r"https://\S+", mail["text"]).group(0)
                opened = browse(html=host_page("registration-confirm", "/registrations/confirm"), url=link, answer={"status": 200, "body": "{}"})
                self.assertEqual(opened["sent"], [])                                       # a mail scanner that opens the link confirms nothing
                self.assertNotIn("token", opened["address"])
                pressed = browse(html=host_page("registration-confirm", "/registrations/confirm"), url=link, click="#go", answer={"status": 200, "body": "{}"})
                answer = confirm_handler.handle(post(pressed["sent"][0]["body"]), self.checks, SITE)
                self.assertEqual(answer["statusCode"], 200)
                whose = sign_in_tickets.Tickets(self.registry.items, lambda: self.checks.clock().timestamp()).whose(json.loads(answer["body"])["signIn"])
                self.assertEqual(self.registry.submission_of(whose)["trusted_sender_id"], whose)
                self.assertIn(whose, self.registry.registrations_of(values["contactEmail"]))
                self.assertEqual(self.registry.lookup(values["contactEmail"]).sender_class, "TrustedSender")
                shown = re.search(r'name="x-artifact" content="([^"]+)"', host_page("registration-confirm", "/registrations/confirm")).group(1)
                log = [e for e in self.store._events.values()][-3:]
                self.assertEqual([e["type"] for e in log], ["FormSubmitted", "VerificationConfirmed", "RegistrationStatusChanged"])
                self.assertEqual(log[0]["evidence"], {"artifactId": shown})                # the page that was shown, and that a form came from it
        self.assertEqual(self.lines, [])

    def test_the_page_sends_nothing_when_it_is_not_filled_in_or_has_no_address(self):
        self.assertEqual(self.fill_in({"contactName": "Pat"})["sent"], [])
        self.page = self.page.replace(f'data-endpoint="{API}/registrations"', 'data-endpoint=""')
        seen = self.fill_in(PERSON)
        self.assertEqual(seen["sent"], [])
        self.assertIn("Not available yet. Please try again later.", seen["shown"])

    def test_the_page_does_not_claim_success_when_the_handler_refused(self):
        seen = self.fill_in(PERSON, {"status": 400, "body": '{"ok": false}'})
        self.assertNotIn("Registration received", seen["shown"])
        self.assertIn("Could not submit. Check your entry and try again.", seen["shown"])

    def test_the_description_for_agents_is_the_published_schema(self):
        text = read("artifacts", "pages", "registration.html").split('id="form-schema">')[1].split("</script>")[0]
        self.assertEqual(json.loads(text), json.loads(read("artifacts", "forms", "trustedsender-registration.schema.json")))

    def test_every_field_of_the_page_is_in_the_schema_with_the_same_limit(self):
        found = {}

        class Fields(HTMLParser):
            def handle_starttag(self, tag, attrs):
                a = dict(attrs)
                if tag in ("input", "textarea") and "name" in a:
                    found[a["name"]] = a.get("maxlength")
        Fields().feed(self.page)
        properties = json.loads(read("artifacts", "forms", "trustedsender-registration.schema.json"))["properties"]
        self.assertEqual(set(found) | {"formType", "artifactId"}, set(properties))
        for name, limit in found.items():
            if "maxLength" in properties[name]:
                self.assertEqual(limit, str(properties[name]["maxLength"]), name)

    def test_what_the_endpoint_refuses(self):
        good = {**base.payload("legal"), "artifactId": self.artifact}
        for body in ("", "not json", "[]", "5", json.dumps({**good, "artifactId": None}), json.dumps({**good, "artifactId": "1.0"}), json.dumps({**good, "contactEmail": "x"}),
                     json.dumps({**good, "formType": "other"}), json.dumps({**good, "preferences": "x" * 30_000})):
            r = self.handle(post(body))
            self.assertEqual((r["statusCode"], r["body"]), (400, '{"ok": false}'), body[:80])
        for method, status in (("GET", 405), ("OPTIONS", 204)):
            self.assertEqual(self.handle({"requestContext": {"http": {"method": method}}, "body": json.dumps(good)})["statusCode"], status)
        self.assertEqual((self.outbox, self.registry.items.items), ([], {}))
        self.assertNotIn("lee@", json.dumps(self.lines))

    def test_a_robot_gets_the_same_answer_and_no_mail(self):
        good, bot = ({**base.payload(n), "artifactId": self.artifact} for n in ("legal", "bot"))
        self.assertEqual(self.handle(post(json.dumps(bot))), self.handle(post(json.dumps(good))))
        self.assertEqual([m["to"] for m in self.outbox], ["lee@shop.example"])

    def limits(self, **kw):
        test, self.now = self, 1_900_000_000

        class Table:
            rows = {}

            def update_item(self, Key, ExpressionAttributeValues, **_):
                pk = Key["pk"]["S"]
                self.rows[pk] = self.rows.get(pk, 0) + 1
                test.assertGreaterEqual(int(ExpressionAttributeValues[":end"]["N"]), test.now + 3600)
                return {"Attributes": {"n": {"N": str(self.rows[pk])}}}
        self.table = Table()
        return rh.Limits(self.table, "limits", b"key", **{"visitor_hourly": 3, "total_daily": 100, **kw}, clock=lambda: self.now)

    def send(self, limits, ip, number, **changes):
        event = post(json.dumps({**base.payload("legal"), "artifactId": self.artifact, "contactEmail": f"c{number}@shop.example", **changes}))
        event["requestContext"]["http"]["sourceIp"] = ip
        return rh.handle(event, self.intake, self.checks, SITE, {self.artifact}, self.lines.append, limits)["statusCode"]

    def test_one_visitor_is_stopped_and_others_are_not(self):
        limits = self.limits()
        self.assertEqual([self.send(limits, "192.0.2.1", n) for n in range(4)], [200, 200, 200, 429])
        self.assertEqual(self.send(limits, "192.0.2.2", 5), 200)
        self.assertEqual(len(self.outbox), 4)
        self.now += 3600
        self.assertEqual(self.send(limits, "192.0.2.1", 6), 200)
        same_home = [self.send(limits, f"2001:db8:1:2::{n}", 10 + n) for n in range(4)]
        self.assertEqual(same_home, [200, 200, 200, 429])                                  # another address of the same network is the same visitor
        self.assertEqual(self.send(limits, "2001:db8:1:3::1", 20), 200)
        self.assertFalse(any("192.0.2" in k or "2001" in k for k in self.table.rows))

    def test_the_days_total_stops_everyone_and_counts_only_what_would_be_mailed(self):
        limits = self.limits(visitor_hourly=99, total_daily=2)
        self.assertEqual([self.send(limits, "192.0.2.1", 1, contactName=""), self.send(limits, "192.0.2.1", 1, website="x")], [400, 200])
        self.assertEqual([self.send(limits, f"192.0.2.{n}", n) for n in range(3)], [200, 200, 429])
        self.assertEqual((len(self.outbox), self.lines[-1]["msg"]), (2, "registration_limit_for_everyone"))
        self.assertIsNone(self.registry.find("c2@shop.example"))                           # nothing is stored that will not be asked about

    def test_the_page_says_that_it_is_a_limit(self):
        seen = self.fill_in(PERSON, {"status": 429, "body": '{"ok": false}'})
        self.assertIn("Too many tries. Please try again later.", seen["shown"])

    def test_a_short_or_missing_hash_key_stops_the_handler(self):
        class Secrets:
            def get_secret_value(self, SecretId):
                return {"SecretString": {"good": "k" * 64, "short": "k"}[SecretId]}
        self.assertEqual(confirm_handler.hash_key({"HASH_KEY_SECRET": "good"}, Secrets()), b"k" * 64)
        with self.assertRaises(ValueError):
            confirm_handler.hash_key({"HASH_KEY_SECRET": "short"}, Secrets())
        with self.assertRaises(KeyError):
            confirm_handler.hash_key({}, Secrets())

    def test_a_page_we_did_not_publish_is_taken_and_noted(self):
        good = {**base.payload("legal"), "artifactId": "01a2c000-0000-7000-8000-00000000000f"}
        self.assertEqual(self.handle(post(json.dumps(good)))["statusCode"], 200)
        self.assertEqual([ln["msg"] for ln in self.lines], ["registration_from_a_page_we_did_not_publish"])
        self.assertEqual(len(self.outbox), 1)

    def check(self):
        self.states = message_state.MessageStates(rg.MemoryItems())
        return stops.Stops(self.intake.registry, self.intake.service, self.intake.entity, states=self.states)

    def test_a_closed_address_gets_no_link_and_the_page_says_the_same(self):
        class Adapter:
            capture_bcc, channel, vendor = "capture@host.example", "email", "ses"

            def send(self, request):
                raise AssertionError("it was sent")
        self.checks.send = rh.ses_send(Adapter(), self.intake.service, "trustedsender@host.example", self.intake.entity, "us-east-1", self.check())
        sender = self.intake.registry.sender_key("lee@shop.example")
        self.states.decided("m", 1, "e", "allow", "r", sender)
        self.states.close("m", "01a2c000-0000-7000-8000-0000000000aa")
        answers = [self.handle(post(json.dumps({**base.payload("legal"), "artifactId": self.artifact, "contactEmail": to}))) for to in ("lee@shop.example",) * 2]
        self.assertEqual([(a["statusCode"], a["body"]) for a in answers], [(200, '{"ok": true}')] * 2)
        kinds = [e["type"] for e in self.store._events.values()]
        self.assertEqual((kinds.count("SendWithheld"), kinds.count("VerificationSent"), kinds.count("EmailSent")), (1, 0, 0))

    def test_the_send_is_logged_with_the_template_it_was_made_from(self):
        class Adapter:
            capture_bcc, requests, channel, vendor = "capture@host.example", [], "email", "ses"

            def send(self, request):
                self.requests.append(request)
                return ta.SendReceipt(request.task_id, request.message_id, "0100abc-000000", "ses")
        self.checks.send = rh.ses_send(Adapter(), self.intake.service, "trustedsender@host.example", self.intake.entity, "us-east-1", self.check())
        self.handle(post(json.dumps({**base.payload("legal"), "artifactId": self.artifact})))
        [request] = Adapter.requests
        self.assertEqual((request.to, bool(request.html), bool(request.text)), (["lee@shop.example"], True, True))
        [event] = [e for e in self.store._events.values() if e["type"] == "EmailSent"]
        self.assertEqual(event["message"], request.message_id)
        self.assertEqual(event["evidence"]["templateVersion"], "1.0.0")
        self.assertRegex(event["evidence"]["templateSha256"], r"^[0-9a-f]{64}$")
        self.assertEqual(event["evidence"]["rfcMessageId"], "<0100abc-000000@email.amazonses.com>")
        self.assertNotIn("lee@", json.dumps(event, default=str))
        [asked] = [e for e in self.store._events.values() if e["type"] == "VerificationSent"]
        self.assertEqual(asked["evidence"], {"rfcMessageId": event["evidence"]["rfcMessageId"]})      # so the two can be put together
        [form] = [e for e in self.store._events.values() if e["type"] == "FormSubmitted"]
        self.assertEqual(form["evidence"], {"artifactId": self.artifact})                             # which page, and nothing typed into it

    def test_the_deployed_parts_are_put_together_from_the_environment(self):
        """With DynamoDB and SES mocked: the registration is stored, its mail goes out with the capture copy, and the send is remembered."""
        import boto3
        import dynamodb_store
        import registry
        from moto import mock_aws
        env = {"AWS_ACCESS_KEY_ID": "x", "AWS_SECRET_ACCESS_KEY": "x", "AWS_DEFAULT_REGION": "us-east-1", "REGISTRY_TABLE": "registry", "REQUESTS_TABLE": "requests", "EVENTS_TABLE": "events",
               "SEND_STORE_TABLE": "sends", "SYSTEM_ENTITY_ID": self.intake.entity, "ALLOWED_ORIGIN": SITE, "HASH_KEY_SECRET": "address-key", "LIMITS_TABLE": "limits", "VISITOR_HOURLY": "2", "TOTAL_DAILY": "9", "CONFIG_SET": "tls", "MANIFESTS_PATH": MANIFESTS,
               "DICTIONARY_PATH": os.path.join(ROOT, "code", "data-dictionary", "dictionary.source.json"), "CONFIRM_URL": SITE + "/registration-confirm.html",
               "KNOWN_ARTIFACTS": self.artifact, "HOST_VALUES": json.dumps(vf.MADE_UP_HOST), "SENDER": "trustedsender@host.example", "CAPTURE_BCC": "capture@host.example"}
        with mock_aws(), mock.patch.dict(os.environ, env), mock.patch.object(rh, "_parts", None), mock.patch.object(boto3, "DEFAULT_SESSION", None):
            db, ses = boto3.client("dynamodb"), boto3.client("sesv2")
            os.environ["ADDRESS_COPY_KEY"] = boto3.client("kms").create_key()["KeyMetadata"]["Arn"]
            dynamodb_store.create_table(db, "events")
            registry.DynamoItems.create_table(db, "registry")
            registry.DynamoItems.create_table(db, "requests")
            db.create_table(TableName="sends", BillingMode="PAY_PER_REQUEST", AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
                            KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}])
            db.create_table(TableName="limits", BillingMode="PAY_PER_REQUEST", AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
                            KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}])
            boto3.client("secretsmanager").create_secret(Name="address-key", SecretString="k" * 64)
            ses.create_email_identity(EmailIdentity="host.example")
            ses.create_configuration_set(ConfigurationSetName="tls")
            event = post(json.dumps({**base.payload("legal"), "artifactId": self.artifact}))
            event["requestContext"]["http"]["sourceIp"] = "192.0.2.7"
            self.assertEqual([rh.lambda_handler(event, None)["statusCode"] for _ in range(3)], [200, 200, 429])
            counted = db.scan(TableName="limits")["Items"]
            self.assertNotIn("192.0.2.7", json.dumps(counted))
            self.assertTrue(all("expires_at" in i for i in counted))
            kinds = sorted(i["type"]["S"] for i in db.scan(TableName="events")["Items"] if "type" in i)
            self.assertEqual(db.scan(TableName="sends")["Count"], 2)              # by its key, and by the id SES gave it
        self.assertEqual(kinds, ["EmailSent", "FormSubmitted", "RegistrationStatusChanged", "VerificationSent"])


if __name__ == "__main__":
    unittest.main()
