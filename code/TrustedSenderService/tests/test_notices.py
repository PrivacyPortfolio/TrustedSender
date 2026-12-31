"""Notices of held mail: who gets one, that it is short and rare, and everything that stops it."""
import json
import os
import sys
import unittest
from unittest import mock

import boto3
from moto import mock_aws

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))
import dynamodb_store  # noqa: E402
import idmint  # noqa: E402
import limits  # noqa: E402
import notice_handler  # noqa: E402
import notices  # noqa: E402
import preferences  # noqa: E402
import registry as rg  # noqa: E402
import stops  # noqa: E402
import trusted_sender_service as tss  # noqa: E402

DICT_PATH = os.path.join(HERE, "..", "..", "data-dictionary", "dictionary.source.json")
MANIFESTS = os.path.join(HERE, "..", "..", "data-dictionary", "manifests")
with open(DICT_PATH, encoding="utf-8") as f:
    D = json.load(f)
CONTACT, NOW = "ann@shop.example", 1_796_000_000_000


def register(people, address=CONTACT, status="accepted"):
    tsid = people.add_trusted_sender(status, record=(address, json.dumps({"contactEmail": address, "contactName": "Ann Secret"})))
    people.bind(address, tsid, added_by="registration-form", link_status="confirmed")
    return tsid


class Notices(unittest.TestCase):
    def setUp(self):
        self.ms, self.outbox, self.lines, self.fail, self.n = NOW, [], [], None, 0
        clock = lambda: self.ms  # noqa: E731
        self.people, self.items = rg.Registry(rg.MemoryItems(), b"k"), rg.MemoryItems()
        self.service = tss.TrustedSenderService(D, tss.MemoryStore(), None, tss.MemoryRepresentations(), clock=clock)
        self.host = idmint.mint_entity_id()
        self.chosen = preferences.Preferences(self.service, self.items, D, self.host, clock_ms=clock, sleep=lambda x: None)
        self.limited = limits.Limits(self.service, self.items, self.host, self.host)
        self.notices = notices.Notices(self.people, self.items, self.chosen, self.limited, self.send, clock, self.lines.append)
        self.states = self.notices._states
        self.tsid = register(self.people)
        self.entity = self.people.entity_of(self.tsid)

    def send(self, message):
        if self.fail:
            raise self.fail
        self.outbox.append(message)

    def event(self):
        self.n += 1
        ms = self.ms + self.n
        return idmint.mint_event_id(ms)[0]

    def holds(self, entity=None, action="hold"):
        m, decision = self.event(), self.event()
        self.states.decided(m, 1, decision, action, "r", "h", True)
        self.states.belongs(m, entity or self.entity)
        self.states.notice(entity or self.entity, decision)
        return m

    def run_it(self):
        before = len(self.outbox)
        self.notices.run()
        return len(self.outbox) - before

    def test_the_contact_is_told_in_the_words_that_were_approved_and_without_a_link(self):
        self.holds()
        self.assertEqual(self.notices.run(), {"sent": 1, "not-sent": 0, "failed": 0})
        [m] = self.outbox
        self.assertEqual((m["to"], m["subject"]), (CONTACT, "A message sent in your name is waiting for you"))
        self.assertIn("A message sent in your name is waiting for you. We could not confirm that it came from you.\n\nSign in to your TrustedSender record to see it. "
                      "This email has no link on purpose.", m["text"])
        for part in ("html", "text"):
            self.assertNotRegex(m[part], r"(?i)href|https?:|www\.|\{\{|Secret")

    def test_once_a_day_however_many_are_held(self):
        self.holds(), self.holds()
        self.assertEqual([self.run_it() for _ in range(3)], [1, 0, 0])
        self.ms += notices.DAY - 1
        self.holds()
        self.assertEqual(self.run_it(), 0)
        self.ms += 1
        self.assertEqual([self.run_it(), self.run_it()], [1, 0])
        self.ms += 10 * notices.DAY
        self.assertEqual(self.run_it(), 0)                                      # nothing new, so no reminder

    def test_everybody_gets_their_own(self):
        other = register(self.people, "bob@else.example")
        self.holds(), self.holds(self.people.entity_of(other))
        self.assertEqual(self.run_it(), 2)
        self.assertEqual({m["to"] for m in self.outbox}, {CONTACT, "bob@else.example"})

    def test_no_means_no_and_yes_or_nothing_means_yes(self):
        me = tss.Principal(self.entity, "human")
        self.chosen.set(me, self.entity, "message-notices", "no")
        self.holds()
        self.assertEqual(self.notices.run()["not-sent"], 1)
        self.chosen.set(me, self.entity, "message-notices", "yes")
        self.assertEqual(self.run_it(), 0)                                      # what they did not want to hear of then is not brought up now
        self.holds()
        self.assertEqual(self.run_it(), 1)

    def test_what_else_stops_it(self):
        def quiet(name, change):
            self.setUp()
            m = self.holds()
            change(m)
            self.assertEqual((self.run_it(), self.lines), (0, []), name)
        quiet("suspended", lambda m: self.people.set_status(self.tsid, "suspended"))
        quiet("ended", lambda m: self.people.set_status(self.tsid, "revoked"))
        quiet("limited email", lambda m: self.limited.run({"channels": ["email"]}, "r", self.entity))
        quiet("limited all intermediaries", lambda m: self.limited.run({"allIntermediaries": True}, "r", self.entity))
        quiet("released meanwhile", lambda m: self.states.released(m, "x"))
        quiet("the Host has to look at it", lambda m: self.states.decided(m, 2, "x", "hold", "r2", "h", True, look=True))
        quiet("they complained meanwhile", lambda m: self.states.hold(m, "x"))
        quiet("nobody's registration", lambda m: self.items.put(("NOTICE", "ent_" + "0" * 26, {"decision": "z"})) or self.states.released(m, "x"))

    def test_an_address_that_gets_no_mail_is_asked_about_once_a_day(self):
        self.holds()
        self.fail = stops.Withheld()
        self.assertEqual([self.notices.run() for _ in range(2)], [{"sent": 0, "not-sent": 1, "failed": 0}, {"sent": 0, "not-sent": 0, "failed": 0}])
        self.assertEqual(self.lines, [])

    def test_a_failure_is_tried_again_in_an_hour_as_the_same_message_and_not_for_ever(self):
        other = register(self.people, "bob@else.example")
        self.holds(), self.holds(self.people.entity_of(other))
        seen, real = [], self.send

        def flaky(message):
            if message["to"] == CONTACT:
                seen.append(message["message_id"])
                raise OSError
            real(message)
        self.notices._send = flaky
        self.assertEqual(self.notices.run(), {"sent": 1, "not-sent": 0, "failed": 1})      # one does not stop the other
        self.assertEqual(self.notices.run()["failed"], 0)
        for _ in range(5):
            self.ms += notices.HOUR
            self.notices.run()
        self.assertEqual((len(seen), len(set(seen))), (notices.TRIES, 1))
        self.assertNotIn("@", json.dumps(self.lines))
        self.notices._send = real
        self.holds()
        self.ms += notices.HOUR
        self.assertEqual(self.run_it(), 1)

    def test_an_older_decision_is_no_news(self):
        first = self.event()
        self.holds()
        self.run_it()
        self.states.notice(self.entity, first)
        self.ms += 2 * notices.DAY
        self.assertEqual(self.run_it(), 0)
        self.holds()
        self.states.notice(self.entity, first)                                  # an old message looked at again hides nothing that is new
        self.assertEqual(self.run_it(), 1)


@mock_aws
class AsDeployed(unittest.TestCase):
    def test_it_is_put_together_from_the_environment_and_asks_before_it_sends(self):
        env = {"AWS_DEFAULT_REGION": "us-east-1", "AWS_ACCESS_KEY_ID": "x", "AWS_SECRET_ACCESS_KEY": "x", "DICTIONARY_PATH": DICT_PATH, "MANIFESTS_PATH": MANIFESTS, "REGISTRY_TABLE": "registry",
               "REQUESTS_TABLE": "requests", "EVENTS_TABLE": "events", "SEND_STORE_TABLE": "sends", "SYSTEM_ENTITY_ID": idmint.mint_entity_id(), "HASH_KEY_SECRET": "key",
               "HOST_VALUES": json.dumps(notices.MADE_UP_HOST), "SENDER": "trustedsender@host.example", "CAPTURE_BCC": "capture@host.example", "CONFIG_SET": "tls"}
        with mock.patch.dict(os.environ, env), mock.patch.object(notice_handler, "_notices", None), mock.patch.object(boto3, "DEFAULT_SESSION", None):
            db = boto3.client("dynamodb")
            dynamodb_store.create_table(db, "events")
            for table in ("registry", "requests"):
                rg.DynamoItems.create_table(db, table)
            db.create_table(TableName="sends", BillingMode="PAY_PER_REQUEST", AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}], KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}])
            boto3.client("secretsmanager").create_secret(Name="key", SecretString="k" * 64)
            boto3.client("sesv2").create_email_identity(EmailIdentity="host.example")
            people, items = rg.Registry(rg.DynamoItems(db, "registry"), b"k" * 64), rg.DynamoItems(db, "requests")
            states = notices.ms.MessageStates(items)

            def held(address):
                entity, m, decision = people.entity_of(register(people, address)), idmint.mint_event_id()[0], idmint.mint_event_id()[0]
                states.decided(m, 1, decision, "hold", "r", "h", True)
                states.belongs(m, entity)
                states.notice(entity, decision)
            held(CONTACT)
            self.assertEqual(notice_handler.lambda_handler({})["sent"], 1)
            held("stopped@else.example")
            items_ = people.items
            items_.put((f"IDN#{people.find('stopped@else.example')}", "STOP", {"state": "stopped", "id": "x", "reason": "complaint", "at": "x", "logged": True}))
            self.assertEqual(notice_handler.lambda_handler({}), {"sent": 0, "not-sent": 1, "failed": 0})
            kinds = sorted(i["type"]["S"] for i in db.scan(TableName="events")["Items"] if "type" in i)
            self.assertEqual(kinds, ["EmailSent", "SendWithheld"])
            held("third@else.example")
            with mock.patch.object(notice_handler._notices, "_send", side_effect=OSError), self.assertRaisesRegex(RuntimeError, "not sent"):
                notice_handler.lambda_handler({})                               # the alarm hears of it
            self.assertIsNone(notice_handler._host)                                 # nobody said who the Host is
            with mock.patch.dict(os.environ, {"OWNER_ENTITY_ID": "ent_" + "1" * 26}), mock.patch.object(notice_handler, "_notices", None):
                items.put(("OUT", "MSG#" + idmint.mint_event_id()[0], {"key": "k", "reason": "stop-word", "at": str(notice_handler.time.time_ns() // 1_000_000)}))
                self.assertEqual([notice_handler.lambda_handler({})["host"] for _ in range(2)], ["sent", "quiet"])
                with mock.patch.object(notice_handler._host, "run", side_effect=OSError), self.assertRaisesRegex(RuntimeError, "not sent"):
                    notice_handler.lambda_handler({})
            notice_handler._host = None


if __name__ == "__main__":
    unittest.main()
