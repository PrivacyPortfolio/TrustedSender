"""An agent gets a message only if nobody who has a say in it said no, and said nothing counts as no."""
import base64
import hashlib
import io
import json
import os
import sys
import unittest
from email.message import EmailMessage

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
import classify_step
import idmint
import limits
import message_reader
import message_state
import preferences
import registry as rg
import stop_words
import trusted_sender_service as tss

ANN, SHARED = "ann@supplier.example", "news@shared.example"


class Bucket:
    def __init__(self):
        self.objects, self.reads = {}, 0

    def get_object(self, Bucket, Key):
        self.reads += 1
        return {"Body": io.BytesIO(self.objects[Key]), "ContentLength": len(self.objects[Key])}


class Reading(unittest.TestCase):
    def setUp(self):
        with open(os.path.join(HERE, "..", "..", "..", "data-dictionary", "dictionary.source.json"), encoding="utf-8") as f:
            dictionary = json.load(f)
        self.owner, self.person, self.agent, self.system = (idmint.mint_entity_id() for _ in range(4))
        roles, self.log, self.bucket = tss.MemoryRepresentations(), tss.MemoryStore(), Bucket()
        roles.add(self.person, self.owner, "owner", 0)
        roles.add(self.agent, self.owner, "manager", 0)
        self.service = tss.TrustedSenderService(dictionary, self.log, None, roles)
        self.registry, items = rg.Registry(rg.MemoryItems(), b"test-key"), rg.MemoryItems()
        self.states = message_state.MessageStates(items)
        self.prefs = preferences.Preferences(self.service, items, dictionary, self.owner, self.registry)
        self.limits = limits.Limits(self.service, items, self.owner, self.system)
        self.reader = message_reader.MessageReader(self.service, self.log, self.bucket, self.registry, self.states, self.prefs, self.limits,
                                                   self.owner, self.system, stop_words=lambda: self.stop)
        self.ann, self.stop = self.join(ANN), stop_words.parse("biopsy")
        self.request = idmint.mint_event_id()[0]

    def join(self, address, status="accepted"):
        tsid = self.registry.add_trusted_sender(status)
        self.registry.bind(address, tsid, added_by="contact")
        return self.registry.entity_of(tsid)

    def say(self, entity, value="yes"):
        who = self.person if entity == self.owner else entity
        self.prefs.set(tss.Principal(who, "human"), entity, "agents-read-body", value)

    def arrives(self, sender=ANN, action="allow", acted_for=None, headers=None, raw=None):
        raw = raw or (headers or f"From: {sender}\r\n").encode() + b"To: me@host.example\r\nSubject: s\r\n\r\nhello\r\n"
        key = hashlib.sha256(raw + idmint.mint_event_id()[0].encode()).hexdigest()
        self.bucket.objects[key] = raw
        received = self.service.process_event({
            "type": "EmailReceived", "idempotency_key": key, "actor_type": "system", "actor": self.system, "acted_for": acted_for or self.system,
            "evidence": {"s3Bucket": "b", "s3Key": key, "sha256": hashlib.sha256(raw).hexdigest(), "pointerStatus": "ok"}},
            principal=tss.Principal(self.system, "system"))["event_id"]
        if action:
            self.states.decided(received, 1, idmint.mint_event_id()[0], action, "r")
        return received

    def read(self, received, who=None, kind="agent"):
        try:
            return self.reader.read(tss.Principal(who or self.agent, kind), received)
        except message_reader.NotForYou as e:
            return e.code

    def words(self, received):
        """The text, or the reason why not, which has no hello in it."""
        got = self.read(received)
        return got["text"] if isinstance(got, dict) else got

    def accesses(self):
        return [e for e in self.log._events.values() if e["type"] == "RecordAccessed"]

    def test_both_have_to_say_yes_first(self):
        m = self.arrives()
        self.assertEqual(self.read(m), "owner_said_no")
        self.say(self.owner)
        self.assertEqual(self.read(m), "sender_said_no")
        self.say(self.ann)
        self.assertIn("hello", self.words(m))
        self.say(self.owner, "no")
        self.assertEqual(self.read(m), "owner_said_no")

    def test_a_limit_wins_over_a_yes_until_it_is_lifted(self):
        self.say(self.owner), self.say(self.ann)
        m = self.arrives()
        self.limits.run({"sensitiveInformation": True}, self.request, self.ann)
        self.assertEqual(self.read(m), "sender_limited_it")
        self.assertEqual(self.accesses(), [])
        self.limits.lift(self.request, self.ann)
        self.assertIn("hello", self.words(m))

    def test_other_limits_do_not_close_it(self):
        self.say(self.owner), self.say(self.ann)
        self.limits.run({"channels": ["email"], "allIntermediaries": True}, self.request, self.ann)
        self.assertIn("hello", self.words(self.arrives()))

    def test_leaving_opens_nothing_and_coming_back_starts_anew(self):
        self.say(self.owner), self.say(self.ann)
        self.limits.run({"sensitiveInformation": True}, self.request, self.ann)
        m = self.arrives()
        self.registry.set_status(self.registry.registration_of(self.ann), "revoked")
        self.assertEqual(self.read(m), "sender_limited_it")
        again = self.join(ANN)
        self.assertEqual(self.read(m), "sender_said_no")
        self.say(again)
        self.assertIn("hello", self.words(m))

    def test_an_address_that_several_share(self):
        first, second = self.join(SHARED), self.join(SHARED)
        self.say(self.owner), self.say(first)
        m = self.arrives(SHARED)
        self.assertEqual(self.read(m), "sender_said_no")
        self.say(second)
        self.assertIn("hello", self.words(m))
        self.limits.run({"sensitiveInformation": True}, self.request, second)
        self.assertEqual(self.read(m), "sender_limited_it")

    def test_an_address_that_was_only_found_counts(self):
        self.registry.add_found("found@supplier.example", self.registry.registration_of(self.ann))
        self.say(self.owner)
        self.assertEqual(self.read(self.arrives("found@supplier.example")), "sender_said_no")

    def test_somebody_not_registered_is_the_owners_choice(self):
        m = self.arrives("sam@elsewhere.example")
        self.assertEqual(self.read(m), "owner_said_no")
        self.say(self.owner)
        self.assertIn("hello", self.words(m))

    def test_an_address_limited_on_the_public_form(self):
        self.say(self.owner), self.say(self.ann)
        for sender in (ANN, "sam@elsewhere.example"):
            m, address = self.arrives(sender), self.registry.resolve_or_create(sender)
            self.assertIn("hello", self.words(m))
            self.limits.run({"sensitiveInformation": True}, self.request, address)
            self.assertEqual(self.read(m), "sender_limited_it", "a message that was there already, too")
        self.assertIn("hello", self.words(self.arrives("lee@elsewhere.example")))

    def test_only_what_was_let_through(self):
        self.say(self.owner), self.say(self.ann)
        for action in ("hold", "block", "restrict", "something-new", None):
            self.assertEqual(self.read(self.arrives(action=action)), "not_for_agents", action)

    def test_only_the_owners_agents_and_only_messages_sent_here(self):
        self.say(self.owner), self.say(self.ann)
        m = self.arrives()
        self.assertEqual(self.read(m, idmint.mint_entity_id()), "forbidden")
        self.assertEqual(self.read(m, self.ann), "forbidden")
        self.assertEqual(self.read(m, self.person, "human"), "forbidden", "a person has a mailbox")
        elsewhere = self.arrives(acted_for=self.system)
        self.reader._system = idmint.mint_entity_id()
        self.assertEqual(self.read(elsewhere), "unknown_message")
        self.assertEqual(self.read(self.request), "unknown_message")

    def test_a_sender_that_cannot_be_told(self):
        self.say(self.owner), self.say(self.ann)
        for headers in (f"From: {ANN}, sam@elsewhere.example\r\n", f"From: {ANN}\r\nFrom: sam@elsewhere.example\r\n", "X: y\r\n"):
            self.assertEqual(self.read(self.arrives(headers=headers)), "sender_unclear", headers)

    def test_it_is_logged_and_nothing_is_handed_over_if_it_cannot_be(self):
        self.say(self.owner), self.say(self.ann)
        m, real = self.arrives(), self.service.process_event
        self.service.process_event = lambda *a, **k: (_ for _ in ()).throw(RuntimeError("down"))
        with self.assertRaises(RuntimeError):
            self.read(m)
        self.service.process_event = real
        self.read(m), self.read(m)
        [e] = self.accesses()
        self.assertEqual((e["subject"], e["acted_for"], e["evidence"]), (self.agent, self.owner, {
            "recordKind": "message", "recordEventId": m, "access": "body", "readerType": "agent", "readerSide": "host"}))

    def test_an_agent_gets_the_words_and_no_attachment(self):
        self.say(self.owner), self.say(self.ann)
        m = EmailMessage()
        m["From"], m["Subject"] = ANN, "s"
        m.set_content("hello")
        m.add_attachment(b"secret inside", maintype="application", subtype="pdf", filename="results.pdf")
        got = self.read(self.arrives(raw=m.as_bytes()))
        self.assertEqual(set(got), {"from", "subject", "date", "text", "attachments"})
        self.assertEqual((got["text"], [(a["name"], a["type"]) for a in got["attachments"]]), ("hello", [("results.pdf", "application/pdf")]))
        for secret in ("secret inside", base64.b64encode(b"secret inside").decode()):
            self.assertNotIn(secret, json.dumps(got))

    def test_a_stop_word_closes_it_and_the_agent_is_not_told_why(self):
        self.say(self.owner), self.say(self.ann)
        m = self.arrives()
        self.assertIn("hello", self.words(m))
        logged = len(self.accesses())
        for stop in (stop_words.parse("Hello"), None):                              # a word that was added later, and a list that is not there
            self.stop = stop
            self.assertEqual(self.read(m), "not_for_agents")
        self.assertEqual(len(self.accesses()), logged)
        self.stop = stop_words.parse("biopsy")
        named = EmailMessage()
        named["From"] = ANN
        named.set_content("see the file")
        named.add_attachment(b"x", maintype="application", subtype="pdf", filename="Biopsy.pdf")
        self.assertEqual(self.read(self.arrives(raw=named.as_bytes())), "not_for_agents")

    def test_one_that_cannot_be_read_in_full_is_not_for_agents(self):
        self.say(self.owner), self.say(self.ann)
        for body in ("Content-Type: application/pkcs7-mime; name=smime.p7m\r\n\r\nAAAA", "Content-Type: text/plain; charset=nonsense\r\n\r\nJos\xe9 hello",
                     "Content-Type: multipart/mixed\r\n\r\nhello"):
            self.assertEqual(self.read(self.arrives(raw=f"From: {ANN}\r\n{body}\r\n".encode("latin-1"))), "not_for_agents", body)
        self.assertEqual(self.accesses(), [])

    def test_a_changed_message_is_not_handed_over(self):
        self.say(self.owner), self.say(self.ann)
        m = self.arrives()
        key = self.log.get(m)["evidence"]["s3Key"]
        self.bucket.objects[key] += b"x"
        with self.assertRaises(classify_step.MessageChanged):
            self.read(m)


if __name__ == "__main__":
    unittest.main()
