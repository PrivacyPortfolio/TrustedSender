"""Tests for classify_step.py. S3 is mocked with moto; the EmailReceived events come from the real intake and the
MessageClassified events go through the REAL TrustedSenderService (validated against the dictionary, authorized as the
system, written to an in-memory store). Messages are really DKIM-signed with a throwaway key and verified against a fake
DNS function, as in test_trust_classifier.py. Needs boto3, moto, dkimpy and cryptography; the tests skip if
one is missing."""
import hashlib
import json
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.dirname(HERE))                                      # the code under test
sys.path.insert(0, os.path.join(HERE, "..", "..", "tests"))                    # signing helpers from the classifier tests

try:
    import boto3
    from moto import mock_aws
    import classify_step as cs
    import idmint
    import message_state
    import registry as reg
    import sns_intake as si
    import stop_words
    import test_sns_intake as tsi
    import test_trust_classifier as ttc
    import trust_classifier as tc
    import trusted_sender_service as tss
    ttc._key()  # needs cryptography
except (ImportError, OSError, FileNotFoundError):  # pragma: no cover
    boto3 = None

BUCKET, PREFIX = (tsi.BUCKET, tsi.PREFIX) if boto3 else (None, None)
ALLOWED, UNKNOWN = "a@example.org", "z@unknown.test"
SECRETS = (ALLOWED, UNKNOWN, "example.org", "unknown.test", "Records", "hello", "person@host.example")


@unittest.skipIf(boto3 is None, "boto3, moto, dkimpy or cryptography is not available")
class StepBase(unittest.TestCase):
    def setUp(self):
        self.mock = mock_aws(); self.mock.start()
        self.s3 = boto3.client("s3", region_name="us-east-1")
        self.s3.create_bucket(Bucket=BUCKET)
        self.s3.put_bucket_versioning(Bucket=BUCKET, VersioningConfiguration={"Status": "Enabled"})
        with open(os.path.join(HERE, "..", "..", "..", "data-dictionary", "dictionary.source.json"), encoding="utf-8") as f:
            self.dictionary = json.load(f)
        self.store, self.lines, self.kept = tss.MemoryStore(), [], {}
        self.entity = idmint.mint_entity_id()
        self.service = tss.TrustedSenderService(self.dictionary, self.store, None)
        self.registry = reg.Registry(reg.MemoryItems(), key=b"k" * 32)
        self.lists = ttc.lists(("allow", "address", ALLOWED), ("block", "domain", "blocked.test"))
        self.own, self.stop = ["host.example"], stop_words.parse("biopsy")
        self.n = 0

    def tearDown(self):
        self.mock.stop()

    def intake(self, hash_objects=True):
        return si.Intake(self.service, self.s3, BUCKET, PREFIX, self.entity, log=lambda line: None, hash_objects=hash_objects)

    def receive(self, raw, hash_objects=True):
        """Store a message and log its EmailReceived the way the intake does. Returns the EmailReceived event id."""
        self.n += 1
        message_id = f"msg{self.n:04d}" + "a" * 24
        self.s3.put_object(Bucket=BUCKET, Key=PREFIX + message_id, Body=raw)
        receipt = self.intake(hash_objects).process_body(tsi.envelope(tsi.notification(message_id=message_id)))
        return receipt["event_id"], message_id

    def step(self, archive=None, lists=None, own=None):
        def keep(sha, body):
            self.kept[sha] = body
        return cs.ClassifyStep(self.service, self.store, self.s3, self.registry, lambda: lists or self.lists,
                               own if own is not None else self.own, self.entity, archive or keep,
                               log=self.lines.append, dnsfunc=ttc.dns, stop_words=lambda: self.stop)

    def classified(self, receipt):
        return self.store.get(receipt["event_id"])


class DecisionTests(StepBase):
    def test_signed_allowed_sender_is_allowed_and_the_event_explains_itself(self):
        eid, _ = self.receive(ttc.signed(f"A <{ALLOWED}>", "example.org"))
        rec = self.classified(self.step().process(eid))
        ev = rec["evidence"]
        self.assertEqual((rec["type"], rec["actor_type"]), ("MessageClassified", "system"))
        self.assertEqual((ev["action"], ev["reasonCode"], ev["emailReceivedEventId"]), ("allow", "allowed", eid))
        self.assertEqual((ev["senderClass"], ev["decidedBy"]), ("UnknownSender", "trust_classifier"))

    def test_the_latest_decision_can_be_found_by_message_even_when_the_lists_change_back(self):
        eid, _ = self.receive(ttc.signed(UNKNOWN, "unknown.test"))
        states, allowing = message_state.MessageStates(reg.MemoryItems()), ttc.lists(("allow", "address", UNKNOWN))
        self.assertEqual(states.now(eid), "undecided")
        logged = []
        for lists, want in ((None, "hold"), (None, "hold"), (allowing, "allow"), (None, "hold"), (None, "hold")):
            step = self.step(lists=lists)
            step._states = states
            logged.append(step.process(eid)["event_id"])
            self.assertEqual((states.now(eid), states.latest(eid)["event_id"]), (want, logged[-1]))
        self.assertEqual((logged[0], logged[3], len(set(logged))), (logged[1], logged[4], 3))        # asked again: the same event; changed back: a new one

    def test_the_decision_keeps_who_sent_it_as_a_hash_and_makes_nobody_known(self):
        states, two = message_state.MessageStates(reg.MemoryItems()), b"From: a@example.org\r\nFrom: b@example.org\r\nSubject: s\r\n\r\nbody\r\n"
        found = []
        for raw in (ttc.signed(f"A <{ALLOWED}>", "example.org"), ttc.msg(ALLOWED.upper()), ttc.signed(UNKNOWN, "unknown.test"), two):
            eid, _ = self.receive(raw)
            step = self.step()
            step._states = states
            step.process(eid)
            found.append(states.latest(eid)["sender"])
        self.assertEqual((found[0], found[3], len(set(found))), (found[1], "", 3))           # one address, one hash, however it is written
        self.assertNotIn("@", "".join(found))
        self.assertEqual(self.registry.items.items, {})                                        # a stranger who writes stays a stranger

    def test_a_closed_address_is_blocked_whatever_the_lists_say_and_the_log_says_why(self):
        states, step = message_state.MessageStates(reg.MemoryItems()), self.step()
        step._states = states
        eid, _ = self.receive(ttc.signed(f"A <{ALLOWED}>", "example.org"))
        before = self.classified(step.process(eid))["evidence"]
        states.close(eid, "the-complaint")
        for message in (eid, self.receive(ttc.signed(f"A <{ALLOWED}>", "example.org"))[0]):          # classified again, and a new one
            ev = self.classified(step.process(message))["evidence"]
            self.assertEqual((ev["action"], ev["reasonCode"]), ("block", "closed-by-complaint"))
        self.assertNotEqual(ev["rulesSha256"], before["rulesSha256"])
        self.assertEqual(json.loads(self.kept[ev["rulesSha256"]])["closedBy"], "the-complaint")
        other, _ = self.receive(ttc.signed(UNKNOWN, "unknown.test"))
        self.assertEqual(self.classified(step.process(other))["evidence"]["reasonCode"], "not-on-allow-list")

    def join(self, address, status="accepted", **how):
        tsid = self.registry.add_trusted_sender(status)
        self.registry.bind(address, tsid, added_by="contact", **{"confirmed": True, **how})
        return tsid

    def outcome(self, raw, step=None):
        ev = self.classified((step or self.step()).process(self.receive(raw)[0]))["evidence"]
        return ev["action"], ev["reasonCode"]

    def test_a_trusted_sender_in_good_standing_is_never_locked_out(self):
        states = message_state.MessageStates(reg.MemoryItems())
        real, forged, blocked = ttc.signed(UNKNOWN, "unknown.test"), ttc.msg(UNKNOWN), ttc.lists(("block", "address", UNKNOWN), ("block", "domain", "unknown.test"))
        def step(lists=None):
            made = self.step(lists=lists)
            made._states = states
            return made
        first, _ = self.receive(real)
        step().process(first)
        states.close(first, "a-complaint")                                                          # closed before they registered
        self.assertEqual(self.outcome(real, step()), ("block", "closed-by-complaint"))
        tsid = self.join(UNKNOWN)
        for lists in (None, blocked):                                                                 # on no list, and on the block list twice
            self.assertEqual(self.outcome(real, step(lists)), ("allow", "good-standing"))
            self.assertEqual(self.outcome(forged, step(lists)), ("hold", "good-standing-unauthenticated"))
        self.registry.set_block(UNKNOWN)
        eid, _ = self.receive(real)
        ev = self.classified(step().process(eid))["evidence"]
        self.assertEqual((ev["action"], "closedBy" in json.loads(self.kept[ev["rulesSha256"]])), ("allow", False))
        self.assertEqual((states.latest(eid)["standing"], states.now(eid)), (True, "allow"))
        self.registry.set_status(tsid, "suspended")                                                   # the one way for the Host to end it
        self.assertEqual(self.outcome(real, step(blocked)), ("block", "closed-by-complaint"))

    def test_only_an_accepted_registration_with_a_confirmed_address_is_good_standing(self):
        raw = ttc.signed(UNKNOWN, "unknown.test")
        for how in ({"status": "pending"}, {"confirmed": False}, {"link_status": "found", "confirmed": False}, {"use": "contact"}):
            self.registry = reg.Registry(reg.MemoryItems(), key=b"k" * 32)
            self.join(UNKNOWN, **how)
            self.assertEqual(self.outcome(raw), ("hold", "not-on-allow-list"), how)
            self.assertEqual(self.outcome(raw, self.step(lists=ttc.lists(("block", "address", UNKNOWN)))), ("block", "blocked"), how)

    def test_a_message_is_judged_anew_when_its_sender_comes_into_good_standing(self):
        eid, _ = self.receive(ttc.signed(UNKNOWN, "unknown.test"))
        before = self.classified(self.step().process(eid))["evidence"]
        self.join(UNKNOWN)
        after = self.classified(self.step().process(eid))["evidence"]
        self.assertEqual((before["action"], after["action"]), ("hold", "allow"))
        self.assertTrue(json.loads(self.kept[after["rulesSha256"]])["goodStanding"])

    def test_unknown_sender_is_held(self):
        eid, _ = self.receive(ttc.signed(UNKNOWN, "unknown.test"))
        ev = self.classified(self.step().process(eid))["evidence"]
        self.assertEqual((ev["action"], ev["reasonCode"]), ("hold", "not-on-allow-list"))

    def test_blocked_domain_is_blocked_without_authentication(self):
        eid, _ = self.receive(ttc.msg("x@blocked.test"))
        ev = self.classified(self.step().process(eid))["evidence"]
        self.assertEqual((ev["action"], ev["reasonCode"]), ("block", "blocked"))

    def test_two_from_headers_are_held_and_the_sender_is_unknown(self):
        raw = b"From: a@example.org\r\nFrom: b@example.org\r\nTo: x@host.example\r\nSubject: s\r\n\r\nbody\r\n"
        eid, _ = self.receive(raw)
        ev = self.classified(self.step().process(eid))["evidence"]
        self.assertEqual((ev["action"], ev["reasonCode"], ev["senderClass"]), ("hold", "no-usable-from", "UnknownSender"))

    def test_the_registry_class_is_recorded_but_the_lists_decide(self):
        self.registry.set_block(UNKNOWN)
        eid, _ = self.receive(ttc.signed(UNKNOWN, "unknown.test"))
        ev = self.classified(self.step().process(eid))["evidence"]
        self.assertEqual(ev["senderClass"], "UnTrustedSender")
        self.assertEqual(ev["action"], "hold")  # not on the lists: the registry does not feed them yet (BACKLOG 19)


class OwnerOnlyTests(StepBase):
    """What no list and no good standing gets past: the virus check, a message that cannot be read, and the stop words."""

    def judged(self, body="hello", sender=ALLOWED, raw=None, verdict="PASS"):
        """-> (action, reason, ownerOnly), the state, whether an agent may read it now, and after a release"""
        states = message_state.MessageStates(reg.MemoryItems())
        eid, _ = self.receive(raw or ttc.signed(sender, sender.rpartition("@")[2], subject="s", body=body))
        evidence = self.store._events[eid]["evidence"]
        evidence.pop("virusVerdict")
        if verdict:
            evidence["virusVerdict"] = verdict
        step = self.step()
        step._states = states
        ev = self.classified(step.process(eid))["evidence"]
        self.states, self.eid = states, eid
        now = states.for_agents(eid)
        states.released(eid, "x")
        return (ev["action"], ev["reasonCode"], ev.get("ownerOnly")), now, states.for_agents(eid)

    def test_a_stop_word_makes_it_the_owners_only_also_after_a_release(self):
        self.assertEqual(self.judged(), (("allow", "allowed", None), True, True))
        self.assertEqual(self.judged("the biopsy"), (("restrict", "allowed", True), False, False))
        self.assertEqual(self.judged(sender=UNKNOWN), (("hold", "not-on-allow-list", None), False, True))
        self.assertEqual(self.judged("the biopsy", sender=UNKNOWN), (("hold", "not-on-allow-list", True), False, False))
        self.assertEqual(self.states.now(self.eid), "released")

    def test_a_sender_in_good_standing_is_searched_too_and_never_blocked(self):
        tsid = self.registry.add_trusted_sender("accepted")
        self.registry.bind(UNKNOWN, tsid, added_by="contact", confirmed=True)
        sealed = ttc.signed(UNKNOWN, "unknown.test").replace(b"\r\n\r\n", b"\r\nContent-Type: application/pkcs7-mime\r\n\r\n", 1)
        for kw, want in (({"body": "the biopsy"}, ("restrict", "good-standing", True)), ({"verdict": "FAIL"}, ("hold", "virus-check", None)),
                         ({"raw": sealed}, ("hold", "unreadable", True))):
            self.assertEqual(self.judged(sender=UNKNOWN, **kw)[0], want)

    def test_no_list_means_nothing_is_for_agents(self):
        self.stop = None
        self.assertEqual(self.judged(), (("restrict", "allowed", True), False, False))
        self.assertEqual(self.judged(sender=UNKNOWN), (("hold", "not-on-allow-list", True), False, False))

    def test_a_list_that_cannot_be_fetched_decides_nothing(self):
        eid, _ = self.receive(ttc.signed(ALLOWED, "example.org"))
        step = self.step()
        def down():
            raise RuntimeError("down")
        step._stop_words = down
        with self.assertRaises(RuntimeError):
            step.process(eid)
        self.assertEqual([r for r in self.store._events.values() if r["type"] == "MessageClassified"], [])

    def test_only_a_virus_check_that_passed_lets_anything_in(self):
        for verdict, reason in (("FAIL", "virus-check"), ("PROCESSING_FAILED", "virus-check-unfinished"), ("GRAY", "virus-check-unfinished"), (None, "virus-check-unfinished")):
            self.assertEqual(self.judged(verdict=verdict)[0], ("hold", reason, None), verdict)
            self.assertTrue(self.states.looks(self.eid))
        self.assertEqual(self.judged(raw=ttc.msg("x@blocked.test"), verdict="FAIL")[0][:2], ("block", "blocked"))

    def test_what_cannot_be_read_is_held_for_the_owner(self):
        for name, head in (("encrypted", b"Content-Type: multipart/encrypted; boundary=b"), ("damaged", b"Content-Type: multipart/mixed"), ("odd", b"Content-Transfer-Encoding: x-odd")):
            raw = b"From: " + ALLOWED.encode() + b"\r\n" + head + b"\r\n\r\nhello\r\n"
            self.assertEqual(self.judged(raw=raw), (("hold", "unreadable", True), False, False), name)

    def test_the_rules_name_the_list_and_never_its_words(self):
        eid, _ = self.receive(ttc.signed(ALLOWED, "example.org", body="the biopsy"))
        found = []
        for words in ("biopsy", "biopsy\nzebra", None):
            self.stop = words and stop_words.parse(words)
            found.append(self.classified(self.step().process(eid))["evidence"]["rulesSha256"])
        self.assertEqual(len(set(found)), 3)                                         # another list, another decision
        kept = b"".join(self.kept.values()).decode() + json.dumps(self.lines) + json.dumps(list(self.store._events.values()))
        for word in ("biopsy", "zebra"):
            self.assertNotIn(word, kept)

    def test_nobody_is_told_of_a_message_that_they_can_say_nothing_about(self):
        tsid = self.registry.add_trusted_sender("accepted")
        self.registry.bind(UNKNOWN, tsid, added_by="contact", confirmed=True)
        for kw, told, host in (({"raw": ttc.msg(UNKNOWN)}, 1, 0), ({"raw": ttc.msg(UNKNOWN), "verdict": "FAIL"}, 0, 0), ({"raw": ttc.msg(UNKNOWN), "verdict": "GRAY"}, 0, 1),
                               ({"raw": ttc.msg("stranger@odd.test"), "verdict": "GRAY"}, 0, 0)):
            self.judged(**kw)
            self.assertEqual((len(self.states._items.query("NOTICE", "ent_")), len(self.states.to_look_at())), (told, host), kw)


class WhoseMailTests(StepBase):
    """Only the one TrustedSender who confirmed the address sees what became of its mail, forged or not."""

    def listed(self, *links, raw=None, block=False):
        """links: (status of the registration, link status, use) for each TrustedSender that has the address. -> who has the message in their list"""
        self.registry = reg.Registry(reg.MemoryItems(), key=b"k" * 32)
        states = message_state.MessageStates(reg.MemoryItems())
        people = []
        for registration, link, use in links:
            people.append(self.registry.add_trusted_sender(registration))
            self.registry.bind(UNKNOWN, people[-1], added_by="contact", link_status=link, use=use)
        if block:
            self.registry.set_block(UNKNOWN)
        eid, _ = self.receive(raw or ttc.signed(UNKNOWN, "unknown.test"))
        step = self.step()
        step._states = states
        step.process(eid), step.process(eid)
        got = [states.mail_of(self.registry.entity_of(p), None, 9) for p in people]
        held = self.classified(step.process(eid))["evidence"]["action"] == "hold"
        self.assertEqual([r["sk"] for r in states._items.query("NOTICE", "ent_")], [self.registry.entity_of(p) for p, g in zip(people, got) if g and held])
        self.assertTrue(all(g in ([], [eid]) for g in got))
        return [bool(g) for g in got]

    def test_whose_it_is(self):
        mine = ("accepted", "confirmed", "sent-from")
        forged = b"From: " + UNKNOWN.encode() + b"\r\nSubject: x\r\n\r\nhello\r\n"
        for name, links, kw, want in (("confirmed", [mine], {}, [True]), ("forged in their name", [mine], {"raw": forged}, [True]), ("the Host's block does not count", [mine], {"block": True}, [True]),
                                      ("only claimed", [("accepted", "declared", "sent-from")], {}, [False]), ("found by the System", [("accepted", "found", "sent-from")], {}, [False]),
                                      ("shared by two", [mine, mine], {}, [False, False]), ("confirmed by one and claimed by another", [mine, ("accepted", "declared", "sent-from")], {}, [False, False]),
                                      ("a guess about somebody else hides nothing", [mine, ("accepted", "found", "sent-from")], {}, [True, False]),
                                      ("not accepted yet", [("pending", "confirmed", "sent-from")], {}, [False]), ("suspended", [("suspended", "confirmed", "sent-from")], {}, [False]),
                                      ("not an address they send from", [("accepted", "confirmed", "reply-to")], {}, [False])):
            self.assertEqual(self.listed(*links, **kw), want, name)


class ExplainabilityTests(StepBase):
    def test_the_rules_are_stored_under_the_hash_the_event_names(self):
        eid, _ = self.receive(ttc.signed(ALLOWED, "example.org"))
        sha = self.classified(self.step().process(eid))["evidence"]["rulesSha256"]
        self.assertIn(sha, self.kept)
        self.assertEqual(hashlib.sha256(self.kept[sha]).hexdigest(), sha)
        document = json.loads(self.kept[sha])
        self.assertEqual(document["lists"], self.lists.rows())
        self.assertEqual(document["ownDomains"], ["host.example"])

    def test_the_own_domains_change_the_hash(self):
        a, _ = cs.rules_document(self.lists, ["host.example"])
        b, _ = cs.rules_document(self.lists, ["host.example", "example.com"])
        c, _ = cs.rules_document(self.lists, ["host.example", "host.example"])
        self.assertNotEqual(a, b)
        self.assertEqual(a, c)  # spelling and repeats do not matter

    def test_an_event_is_never_logged_when_its_rules_could_not_be_stored(self):
        eid, _ = self.receive(ttc.signed(ALLOWED, "example.org"))
        def broken(sha, body):
            raise RuntimeError("bucket unavailable")
        with self.assertRaises(RuntimeError):
            self.step(archive=broken).process(eid)
        self.assertEqual([r for r in self.store._events.values() if r["type"] == "MessageClassified"], [])

    def test_nothing_private_reaches_the_event_or_the_log(self):
        eid, _ = self.receive(ttc.signed(f"A <{ALLOWED}>", "example.org", subject="Records", body="hello"))
        step = self.step()
        rec = self.classified(step.process(eid))
        text = json.dumps(rec) + json.dumps(self.lines)
        for secret in SECRETS:
            self.assertNotIn(secret, text, secret)


class RepeatTests(StepBase):
    def test_the_same_rules_give_the_same_event(self):
        eid, _ = self.receive(ttc.signed(ALLOWED, "example.org"))
        step = self.step()
        first, second = step.process(eid), step.process(eid)
        self.assertEqual((first["status"], second["status"]), ("logged", "duplicate"))
        self.assertEqual(first["event_id"], second["event_id"])

    def test_changed_lists_log_a_new_event_and_leave_the_old_one_alone(self):
        eid, _ = self.receive(ttc.signed(UNKNOWN, "unknown.test"))
        first = self.step().process(eid)
        wider = ttc.lists(("allow", "address", UNKNOWN))
        second = self.step(lists=wider).process(eid)
        self.assertEqual(second["status"], "logged")
        old, new = self.classified(first), self.classified(second)
        self.assertEqual((old["evidence"]["action"], new["evidence"]["action"]), ("hold", "allow"))
        self.assertNotEqual(old["evidence"]["rulesSha256"], new["evidence"]["rulesSha256"])
        self.assertEqual(self.store.get(first["event_id"]), old)


class IntegrityTests(StepBase):
    def test_a_message_replaced_after_it_arrived_is_not_classified(self):
        eid, message_id = self.receive(ttc.signed(ALLOWED, "example.org"))
        rec = self.store._events[eid]
        rec["evidence"] = {k: v for k, v in rec["evidence"].items() if k != "s3VersionId"}  # a store that was not versioned
        self.s3.put_object(Bucket=BUCKET, Key=PREFIX + message_id, Body=ttc.signed(UNKNOWN, "unknown.test"))
        with self.assertRaises(cs.MessageChanged):
            self.step().process(eid)
        self.assertEqual([r for r in self.store._events.values() if r["type"] == "MessageClassified"], [])

    def test_the_version_that_arrived_is_the_one_that_is_read(self):
        eid, message_id = self.receive(ttc.signed(ALLOWED, "example.org"))
        self.s3.put_object(Bucket=BUCKET, Key=PREFIX + message_id, Body=b"From: x@evil.test\r\n\r\nreplaced\r\n")
        ev = self.classified(self.step().process(eid))["evidence"]
        self.assertEqual(ev["action"], "allow")

    def test_a_message_with_no_recorded_hash_is_not_classified(self):
        eid, _ = self.receive(ttc.signed(ALLOWED, "example.org"), hash_objects=False)
        with self.assertRaises(cs.MessageChanged):
            self.step().process(eid)

    def test_a_missing_object_is_unavailable_and_logs_nothing(self):
        eid, message_id = self.receive(ttc.signed(ALLOWED, "example.org"))
        self.s3.delete_object(Bucket=BUCKET, Key=PREFIX + message_id, VersionId=self.store._events[eid]["evidence"]["s3VersionId"])
        with self.assertRaises(cs.MessageUnavailable):
            self.step().process(eid)
        self.assertEqual([r for r in self.store._events.values() if r["type"] == "MessageClassified"], [])

    def test_an_event_whose_pointer_is_missing_is_unavailable(self):
        n = tsi.notification(message_id="nothing" + "b" * 25)
        receipt = self.intake().process_body(tsi.envelope(n))  # no object was stored: the intake records pointerStatus missing
        with self.assertRaises(cs.MessageUnavailable):
            self.step().process(receipt["event_id"])

    def test_only_an_email_received_event_can_be_classified(self):
        eid, _ = self.receive(ttc.signed(ALLOWED, "example.org"))
        classified_id = self.step().process(eid)["event_id"]
        for bad in ("no-such-id", classified_id, None):
            with self.subTest(bad), self.assertRaises(cs.NotReceived):
                self.step().process(bad)

    def test_a_failure_is_logged_without_the_message(self):
        eid, _ = self.receive(ttc.signed(ALLOWED, "example.org"), hash_objects=False)
        with self.assertRaises(cs.MessageChanged):
            self.step().process(eid)
        errors = [l for l in self.lines if l.get("level") == "error"]
        self.assertEqual([(e["msg"], e["error"]) for e in errors], [("classify_failed", "MessageChanged")])
        for secret in SECRETS:
            self.assertNotIn(secret, json.dumps(errors))


if __name__ == "__main__":
    unittest.main()
