"""One door out: nothing the System sends goes to an address that was not checked, and nobody can forget to check."""
import ast
import io
import json
import os
import subprocess
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(1, os.path.join(HERE, "..", "..", "EmailAnalysis", "intake"))
import idmint
import limits
import message_state
import held_mail
import registry as rg
import stop_words
import stops
import transport_adapter as ta
import trusted_sender_service as tss

try:
    import boto3
    from moto import mock_aws
except ImportError:  # pragma: no cover
    boto3 = None

ROOT = os.path.realpath(os.path.join(HERE, "..", "..", ".."))
BAD, GOOD, FRIEND = "bad@odd.example", "ann@supplier.example", "bob@other.example"


class Ses:
    def __init__(self):
        self.sent = []

    def send_email(self, **message):
        self.sent.append(message)
        return {"MessageId": f"made-up-{len(self.sent)}"}


class Bucket:
    """S3 with versions, as far as held_mail.py uses it."""

    def __init__(self):
        self.kept, self.asked = {}, []

    def put_object(self, Bucket, Key, Body, **how):
        self.asked.append(how)
        version = f"v{len(self.asked)}"
        self.kept[(Key, version)] = Body
        return {"VersionId": version}

    def get_object(self, Bucket, Key, VersionId):
        return {"Body": io.BytesIO(self.kept[(Key, VersionId)])}

    def delete_object(self, Bucket, Key, VersionId):
        self.kept.pop((Key, VersionId), None)


class Door(unittest.TestCase):
    def items(self):
        return rg.MemoryItems()

    def setUp(self):
        with open(os.path.join(HERE, "..", "..", "data-dictionary", "dictionary.source.json"), encoding="utf-8") as f:
            self.log = tss.MemoryStore()
            self.service = tss.TrustedSenderService(json.load(f), self.log, None)
        self.system, self.ses = idmint.mint_entity_id(), Ses()
        self.people, items = rg.Registry(self.items(), b"test-key"), self.items()
        self.states = message_state.MessageStates(items)
        self.limits = limits.Limits(self.service, items, idmint.mint_entity_id(), self.system)
        self.list, self.bucket, self.ms = stop_words.parse("biopsy"), Bucket(), 1_000_000
        self.held = held_mail.HeldMail(items, self.bucket, "kept", clock_ms=lambda: self.ms)
        self.check = stops.Stops(self.people, self.service, self.system, self.limits, self.states, lambda: self.list, self.held, self, lambda entity, kind: self.agreed.get((entity, kind)))
        self.agreed, self.chosen = {}, {}
        self.adapter = ta.SesAdapter("us-east-1", "tls", ta.InMemoryStore(), client=self.ses, capture_bcc="copy@host.example")

    def request(self, *to, **more):
        message = idmint.mint_event_id()[0]
        return ta.SendRequest(task_id="t", message_id=message, idempotency_key=message, sender="me@host.example", to=list(to), **{"subject": "s", "text": "t", **more})

    def value(self, entity, name):
        """What preferences.Preferences would say."""
        return self.chosen.get((entity, name), "no")

    def holder(self, address, says="yes", kind="baa"):
        """A TrustedSender with an agreement in force."""
        entity = self.people.entity_of(self.join(address))
        self.agreed[(entity, kind)], self.chosen[(entity, "phi-to-baa-holders")] = "the-agreement", says
        return entity

    def close(self, address):
        self.states.decided("m", 1, "e", "allow", "r", self.people.sender_key(address))
        self.complaint = idmint.mint_event_id()[0]
        self.states.close("m", self.complaint)

    def goes_to(self, *to, cc=(), bcc=(), **how):
        request = self.check.allowed(self.request(*to, cc=list(cc), bcc=list(bcc)), **how)
        if request is None:
            return []
        self.adapter.send(request)
        said = self.ses.sent[-1]["Destination"]
        return [a for k in ("ToAddresses", "CcAddresses", "BccAddresses") for a in said.get(k, []) if a != "copy@host.example"]

    def join(self, address):
        tsid = self.people.add_trusted_sender("accepted")
        self.people.bind(address, tsid, added_by="contact", confirmed=True)
        return tsid

    # ---------------------------------------------------------------- closed
    def test_nothing_of_any_kind_goes_to_a_closed_address(self):
        self.close(BAD)
        self.people.bind(BAD, self.people.add_trusted_sender("accepted"), added_by="contact")            # registered, and never confirmed
        for how in ({}, {"program": True}, {"asked": True}):
            for written in (BAD, "Someone <Bad@Odd.example>"):
                self.assertEqual(self.goes_to(written, **how), [], how)
        self.assertEqual(self.ses.sent, [])
        e = [e for e in self.log._events.values() if e["type"] == "SendWithheld"][-1]
        self.assertEqual((e["evidence"]["reason"], e["evidence"]["causeEventId"], e["to_identifier"]), ("closed", self.complaint, self.people.find(BAD)))

    def test_the_others_still_get_it_wherever_the_closed_one_stands(self):
        self.close(BAD)
        self.assertEqual(self.goes_to(FRIEND, BAD), [FRIEND])
        self.assertEqual(self.goes_to(FRIEND, cc=[BAD]), [FRIEND])
        self.assertEqual(self.goes_to(FRIEND, bcc=[BAD]), [FRIEND])

    def test_a_trusted_sender_in_good_standing_still_gets_the_hosts_mail(self):
        self.close(GOOD)
        self.assertEqual(self.goes_to(GOOD), [])
        tsid = self.join(GOOD)
        self.assertEqual(self.goes_to(GOOD), [GOOD])
        self.people.set_status(tsid, "suspended")
        self.assertEqual(self.goes_to(GOOD), [])

    # ---------------------------------------------------------------- the other two, and what is asked for
    def test_a_stop_and_a_limit_count_and_a_link_somebody_asked_for_still_goes(self):
        tsid = self.join(GOOD)
        self.check.stop(self.people.resolve_or_create(FRIEND), idmint.mint_event_id()[0])
        self.assertEqual((self.goes_to(FRIEND), self.goes_to(FRIEND, asked=True)), ([], [FRIEND]))
        self.people.items.put(("SUB#k", "-", {"trusted_sender_id": tsid, "payload": json.dumps({"contactEmail": GOOD})}), (f"TS#{tsid}", "SUB", {"key": "k"}))
        self.limits.run({"channels": ["email"]}, idmint.mint_event_id()[0], self.people.entity_of(tsid))
        self.assertEqual((self.goes_to(GOOD), self.goes_to(GOOD, asked=True)), ([], [GOOD]))

    # ---------------------------------------------------------------- the words
    def withheld(self):
        return [e for e in self.log._events.values() if e["type"] == "SendWithheld"]

    def deliver(self):
        def send(request, how, event_id):
            cleared = self.check.allowed(request, program=how["program"], asked=how["asked"], template=how["template"], filled=how["filled"], released=event_id)
            if cleared:
                self.adapter.send(cleared)
        return self.held.deliver(ta.SendRequest, send)

    def let_go(self, event_id):
        return self.held.end(event_id, held_mail.RELEASED, "x")

    def test_a_stop_word_holds_the_whole_message_wherever_it_stands(self):
        for more in ({"text": "your Biopsy"}, {"subject": "biopsy"}, {"text": None, "html": "<p>bi<b>opsy</b></p>"}, {"text": "x", "html": "<p>biopsy</p>"}, {"sender": "Biopsy desk <me@host.example>"}):
            request = self.request(FRIEND, cc=[GOOD], **{k: v for k, v in more.items() if k != "sender"})
            request = stops.replace(request, sender=more.get("sender", request.sender))
            for how in ({}, {"program": False, "asked": True}):
                self.assertIsNone(self.check.allowed(request, **how), more)
        self.assertEqual((self.ses.sent, len(self.withheld()), len(self.held.waiting()), len(self.bucket.kept)), ([], 5, 5, 5))        # asked twice, kept and logged once
        e = self.withheld()[0]
        self.assertEqual((e["evidence"]["reason"], e.get("to_identifier")), ("stop-word", None))
        self.assertNotIn("iopsy", json.dumps(list(self.log._events.values())).lower())
        self.assertTrue(all(how["ServerSideEncryption"] for how in self.bucket.asked))

    def test_without_a_list_what_somebody_wrote_waits_and_a_template_goes(self):
        self.list = None
        self.assertEqual(self.goes_to(FRIEND), [])
        self.assertEqual(self.goes_to(FRIEND, template={"templateId": "t"}, filled=[]), [FRIEND])

    def test_the_wording_of_a_template_is_not_searched_and_what_is_filled_in_is(self):
        self.list = stop_words.parse("clinic\ns")                                               # the message itself has an s for its subject
        self.assertEqual(self.goes_to(FRIEND, template={"templateId": "t"}, filled=[]), [FRIEND])
        self.assertEqual(self.goes_to(FRIEND, template={"templateId": "t"}, filled=["see you at the clinic"]), [])
        self.assertEqual(self.goes_to(FRIEND, template={"templateId": "t"}), [], "nobody said what was filled in, so all of it is searched")

    def test_one_that_is_let_go_is_sent_once(self):
        self.goes_to(FRIEND)
        self.check.allowed(self.request(FRIEND, text="biopsy"))
        [event_id] = [m["event_id"] for m in self.held.waiting()]
        self.assertEqual(self.deliver(), {"sent": 0, "failed": 0})
        self.assertEqual(self.let_go(event_id), "released")
        self.assertEqual([self.deliver(), self.deliver()], [{"sent": 1, "failed": 0}, {"sent": 0, "failed": 0}])
        self.assertEqual((len(self.ses.sent), self.ses.sent[-1]["Content"]["Simple"]["Body"]["Text"]["Data"]), (2, "biopsy"))
        self.assertEqual(self.bucket.kept, {})

    def test_what_happened_to_the_address_since_still_counts(self):
        self.check.allowed(self.request(BAD, FRIEND, text="biopsy"))
        [m] = self.held.waiting()
        self.let_go(m["event_id"])
        self.close(BAD)
        self.deliver()
        self.assertEqual(self.ses.sent[-1]["Destination"]["ToAddresses"], [FRIEND])

    def test_being_let_go_counts_for_that_message_and_no_other(self):
        first = self.request(FRIEND, text="biopsy")
        self.check.allowed(first)
        [m] = self.held.waiting()
        self.assertIsNone(self.check.allowed(first, released=m["event_id"]), "nobody has let it go yet")
        self.let_go(m["event_id"])
        self.assertTrue(self.check.allowed(first, released=m["event_id"]))
        for other in (self.request(FRIEND, text="biopsy"), stops.replace(first, text="another biopsy"), stops.replace(first, to=[FRIEND, GOOD]), stops.replace(first, bcc=[GOOD])):
            self.assertIsNone(self.check.allowed(other, released=m["event_id"]))
        self.assertIsNone(self.check.allowed(self.request(FRIEND, text="biopsy"), released="no-such-event"))

    def test_dropped_or_too_old_is_never_sent_and_the_first_decision_stands(self):
        for n in range(3):
            self.check.allowed(self.request(FRIEND, text=f"biopsy {n}"))
        a, b, c = (m["event_id"] for m in self.held.waiting())
        self.assertEqual((self.held.end(a, held_mail.DROPPED), self.let_go(a)), ("dropped", "dropped"))
        self.assertEqual((self.let_go(b), self.held.end(b, held_mail.DROPPED)), ("released", "released"))
        self.ms += held_mail.DAYS * held_mail.DAY + 1
        self.assertEqual((self.held.waiting(), self.held.clean(), self.held.clean()), ([], 1, 0))
        self.assertEqual(self.let_go(c), "dropped")
        self.assertEqual((self.deliver()["sent"], len(self.ses.sent), self.bucket.kept), (1, 1, {}))

    def test_a_copy_that_was_changed_is_not_sent(self):
        self.check.allowed(self.request(FRIEND, text="biopsy"))
        [m] = self.held.waiting()
        self.let_go(m["event_id"])
        [where] = self.bucket.kept
        self.bucket.kept[where] = self.bucket.kept[where].replace(b"bob@", b"eve@")
        self.assertEqual(self.deliver(), {"sent": 0, "failed": 1})
        self.assertEqual(self.ses.sent, [])

    # ---------------------------------------------------------------- health information, and who may have it
    def says(self, text, *to, **more):
        """"sent", or why it waits"""
        before = {e["event_id"] for e in self.withheld()}
        request = self.check.allowed(self.request(*to, text=text, **more))
        [new] = [e for e in self.withheld() if e["event_id"] not in before] or [None]
        self.assertNotEqual(request is None, new is None)
        return "sent" if request else (new["evidence"]["reason"], new["evidence"].get("preference"))

    def test_health_words_go_to_whoever_holds_an_agreement_and_chose_so(self):
        self.list = stop_words.parse("divorce\n[health]\nbiopsy")
        self.assertEqual(self.says("the biopsy", GOOD), ("no-agreement", None))
        entity = self.holder(GOOD)
        self.assertEqual(self.says("the biopsy", GOOD), "sent")
        for text in ("the divorce", "the biopsy and the divorce"):
            self.assertEqual(self.says(text, GOOD), ("stop-word", None), "an agreement about health opens no other word")
        self.chosen.clear()
        self.assertEqual(self.says("the biopsy", GOOD), ("preference", "phi-to-baa-holders"))
        self.chosen[(entity, "phi-to-baa-holders")] = "yes"
        self.agreed.clear()
        self.agreed[(entity, "dpa")] = "x"
        self.assertEqual(self.says("the biopsy", GOOD), ("no-agreement", None), "another kind of agreement")

    def test_every_recipient_has_to_hold_one(self):
        self.list = stop_words.parse("[health]\nbiopsy")
        self.holder(GOOD), self.join(FRIEND)
        for to, more in (((GOOD, FRIEND), {}), ((GOOD,), {"cc": [FRIEND]}), ((GOOD,), {"bcc": [FRIEND]}), ((GOOD,), {"cc": ["eve@odd.example"]})):
            self.assertEqual(self.says("biopsy", *to, **more), ("no-agreement", None))

    def test_only_a_confirmed_address_of_one_in_good_standing_counts(self):
        self.list = stop_words.parse("[health]\nbiopsy")
        entity = self.holder(GOOD)
        tsid = self.people.registration_of(entity)
        self.people.bind("claimed@supplier.example", tsid, added_by="contact")
        self.assertEqual(self.says("biopsy", "claimed@supplier.example"), ("no-agreement", None))
        self.people.set_status(tsid, "suspended")
        self.assertEqual(self.says("biopsy", GOOD), ("no-agreement", None))

    def test_without_agreements_or_preferences_every_match_waits(self):
        self.list = stop_words.parse("[health]\nbiopsy")
        self.holder(GOOD)
        self.check._preferences = None
        self.assertEqual(self.says("biopsy", GOOD), ("preference", "phi-to-baa-holders"))
        self.check._agreements = None
        self.assertEqual(self.says("biopsy", GOOD), ("no-agreement", None))

    def test_one_that_waits_goes_on_waiting_whatever_changes(self):
        self.list = stop_words.parse("[health]\nbiopsy")
        request = self.request(GOOD, text="biopsy")
        self.assertIsNone(self.check.allowed(request))
        self.holder(GOOD)
        self.assertIsNone(self.check.allowed(request))
        [m] = self.held.waiting()
        self.held.end(m["event_id"], held_mail.DROPPED)
        self.assertIsNone(self.check.allowed(request), "a person dropped it")
        self.list = stop_words.parse("other")
        self.assertIsNone(self.check.allowed(request))

    def test_the_tag_is_on_every_message_to_a_holder_and_says_nothing(self):
        self.holder(GOOD), self.join(FRIEND)
        def tag(*to, **more):
            self.adapter.send(self.check.allowed(self.request(*to, **more)))
            return [h["Value"] for h in self.ses.sent[-1]["Content"]["Simple"]["Headers"] if h["Name"] == "X-Agreement"]
        self.assertEqual((tag(GOOD), tag(GOOD, text="ordinary words")), (["the-agreement"], ["the-agreement"]))
        self.assertEqual((tag(FRIEND), tag(GOOD, FRIEND), tag(GOOD, bcc=[FRIEND])), ([], [], []))
        self.assertNotIn("baa", json.dumps(self.ses.sent).lower())
        forged = self.request(FRIEND, text="biopsy", agreement="the-agreement")
        self.assertIsNone(self.check.allowed(forged), "a tag opens nothing")
        self.assertIsNone(self.check.allowed(self.request(FRIEND, agreement="the-agreement")).agreement, "and whoever writes one loses it")

    # ---------------------------------------------------------------- it cannot be skipped
    def test_the_way_out_refuses_what_was_not_checked(self):
        checked = self.check.allowed(self.request(FRIEND))
        self.close(BAD)
        put_back = stops.replace(self.check.allowed(self.request(FRIEND, BAD)), to=[FRIEND, BAD])       # it was left out, and somebody adds it again
        for request in (self.request(FRIEND), self.request(FRIEND, cleared=frozenset()),
                        stops.replace(checked, to=[FRIEND, BAD]), stops.replace(checked, cc=[BAD]), stops.replace(checked, bcc=[BAD]), put_back):
            with self.assertRaises(ta.NotChecked):
                self.adapter.send(request)
        self.assertEqual(self.ses.sent, [])

    def test_two_addresses_written_as_one_are_refused(self):
        self.close(BAD)
        for written in (f"{FRIEND}, {BAD}", f"{FRIEND},{BAD}", "", "nobody"):
            with self.assertRaises(ValueError, msg=written):
                self.goes_to(written)
        self.assertEqual(self.ses.sent, [])

    def test_what_cannot_be_asked_stops_everything(self):
        for check, how in ((stops.Stops(self.people, self.service, self.system, self.limits), {}),
                           (stops.Stops(self.people, self.service, self.system, self.limits), {"asked": True}),
                           (stops.Stops(self.people, self.service, self.system, None, self.states), {}),
                           (stops.Stops(self.people, self.service, self.system, self.limits, self.states, None, self.held), {}),
                           (stops.Stops(self.people, self.service, self.system, self.limits, self.states, lambda: self.list), {})):
            with self.assertRaises(stops.NotConfigured):
                check.allowed(self.request(FRIEND), **how)

        class Broken:
            def closed(self, sender):
                raise ConnectionError
        self.check._states = Broken()
        with self.assertRaises(ConnectionError):
            self.goes_to(FRIEND)

    def test_the_tool_for_ones_own_mailboxes_writes_to_no_other(self):
        self.assertTrue(stops.own_only(self.request("me@host.example"), ["host.example"]).cleared)
        for to in (FRIEND, "me@host.example.odd.example", "me@nothost.example"):
            with self.assertRaises(ValueError):
                stops.own_only(self.request(to), ["host.example"])

    def test_no_other_code_sends_or_says_that_it_checked(self):
        senders, clearers = set(), set()
        # what is in git: a script of one's own that lies in the folder is not the System
        listed = subprocess.run(["git", "ls-files", "-z", "--", "code", "config"], cwd=ROOT, capture_output=True, check=True).stdout.decode("utf-8")
        for path in listed.split("\0"):
            parts = path.split("/")
            if not path.endswith(".py") or {"tests", "examples"} & set(parts) or not os.path.exists(os.path.join(ROOT, path)):
                continue
            with open(os.path.join(ROOT, path), encoding="utf-8") as f:
                tree = ast.parse(f.read())
            for node in ast.walk(tree):
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in ("send_email", "send_raw_email", "send_bulk_email", "send_templated_email"):
                    senders.add(parts[-1])
                if isinstance(node, ast.keyword) and node.arg == "cleared":
                    clearers.add(parts[-1])
        self.assertEqual(senders, {"transport_adapter.py", "ses_identity.py"})      # the second is the Host's own test, to the Host's own mailbox
        self.assertEqual(clearers, {"stops.py"})


class DoorOnDynamoDB(Door):
    def items(self):
        self.made = getattr(self, "made", 0) + 1
        rg.DynamoItems.create_table(self.client, f"t{self.made}")
        return rg.DynamoItems(self.client, f"t{self.made}")

    def setUp(self):
        if boto3 is None:
            self.skipTest("needs boto3 and moto")
        aws = mock_aws()
        aws.start()
        self.addCleanup(aws.stop)
        self.client = boto3.client("dynamodb", region_name="us-east-1")
        super().setUp()


if __name__ == "__main__":
    unittest.main()
