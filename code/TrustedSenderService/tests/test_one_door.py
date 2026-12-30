"""One door out: nothing the System sends goes to an address that was not checked, and nobody can forget to check."""
import ast
import json
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
import idmint
import limits
import message_state
import registry as rg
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
        self.check = stops.Stops(self.people, self.service, self.system, self.limits, self.states)
        self.adapter = ta.SesAdapter("us-east-1", "tls", ta.InMemoryStore(), client=self.ses, capture_bcc="copy@host.example")

    def request(self, *to, **more):
        message = idmint.mint_event_id()[0]
        return ta.SendRequest(task_id="t", message_id=message, idempotency_key=message, sender="me@host.example", to=list(to), subject="s", text="t", **more)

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
                           (stops.Stops(self.people, self.service, self.system, None, self.states), {})):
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
        for top in ("code", "config"):
            for folder, inside, files in os.walk(os.path.join(ROOT, top)):
                inside[:] = [d for d in inside if d not in ("tests", "examples", "node_modules", "build", "__pycache__")]
                for name in (n for n in files if n.endswith(".py")):
                    with open(os.path.join(folder, name), encoding="utf-8") as f:
                        text = f.read()
                    if "send_" not in text and "cleared" not in text:                          # also lets somebody's own notes alone
                        continue
                    for node in ast.walk(ast.parse(text)):
                        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in ("send_email", "send_raw_email", "send_bulk_email", "send_templated_email"):
                            senders.add(name)
                        if isinstance(node, ast.keyword) and node.arg == "cleared":
                            clearers.add(name)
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
