"""Allow and block, carried out: `done` is true when it is said, nothing is lost when two people decide at once, and a crash can be finished."""
import json
import unittest

import support as s
import carry_out
import policy_adapter as pa
import policy_stores as ps
import registry as rg
import test_request_routes as base

try:
    import boto3
    from moto import mock_aws
except ImportError:  # pragma: no cover
    boto3 = None

WHO, OTHER = "someone@sender.example", "another@sender.example"


class World(base.Desk):
    def __init__(self, registry=False):
        super().__init__()
        self.lists = carry_out.AddressLists(self.service, self.heads, self.specs, self.org, self.registry if registry else None,
                                            sleep=self.wait)
        self.desk._carriers = dict.fromkeys(self.lists.ACTIONS, self.lists)

    def wait(self, seconds):
        self.clock.ms += int(seconds * 1000)

    def policy(self):
        head = self.heads.get(self.org, "addresses")
        return pa.parse_canonical(self.specs.get("addresses", head["sha256"])) if head else None

    def on(self):
        """{address: list} as the classifier would read it."""
        p = self.policy()
        return {**{v: n for n in ("allow", "hold", "block") for v in getattr(p, n)}, **{e["value"]: e["action"] for e in p.entry_dicts()}} if p else {}


class CarriedOut(unittest.TestCase):
    def setUp(self):
        self.w = World()

    def test_the_owners_block_is_done_and_in_force(self):
        r = self.w.ask("owner", "BlockAddress", address="Someone@Sender.example")
        self.assertEqual((r.status, r.body["status"], r.body["outcome"]), (200, "done", "applied"))
        self.assertEqual(self.w.on(), {WHO: "block"})
        [entry] = self.w.policy().entry_dicts()
        self.assertEqual((entry["reason"], entry["addedBy"]), (f"request {r.body['requestId']}", self.w.person))

    def test_the_log_tells_the_story_in_order_and_names_no_address(self):
        r = self.w.ask("owner", "BlockAddress", address=WHO)
        events = [self.w.store.get(e) for e in r.body["events"]]
        self.assertEqual([(e["type"], e["evidence"].get("toStatus")) for e in events],
                         [("RequestRecorded", None), ("RequestStatusChanged", "accepted"), ("MailPolicyChanged", None), ("RequestStatusChanged", "done")])
        self.assertEqual(events, sorted(events, key=lambda e: e["recorded_at"]))
        self.assertEqual(events[3]["evidence"]["sourceEventId"], events[2]["event_id"])
        self.assertEqual((events[2]["actor"], events[2]["acted_for"]), (self.w.person, self.w.org))
        self.assertNotIn("sender.example", json.dumps(events, default=str))

    def test_the_other_way_round_moves_it_and_everything_else_stays(self):
        self.w.put(self.w.person, "addresses", {"allow": ["keep@a.example"], "hold": [WHO], "block": ["@bad.example"],
                                                "entries": [{"action": "block", "value": OTHER, "reason": "mine"}]}, acted_for=self.w.org)
        self.w.ask("owner", "BlockAddress", address=WHO)
        self.w.ask("owner", "AllowAddress", address=WHO)
        self.assertEqual(self.w.on(), {"keep@a.example": "allow", "@bad.example": "block", OTHER: "block", WHO: "allow"})

    def test_what_is_so_already_is_done_without_a_change(self):
        self.w.ask("owner", "BlockAddress", address=WHO)
        r = self.w.ask("owner", "BlockAddress", address=WHO)
        self.assertEqual(r.body["status"], "done")
        self.assertEqual(len(self.w.events("MailPolicyChanged")), 1)

    def test_an_entry_that_would_end_is_replaced_by_one_that_does_not(self):
        self.w.put(self.w.person, "addresses", {"entries": [{"action": "block", "value": WHO, "reason": "x", "expiresAt": "2027-01-01T00:00:00Z"}]})
        self.w.ask("owner", "BlockAddress", address=WHO)
        self.assertNotIn("expiresAt", self.w.policy().entry_dicts()[0])

    def test_a_helper_cannot_carry_it_out_so_the_owner_is_asked(self):
        for action in ("BlockAddress", "AllowAddress"):
            r = self.w.ask("helper", action, address=WHO)
            self.assertEqual((r.status, r.body["status"]), (202, "open"))
            self.assertEqual(self.w.on(), {})
        self.assertEqual(self.w.answer("helper", r.body["requestId"], "done").status, 403)
        r = self.w.answer("owner", r.body["requestId"], "accepted")
        self.assertEqual((r.body["status"], self.w.on()), ("done", {WHO: "allow"}))

    def test_an_authorized_agent_decides_for_the_owner_but_never_its_own_request(self):
        approver, other = ((self.w.client("owner"), "agent", self.w.org) for _ in range(2))
        own = self.w.ask(approver, "BlockAddress", address=WHO)
        self.assertEqual(own.body["status"], "open")
        for status in ("accepted", "done", "refused"):
            self.assertEqual(self.w.answer(approver, own.body["requestId"], status, reason="r").body["code"], "not_yours_to_answer")
        self.assertEqual(self.w.on(), {})
        self.assertEqual(self.w.answer(other, own.body["requestId"], "accepted").body["status"], "done")
        asked = self.w.ask("helper", "AllowAddress", address=WHO).body["requestId"]
        r = self.w.answer(approver, asked, "accepted")
        self.assertEqual((r.status, r.body["status"], self.w.on()), (200, "done", {WHO: "allow"}))
        change = self.w.events("MailPolicyChanged")[-1]              # the proof: who decided, as an agent, for whom
        self.assertEqual((change["actor"], change["actor_type"], change["agent_id"], change["acted_for"]), (approver[0], "agent", approver[0], self.w.org))
        steps = [e["evidence"] for e in self.w.events("RequestStatusChanged") if e["evidence"]["requestEventId"] == asked]
        self.assertEqual({e["toStatus"]: e["decidedBy"] for e in steps}, {"accepted": "agent", "done": "rule"})

    def test_an_agent_without_the_role_cannot_decide(self):
        asked = self.w.ask("helper", "BlockAddress", address=WHO).body["requestId"]
        for role in ("manager", "viewer", "recipient"):
            who = (self.w.client(role), "agent", self.w.org)
            for status in ("accepted", "refused", "done"):
                self.assertIn(self.w.answer(who, asked, status, reason="r").status, (403, 404))
            self.assertEqual(self.w.get("owner", asked).body["status"], "open")
        self.assertEqual(self.w.on(), {})

    def test_that_authority_covers_only_what_it_is_for(self):
        approver = (self.w.client("owner"), "agent", self.w.org)
        task = self.w.ask("sender", "RequestTask", task="x").body["requestId"]
        self.assertEqual(self.w.answer(approver, task, "accepted").status, 403)

    def test_an_agent_that_the_decision_maker_approves_still_leaves_a_request(self):
        self.w.desk._decider = base.permissions.Connected(lambda q: {"ask_id": q["ask_id"], "decision": "yes"})
        self.assertEqual(self.w.ask("helper", "BlockAddress", address=WHO).body["status"], "open")       # its role does not allow it
        r = self.w.ask((self.w.client("owner"), "agent", self.w.org), "BlockAddress", address=WHO)
        self.assertEqual((r.body["status"], len(r.body["events"])), ("done", 4))

    def test_a_refusal_changes_nothing(self):
        rid = self.w.ask("helper", "BlockAddress", address=WHO).body["requestId"]
        self.assertEqual(self.w.answer("owner", rid, "refused", reason="no").body["status"], "refused")
        self.assertEqual((self.w.on(), self.w.answer("owner", rid, "done").status), ({}, 409))

    def test_what_cannot_be_carried_out_is_refused_before_it_is_recorded(self):
        for params, code in (({"address": WHO, "permissions": ["read"]}, "not_supported"), ({"address": "@sender.example"}, "invalid_request")):
            r = self.w.ask("owner", "BlockAddress", **params)
            self.assertEqual((r.status, r.body["code"]), (400, code), r.body)
        self.assertEqual(self.w.events("RequestRecorded"), [])

    def test_a_registry_adds_which_identifier_moved(self):
        w = World(registry=True)
        w.ask("owner", "BlockAddress", address=WHO)
        w.ask("owner", "AllowAddress", address=WHO)
        who = w.registry.find(WHO)
        self.assertEqual(w.events("MailPolicyChanged")[-1]["evidence"]["identifierChanges"],
                         [{"identifier": who, "list": "block", "change": "removed"}, {"identifier": who, "list": "allow", "change": "added"}])


class WhenItGoesWrong(unittest.TestCase):
    def setUp(self):
        self.w = World()

    def once(self, thing, name, instead):
        real = getattr(thing, name)

        def f(*a, **k):
            setattr(thing, name, real)
            return instead(real, *a, **k)
        setattr(thing, name, f)

    def crash(self, real, *a, **k):
        raise ConnectionError

    def test_two_people_at_once_lose_nothing(self):
        def other_first(real, *a, **k):
            self.assertEqual(self.w.ask("owner", "AllowAddress", address=OTHER).body["status"], "done")
            return real(*a, **k)
        self.once(self.w.heads, "replace", other_first)
        r = self.w.ask("owner", "BlockAddress", address=WHO)
        self.assertEqual(r.body["status"], "done", (r.body, self.w.logs))
        self.assertEqual(self.w.on(), {WHO: "block", OTHER: "allow"})
        last = self.w.events("MailPolicyChanged")[-1]                # what a gateway is told last is what is current here
        self.assertEqual(last["evidence"]["toSha256"], self.w.heads.get(self.w.org, "addresses")["sha256"])

    def test_a_clock_that_is_ahead_elsewhere_only_makes_it_wait(self):
        self.w.clock.ms += 100
        self.w.ask("owner", "AllowAddress", address=OTHER)
        self.w.clock.ms -= 100
        self.assertEqual(self.w.ask("owner", "BlockAddress", address=WHO).body["status"], "done")
        self.assertEqual(self.w.on(), {WHO: "block", OTHER: "allow"})

    def test_it_never_says_done_when_it_was_not(self):
        self.w.heads.replace = lambda *a, **k: False
        r = self.w.ask("owner", "BlockAddress", key="k", address=WHO)
        self.assertEqual((r.status, r.body["code"]), (503, "busy"))
        [asked] = self.w.events("RequestRecorded")
        self.assertEqual(self.w.get("owner", asked["event_id"]).body["status"], "accepted")
        del self.w.heads.replace
        self.assertEqual(self.w.answer("owner", asked["event_id"], "done").body["status"], "done")
        self.assertEqual(self.w.on(), {WHO: "block"})

    def test_a_crash_before_or_after_the_change_is_finished_by_the_same_request(self):
        for thing, name in ((self.w.specs, "put"), (self.w.heads, "replace")):
            before = len(self.w.events("MailPolicyChanged"))
            self.once(thing, name, self.crash)
            address = f"{name}@sender.example"
            self.assertEqual(self.w.ask("owner", "BlockAddress", key=name, address=address).status, 500)
            self.assertNotIn(address, self.w.on())
            r = self.w.ask("owner", "BlockAddress", key=name, address=address)
            self.assertEqual((r.body["status"], self.w.on()[address]), ("done", "block"))
            self.assertEqual(len(self.w.events("MailPolicyChanged")), before + 1)

    def test_lists_that_cannot_be_read_are_not_replaced_by_empty_ones(self):
        self.w.ask("owner", "BlockAddress", address=OTHER)
        self.w.specs.get = lambda *a: None
        r = self.w.ask("owner", "BlockAddress", address=WHO)
        self.assertEqual((r.status, r.body["code"]), (503, "policy_unreadable"))
        del self.w.specs.get
        self.assertEqual(self.w.on(), {OTHER: "block"})


class MovingTheHead(unittest.TestCase):
    """replace() on both stores: it moves only from where the caller looked."""

    def check(self, heads):
        a, b, c = (f"0192f0c0-000{n}-7000-8000-0000000000aa" for n in (1, 2, 3))
        self.assertFalse(heads.replace("e", "addresses", b, "s2", was=a))        # there is no head to move from
        self.assertTrue(heads.replace("e", "addresses", b, "s2", was=None))
        self.assertTrue(heads.replace("e", "addresses", b, "s2", was=None))      # a repeat
        self.assertFalse(heads.replace("e", "addresses", c, "s3", was=None))
        self.assertFalse(heads.replace("e", "addresses", c, "s3", was=a))
        self.assertFalse(heads.replace("e", "addresses", a, "s1", was=b))        # never backwards
        self.assertEqual(heads.get("e", "addresses"), {"event_id": b, "sha256": "s2"})
        self.assertTrue(heads.replace("e", "addresses", c, "s3", was=b))
        self.assertEqual(heads.get("e", "addresses"), {"event_id": c, "sha256": "s3"})

    def test_in_memory(self):
        self.check(ps.MemoryPolicyHeads())

    @unittest.skipUnless(boto3, "needs boto3 and moto")
    def test_on_dynamodb(self):
        with mock_aws():
            client = boto3.client("dynamodb", region_name="us-east-1")
            client.create_table(TableName="state", BillingMode="PAY_PER_REQUEST", AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
                                KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}])
            self.check(ps.DynamoPolicyHeads(client, "state"))


class Deployed(unittest.TestCase):
    @unittest.skipUnless(boto3, "needs boto3 and moto")
    def test_the_api_as_it_is_put_together_carries_it_out(self):
        import app
        with mock_aws():
            ddb = boto3.client("dynamodb", region_name="us-east-1")
            deps = app.build_deps(ddb=ddb, s3=boto3.client("s3", region_name="us-east-1"), events_table="e", state_table="s", bucket="b",
                                  dictionary=s.DICTIONARY, requests_table="r", owner="ent_" + "0" * 26, system="ent_" + "1" * 26)
        self.assertEqual(set(deps.desk._carriers), {"AllowAddress", "BlockAddress"})
        self.assertIs(deps.desk._carriers["BlockAddress"]._heads, deps.heads)


if __name__ == "__main__":
    unittest.main()
