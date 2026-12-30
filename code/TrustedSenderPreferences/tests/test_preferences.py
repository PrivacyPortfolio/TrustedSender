"""The preferences routes: who may read and set what, and that the log and what is stored say the same."""
import json
import unittest

import support as s
import preference_routes
import preferences
import registry as rg
import test_request_routes as base

try:
    import boto3
    from moto import mock_aws
except ImportError:  # pragma: no cover
    boto3 = None

PATH = "/trusted-sender/preferences"
NAMES = [k for k in s.DICTIONARY["registration"]["preferences"] if not k.startswith("$")]


class World(base.Desk):
    def __init__(self, items=None):
        super().__init__()
        self.kept = self.deps.preferences = preferences.Preferences(self.service, items or rg.MemoryItems(), s.DICTIONARY, self.org, rg.Directory(self.registry.items),
                                                                          clock_ms=self.clock, sleep=self.wait)
        self.router = s.Router([*preference_routes.OPERATIONS], self.deps)

    def wait(self, seconds):
        self.clock.ms += round(seconds * 1000)

    def read(self, who, **query):
        r = self.req(who, "GET", PATH, query=query)
        return r.body["preferences"] if r.status == 200 else (r.status, r.body["code"])

    def put(self, who, name, value):
        r = self.req(who, "PUT", f"{PATH}/{name}", {"value": value})
        return r.body if r.status == 200 else (r.status, r.body["code"])


class Preferences(unittest.TestCase):
    def items(self):
        return rg.MemoryItems()

    def setUp(self):
        self.w = World(self.items())

    def test_nothing_chosen_is_what_the_dictionary_says_and_never_a_yes(self):
        got = self.w.read("sender")
        self.assertEqual(list(got), NAMES)
        for name, p in got.items():
            self.assertEqual(p, {"value": s.DICTIONARY["registration"]["preferences"][name]["untilSet"], "set": False})
            self.assertNotEqual(p["value"], "yes")

    def test_a_choice_is_logged_and_kept(self):
        first = self.w.put("sender", "agents-read-body", "yes")
        second = self.w.put("sender", "agents-read-body", "no")
        self.assertEqual((first["value"], first["changed"], second["value"], second["changed"]), ("yes", True, "no", True))
        events = [self.w.store.get(r["eventId"]) for r in (first, second)]
        self.assertEqual([e["evidence"] for e in events], [{"preference": "agents-read-body", "fromValue": "no", "toValue": "yes"},
                                                           {"preference": "agents-read-body", "fromValue": "yes", "toValue": "no"}])
        self.assertEqual({(e["type"], e["actor"], e["acted_for"]) for e in events}, {("PreferencesChanged", self.w.sender, self.w.sender)})
        self.assertEqual(self.w.read("sender")["agents-read-body"], {"value": "no", "set": True, "changedAt": events[1]["recorded_at"]})

    def test_the_same_again_changes_nothing(self):
        self.w.put("sender", "replies", "templated-only")
        again = self.w.put("sender", "replies", "templated-only")
        self.assertEqual((again["changed"], "eventId" in again, len(self.w.events("PreferencesChanged"))), (False, False, 1))

    def test_choosing_what_applies_anyway_is_still_a_choice(self):
        self.assertTrue(self.w.put("sender", "agents-read-body", "no")["changed"])
        self.assertTrue(self.w.read("sender")["agents-read-body"]["set"])

    def test_every_value_in_the_dictionary_can_be_chosen_and_nothing_else(self):
        for name in NAMES:
            values = s.DICTIONARY["registration"]["preferences"][name]["values"]
            if isinstance(values, list):
                for v in values:
                    self.assertEqual(self.w.put("sender", name, v)["value"], v)
                for v in ("not set", "", None, 1, True, [values[0]], {"a": 1}):
                    self.assertEqual(self.w.put("sender", name, v), (400, "invalid_value"), (name, v))

    def test_the_event_feed_is_a_list_of_event_types(self):
        self.assertEqual(self.w.put("sender", "event-feed", ["EmailSent", "BounceReceived", "EmailSent"])["value"], ["BounceReceived", "EmailSent"])
        self.assertFalse(self.w.put("sender", "event-feed", ["BounceReceived", "EmailSent"])["changed"])
        self.assertEqual(self.w.put("sender", "event-feed", [])["value"], [])
        for v in ("EmailSent", ["Nope"], [["EmailSent"]], [1], None):
            self.assertEqual(self.w.put("sender", "event-feed", v), (400, "invalid_value"))

    def test_the_channels_are_those_the_forms_offer(self):
        with open(s.os.path.join(s.HERE, "..", "..", "..", "artifacts", "forms", "common.defs.schema.json"), encoding="utf-8") as f:
            offered = [o["const"] for o in json.load(f)["$defs"]["channelList"]["items"]["oneOf"]]
        self.assertEqual(self.w.read("sender")["channels"], {"value": "not set", "set": False})
        self.assertEqual(self.w.put("sender", "channels", offered)["value"], sorted(offered))
        self.assertEqual(self.w.put("sender", "channels", ["sms", "email", "sms"])["value"], ["email", "sms"])
        for v in ([], ["fax"], "sms", ["SMS"], ["EmailSent"], None):                 # none at all is leaving, and that has its own way
            self.assertEqual(self.w.put("sender", "channels", v), (400, "invalid_value"), v)
        self.assertEqual(self.w.read("helper", trusted_sender=self.w.ts)["channels"]["value"], ["email", "sms"])

    def test_every_kind_of_list_in_the_dictionary_is_known_here(self):
        for name in NAMES:
            values = s.DICTIONARY["registration"]["preferences"][name]["values"]
            self.assertTrue(isinstance(values, list) or values in self.w.kept._lists, name)

    def test_each_party_has_its_own(self):
        self.w.put("sender", "forwarding", "none")
        self.assertFalse(self.w.read("sender2")["forwarding"]["set"])
        self.assertFalse(self.w.read("owner")["forwarding"]["set"])

    def test_the_owners_side_reads_what_a_trusted_sender_chose_and_cannot_change_it(self):
        self.w.put("sender", "forwarding", "none")
        for who in ("owner", "helper"):
            self.assertEqual(self.w.read(who, trusted_sender=self.w.ts)["forwarding"]["value"], "none")
        self.assertEqual(self.w.req("owner", "PUT", PATH + "/forwarding", {"value": "allowed"}, query={"trusted_sender": self.w.ts}).body["changed"], True)
        self.assertEqual(self.w.read("sender")["forwarding"]["value"], "none")                   # that set the owner's own
        self.assertEqual(self.w.read("sender2", trusted_sender=self.w.ts), (403, "forbidden"))
        self.assertEqual(self.w.read("sender", trusted_sender=self.w.ts), (403, "forbidden"))
        self.assertEqual(self.w.read("owner", trusted_sender="0" * 26), (404, "unknown_trusted_sender"))
        self.assertEqual(self.w.read("owner", trusted_sender="x"), (400, "invalid_request"))

    def test_an_agent_cannot_open_the_owners_mail_to_agents(self):
        for role in ("manager", "owner"):
            agent = (self.w.client(role), "agent", self.w.org)
            self.assertEqual(self.w.put(agent, "agents-read-body", "yes"), (403, "person_needed"))
        self.assertEqual(self.w.put("owner", "agents-read-body", "yes")["value"], "yes")

    def test_a_trusted_senders_agent_can_if_it_has_the_role(self):
        def agent(role):
            who = s.idmint.mint_entity_id()
            self.w.reps.add(who, self.w.sender, role, s.NOW - 1)
            return who, "agent", self.w.sender
        manager = agent("manager")
        made = self.w.store.get(self.w.put(manager, "confirm-receipt", "yes")["eventId"])
        self.assertEqual((made["actor"], made["agent_id"], made["acted_for"]), (manager[0], manager[0], self.w.sender))
        viewer = agent("viewer")
        self.assertEqual(self.w.read(viewer)["confirm-receipt"]["value"], "yes")
        self.assertEqual(self.w.put(viewer, "confirm-receipt", "no"), (403, "forbidden"))
        stranger = (s.idmint.mint_entity_id(), "agent", self.w.sender)
        self.assertEqual((self.w.read(stranger), self.w.put(stranger, "confirm-receipt", "no")), ((403, "forbidden"), (403, "forbidden")))
        for who in (stranger, viewer):                                   # not even by guessing the value that is set
            self.assertEqual(self.w.put(who, "confirm-receipt", "yes"), (403, "forbidden"))
        self.assertEqual(self.w.read("recipient"), (403, "forbidden"))

    def test_bad_requests(self):
        self.assertEqual(self.w.put("sender", "nope", "yes"), (404, "unknown_preference"))
        self.assertEqual(self.w.put("sender", "$comment", "yes"), (404, "unknown_preference"))
        for body in ({}, {"value": "yes", "more": 1}, None):
            self.assertEqual(self.w.req("sender", "PUT", PATH + "/replies", body).status, 400)
        self.assertEqual(self.w.read("sender", other="x"), (400, "invalid_request"))
        self.assertEqual(self.w.req("sender", "PUT", PATH + "/replies", {"value": "any"}, scopes="preferences:read").status, 403)
        self.w.deps.preferences = None
        self.assertEqual(self.w.read("sender"), (503, "preferences_unavailable"))

    def once(self, name, instead):
        real = getattr(self.w.kept._items, name)

        def f(*a, **k):
            setattr(self.w.kept._items, name, real)
            return instead(real, *a, **k)
        setattr(self.w.kept._items, name, f)

    def test_two_changes_at_the_same_moment_are_both_kept(self):
        def other_first(real, *a, **k):
            self.w.put("sender", "forwarding", "none")
            return real(*a, **k)
        self.once("put", other_first)
        self.assertEqual(self.w.put("sender", "forwarding", "allowed")["value"], "allowed")
        self.assertEqual(self.w.read("sender")["forwarding"]["value"], "allowed")
        self.assertEqual(self.w.events("PreferencesChanged")[-1]["evidence"], {"preference": "forwarding", "fromValue": "none", "toValue": "allowed"})

    def test_a_clock_that_is_behind_waits_or_says_so(self):
        self.w.put("sender", "replies", "any")
        self.w.clock.ms -= 200
        self.w.put("sender", "replies", "templated-only")
        self.assertEqual([e["evidence"]["toValue"] for e in sorted(self.w.events("PreferencesChanged"), key=lambda e: e["event_id"])], ["any", "templated-only"])
        self.w.clock.ms -= 5000
        self.assertEqual(self.w.put("sender", "replies", "any"), (503, "busy"))
        self.assertEqual(len(self.w.events("PreferencesChanged")), 2)

    def test_a_crash_after_logging_is_finished_by_sending_it_again(self):
        def crash(*a, **k):
            raise ConnectionError
        self.once("put", crash)
        self.assertEqual(self.w.req("sender", "PUT", PATH + "/replies", {"value": "any"}).status, 500)
        self.assertFalse(self.w.read("sender")["replies"]["set"])
        self.assertTrue(self.w.put("sender", "replies", "any")["changed"])
        self.assertEqual(len(self.w.events("PreferencesChanged")), 1)


@unittest.skipUnless(boto3, "needs boto3 and moto")
class PreferencesOnDynamoDB(Preferences):
    def items(self):
        aws = mock_aws()
        aws.start()
        self.addCleanup(aws.stop)
        client = boto3.client("dynamodb", region_name="us-east-1")
        rg.DynamoItems.create_table(client, "requests")
        return rg.DynamoItems(client, "requests")


class Deployed(unittest.TestCase):
    @unittest.skipUnless(boto3, "needs boto3 and moto")
    def test_as_it_is_put_together(self):
        import app
        with mock_aws():
            more = dict(ddb=boto3.client("dynamodb", region_name="us-east-1"), s3=None, events_table="e", state_table="s", bucket="b", dictionary=s.DICTIONARY)
            self.assertIsNone(app.build_deps(**more).preferences)
            deps = app.build_deps(**more, requests_table="r", registry_table="t", owner="ent_" + "0" * 26, system="ent_" + "1" * 26)
        self.assertIs(deps.preferences._directory, deps.desk._registry)
        self.assertLessEqual({"getPreferences", "setPreference"}, {o.operation_id for o in app.OPERATIONS})



if __name__ == "__main__":
    unittest.main()
