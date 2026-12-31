"""The activity route: each party finds its own events, all of them, once, and nothing that is not marked public."""
import json
import unittest

import support as s
import activity
import activity_routes
import preference_routes
import preferences
import registry as rg
import request_routes
import test_request_routes as base

try:
    import boto3
    import dynamodb_store as ds
    from moto import mock_aws
except ImportError:  # pragma: no cover
    boto3 = None

PATH = "/trusted-sender/activity"


class World(base.Desk):
    def __init__(self, store=None):
        super().__init__()
        if store:
            self.store = store
            self.service._store = store
        directory = rg.Directory(self.registry.items)
        self.deps.preferences = preferences.Preferences(self.service, rg.MemoryItems(), s.DICTIONARY, self.org, directory, clock_ms=self.clock, sleep=lambda x: None)
        self.deps.activity = activity.Activity(self.service, self.store, s.DICTIONARY, self.org, self.system, self.clock, directory, self.desk)
        self.router = s.Router([*request_routes.OPERATIONS, *preference_routes.OPERATIONS, *activity_routes.OPERATIONS], self.deps)

    def read(self, who, **query):
        r = self.req(who, "GET", PATH, query=query)
        return r.body if r.status == 200 else (r.status, r.body["code"])

    def types(self, who, **query):
        return [e["type"] for e in self.read(who, **query)["items"] if e["type"] != "RecordAccessed"]

    def choose(self, who, name="replies", value="any"):
        return self.req(who, "PUT", f"/trusted-sender/preferences/{name}", {"value": value}).body["eventId"]

    def log(self, kind, **more):
        self.n += 1
        self.clock.ms += 1
        return self.service.process_event({"type": kind, "idempotency_key": f"x{self.n}", "actor_type": "system", "actor": self.system, "acted_for": self.system, **more},
                                          principal=s.tss.Principal(self.system, "system"))["event_id"]


class Activity(unittest.TestCase):
    def store(self):
        return None

    def setUp(self):
        self.w = World(self.store())

    def test_each_party_finds_its_own_and_no_other(self):
        self.w.log("RegistrationStatusChanged", program=self.w.ts, evidence={"fromStatus": "pending", "toStatus": "accepted", "reason": "secret"})
        self.w.choose("sender")
        self.w.ask("sender", "RequestTask", task="x")
        self.w.log("EmailReceived", evidence={"s3Key": "secret"})
        self.w.log("ClientChanged", subject=self.w.sender, evidence={"change": "added", "clientId": "secret"})
        self.assertEqual(self.w.types("sender"), ["RequestRecorded", "PreferencesChanged", "RegistrationStatusChanged"])
        self.assertEqual(self.w.types("sender2"), [])
        self.assertEqual(self.w.types("owner"), ["ClientChanged", "EmailReceived"])
        self.assertEqual(self.w.types("helper", trusted_sender=self.w.ts), self.w.types("sender"))
        self.assertEqual(self.w.types("owner", trusted_sender=self.w.ts2), [])

    def test_only_what_the_dictionary_marks_as_public_is_shown_to_anybody(self):
        self.w.log("RegistrationStatusChanged", program=self.w.ts, evidence={"fromStatus": "pending", "toStatus": "accepted", "reason": "secret"})
        self.w.log("EmailReceived", evidence={"s3Key": "secret"})
        got = self.w.read("sender")["items"][-1]
        self.assertEqual(got["evidence"], {"fromStatus": "pending", "toStatus": "accepted"})
        everything = json.dumps([got, self.w.read("owner"), self.w.read("owner", trusted_sender=self.w.ts)])
        for private in ("secret", self.w.person, self.w.org, self.w.system, self.w.sender, '"ent_', "idn_"):
            self.assertNotIn(private, everything)

    def test_a_request_not_let_out_yet_is_not_shown_to_the_one_it_is_for(self):
        asked = self.w.ask("helper", "ProposeAgreement", to=self.w.ts, **self.agreement()).body
        self.assertEqual(asked["status"], "open")
        early = self.w.read("sender", limit="1")
        self.assertNotIn(asked["requestId"], json.dumps(early))
        self.assertEqual(self.w.types("sender"), [])
        self.assertEqual(self.w.types("owner", trusted_sender=self.w.ts), ["RequestRecorded"])
        self.w.answer("owner", asked["requestId"], "accepted")
        self.assertEqual(sorted(self.w.types("sender")), ["RequestRecorded", "RequestStatusChanged"])

    @staticmethod
    def agreement():
        d = json.loads(json.dumps(request_routes.DEFS["ProposeAgreement"]))
        out = {}
        for name in d["required"]:
            p = d["properties"][name]
            while "$ref" in p:
                p = request_routes.DEFS[p["$ref"].rsplit("/", 1)[1]]
            first = (p.get("enum") or [o["const"] for o in p.get("oneOf", []) if "const" in o] or [None])[0]
            out[name] = first or ("https://host.example/a" if p.get("format") == "uri" or "https" in p.get("pattern", "") else "x")
        return out

    def test_hidden_ones_do_not_shorten_a_page_or_give_away_where_they_are(self):
        self.w.choose("sender", value="any")
        hidden = [self.w.ask("helper", "ProposeAgreement", to=self.w.ts, **self.agreement()).body["requestId"] for _ in range(4)]
        self.w.choose("sender", value="templated-only")
        page = self.w.read("sender", limit="2")
        rest = self.w.read("sender", limit="2", before=page["next"])
        self.assertEqual([e["type"] for e in page["items"] + rest["items"]], ["RecordAccessed", "PreferencesChanged", "PreferencesChanged"])
        self.assertNotIn("next", rest)
        self.assertFalse(any(h in json.dumps([page, rest]) for h in hidden))

    def test_pages_show_everything_once_and_newest_first(self):
        made = []
        for i in range(7):                                            # under both of its names
            made.append(self.w.choose("sender", value=("any", "templated-only")[i % 2]))
            made.append(self.w.log("FormSubmitted", program=self.w.ts, evidence={}))
        for limit in (1, 3, 14, 15, 100):
            got, before = [], None
            while True:
                page = self.w.read("sender", limit=str(limit), **({"before": before} if before else {}))
                self.assertLessEqual(len(page["items"]), limit)
                got += [e["event_id"] for e in page["items"] if e["type"] != "RecordAccessed"]
                before = page.get("next")
                if not before:
                    break
            self.assertEqual(got, made[::-1], limit)

    def test_reading_is_logged_once_an_hour_for_each_reader_where_it_was_read(self):
        for _ in range(3):
            self.w.read("owner", trusted_sender=self.w.ts)
            self.w.read("sender")
        logged = self.w.store.activity(self.w.sender, None, 100)
        self.assertEqual(sorted((e["type"], e["subject"], e["evidence"]["readerType"]) for e in logged),
                         sorted([("RecordAccessed", self.w.person, "human"), ("RecordAccessed", self.w.sender, "human")]))
        self.w.clock.ms += 3_600_000
        self.w.read("sender")
        self.assertEqual(len(self.w.store.activity(self.w.sender, None, 100)), 3)

    def test_a_trusted_sender_sees_that_the_host_looked_and_not_who(self):
        self.w.read("helper", trusted_sender=self.w.ts)
        self.w.read("sender")
        seen = [e for e in self.w.read("sender")["items"] if e["type"] == "RecordAccessed"]
        self.assertEqual([(e["evidence"]["readerSide"], e["evidence"]["readerType"], e["evidence"]["recordKind"]) for e in seen],
                         [("self", "human", "event-feed"), ("host", "agent", "event-feed")])
        self.assertNotIn(self.w.helper, json.dumps(seen))

    def test_one_reader_for_both_sides_in_the_same_hour_is_logged_twice(self):
        self.w.reps.add(self.w.helper, self.w.sender, "viewer", s.NOW - 1)
        self.w.read("helper", trusted_sender=self.w.ts)
        self.w.read((self.w.helper, "agent", self.w.sender))
        self.assertEqual({e["evidence"]["readerSide"] for e in self.w.store.activity(self.w.sender, None, 9)}, {"host", "self"})

    def test_nothing_is_shown_if_the_reading_cannot_be_logged(self):
        self.w.choose("sender")
        def fail(*a, **k):
            raise ConnectionError
        self.w.service.process_event = fail
        self.assertEqual(self.w.req("sender", "GET", PATH).status, 500)

    def test_who_may_not(self):
        self.assertEqual(self.w.read("recipient"), (403, "forbidden"))
        self.assertEqual(self.w.read("sender", trusted_sender=self.w.ts2), (403, "forbidden"))
        self.assertEqual(self.w.read((s.idmint.mint_entity_id(), "agent", self.w.sender)), (403, "forbidden"))
        self.assertEqual(self.w.read("owner", trusted_sender="0" * 26), (404, "unknown_trusted_sender"))
        self.assertEqual(self.w.store.activity(self.w.sender, None, 9), [])

    def test_bad_requests(self):
        for query in ({"limit": "0"}, {"limit": "101"}, {"limit": "x"}, {"limit": "-1"}, {"before": "x"}, {"trusted_sender": "x"}, {"other": "x"}):
            self.assertEqual(self.w.read("sender", **query), (400, "invalid_request"), query)
        self.w.deps.activity = None
        self.assertEqual(self.w.read("sender"), (503, "activity_unavailable"))


@unittest.skipUnless(boto3, "needs boto3 and moto")
class ActivityOnDynamoDB(Activity):
    def store(self):
        aws = mock_aws()
        aws.start()
        self.addCleanup(aws.stop)
        client = boto3.client("dynamodb", region_name="us-east-1")
        ds.create_table(client, "events")
        return ds.DynamoDBStore(client, "events")

    def test_the_key_it_is_found_by_stays_inside_the_store(self):
        self.assertNotIn("about", self.w.store.get(self.w.choose("sender")))


class Deployed(unittest.TestCase):
    @unittest.skipUnless(boto3, "needs boto3 and moto")
    def test_as_it_is_put_together(self):
        import app
        with mock_aws():
            deps = app.build_deps(ddb=boto3.client("dynamodb", region_name="us-east-1"), s3=None, events_table="e", state_table="s", bucket="b",
                                  dictionary=s.DICTIONARY, requests_table="r", registry_table="t", owner="ent_" + "0" * 26, system="ent_" + "1" * 26)
        self.assertIs(deps.activity._desk, deps.desk)
        self.assertIs(deps.activity._directory, deps.desk._registry)
        self.assertIn("getActivity", {o.operation_id for o in app.OPERATIONS})

    def test_the_templates_make_the_index_and_let_the_api_use_it(self):
        folder = s.os.path.join(s.HERE, "..", "..", "..", "config", "implementation_guides", "aws", "sam")
        with open(s.os.path.join(folder, "events-table-template.yaml"), encoding="utf-8") as f:
            index = f.read().split("- IndexName: about-index")[1].split("StreamSpecification")[0]
        self.assertLess(index.index("AttributeName: about, KeyType: HASH"), index.index("AttributeName: event_id, KeyType: RANGE"))
        with open(s.os.path.join(folder, "template.yaml"), encoding="utf-8") as f:
            [allowed] = [x for x in f.read().split("- Sid: ") if x.startswith("EventsAboutOneParty")]
        self.assertIn("Action: dynamodb:Query\n", allowed)
        self.assertIn("table/${EventsTableName}/index/about-index", allowed)


if __name__ == "__main__":
    unittest.main()
