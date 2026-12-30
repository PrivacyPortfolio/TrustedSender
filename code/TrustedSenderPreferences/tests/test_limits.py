"""Limits: a TrustedSender's instruction is in force when it is answered, nobody can refuse it, and the sending code keeps it."""
import json
import unittest

import support as s
import app
import limit_routes
import limits
import registry as rg
import request_routes
import test_request_routes as base

try:
    import boto3
    from moto import mock_aws
except ImportError:  # pragma: no cover
    boto3 = None

LISTED = {"Example Mail Service": "ses", "Other Post": "other"}


class World(base.Desk):
    def __init__(self):
        super().__init__()
        self.use(LISTED)

    def use(self, listed):
        self.kept = limits.Limits(self.service, self.items, self.org, self.system, listed, self.registry)
        self.desk._limits = self.deps.limits = self.kept
        self.router = s.Router([*request_routes.OPERATIONS, *limit_routes.OPERATIONS], self.deps)

    def limit(self, who="sender", **what):
        return self.ask(who, "LimitProcessing", **what)

    def read(self, who, **query):
        return self.req(who, "GET", "/trusted-sender/limits", query=query)


class Limiting(unittest.TestCase):
    def setUp(self):
        self.w = World()

    def test_it_is_done_when_it_is_answered(self):
        r = self.w.limit(channels=["sms", "voice"])
        self.assertEqual((r.status, r.body["status"], r.body["outcome"]), (200, "done", "applied"))
        self.assertEqual(set(self.w.read("sender").body["channels"]), {"sms", "voice"})
        self.assertEqual(self.w.list("owner", waiting_on="owner"), [])
        self.assertEqual(sorted(e["evidence"]["scope"] for e in self.w.events("SuppressionChanged")), ["sms", "voice"])
        for e in self.w.events("SuppressionChanged"):
            self.assertEqual((e["evidence"]["change"], e["evidence"]["causeEventId"], e["subject"]), ("stopped", r.body["requestId"], self.w.sender))
        self.assertEqual(self.w.events("RequestRecorded")[0]["evidence"]["waitingOn"], "nobody")
        self.assertTrue(all(row["logged"] for row in self.w.kept._rows(self.w.sender)), "the log is not asked again once its keys have expired")
        self.assertEqual([e["evidence"]["decidedBy"] for e in self.w.events("RequestStatusChanged")], ["rule", "rule"])

    def test_the_owner_cannot_refuse_it(self):
        r = self.w.limit(channels=["sms"])
        for who in ("owner", "helper"):
            self.assertIn(self.w.answer(who, r.body["requestId"], "refused", reason="no").body["code"], ("not_a_question", "not_yours_to_answer"))
        self.assertEqual(self.w.answer("owner", r.body["requestId"], "refused", reason="no").body["code"], "not_a_question")

    def test_it_is_for_the_one_who_gave_it(self):
        self.w.limit(channels=["sms"])
        self.assertEqual(self.w.read("sender2").body["channels"], {})
        self.assertTrue(self.w.kept.against(self.w.sender, "sms"))
        self.assertIsNone(self.w.kept.against(self.w.sender, "email"))
        self.assertIsNone(self.w.kept.against(self.w.sender2, "sms"))

    def test_an_intermediary_by_name_however_it_is_written(self):
        r = self.w.limit(intermediaries=["example  mail SERVICE"])
        self.assertEqual(r.body["status"], "done")
        self.assertEqual(list(self.w.read("sender").body["intermediaries"]), ["Example Mail Service"])
        self.assertTrue(self.w.kept.against(self.w.sender, "email", "ses"))
        self.assertIsNone(self.w.kept.against(self.w.sender, "email", "other"))
        for unknown in ("new-one", None):
            self.assertTrue(self.w.kept.against(self.w.sender, "email", unknown), "it might be the one")
        self.assertIsNone(self.w.kept.against(self.w.sender2, "email", None))

    def test_all_of_them(self):
        self.w.limit(allIntermediaries=True)
        self.assertTrue(self.w.read("sender").body["allIntermediaries"])
        for vendor in ("ses", "other", "new-one", None):
            self.assertTrue(self.w.kept.against(self.w.sender, "email", vendor))

    def test_renaming_one_in_the_list_does_not_end_the_limit(self):
        self.w.limit(intermediaries=["Example Mail Service"])
        self.w.use({"Example Mail Service, Inc.": "ses", "Other Post": "other"})
        self.assertTrue(self.w.kept.against(self.w.sender, "email", "ses"))
        self.assertIsNone(self.w.kept.against(self.w.sender, "email", "other"))

    def test_what_cannot_be_kept_is_not_promised(self):
        r = self.w.limit(channels=["sms"], intermediaries=["Somebody Else"])
        self.assertEqual((r.status, r.body["code"]), (400, "not_listed"))
        self.assertIn("Example Mail Service, Other Post", r.body["message"])
        self.assertEqual(self.w.limit(allIntermediaries=False).status, 400)
        self.assertEqual(self.w.read("sender").body["channels"], {})
        self.assertEqual(self.w.events("RequestRecorded"), [])

    def test_twice_is_once(self):
        first = self.w.limit(channels=["sms"])
        again = self.w.limit(channels=["sms", "voice"])
        self.assertEqual(again.body["status"], "done")
        self.assertEqual(self.w.read("sender").body["channels"]["sms"]["requestId"], first.body["requestId"])
        self.assertEqual(len(self.w.events("SuppressionChanged")), 2)

    def test_a_crash_is_finished_by_the_same_request(self):
        real, self.w.kept.run = self.w.kept.run, lambda *a: (_ for _ in ()).throw(RuntimeError("down"))
        self.assertEqual(self.w.limit(key="k", channels=["sms"]).status, 500)
        self.w.kept.run = real
        self.assertEqual(self.w.ask("sender", "LimitProcessing", key="k", channels=["sms"]).body["status"], "done")
        self.assertTrue(self.w.kept.against(self.w.sender, "sms"))

    def test_a_crash_before_the_first_step_too(self):
        real, self.w.desk._step = self.w.desk._step, lambda *a, **k: (_ for _ in ()).throw(RuntimeError("down"))
        self.assertEqual(self.w.limit(key="k", channels=["sms"]).status, 500)
        self.w.desk._step = real
        self.assertEqual(self.w.ask("sender", "LimitProcessing", key="k", channels=["sms"]).body["status"], "done")

    def test_it_is_in_force_even_if_the_log_is_down(self):
        real = self.w.service.process_event

        def down(event, **k):
            if event["type"] == "SuppressionChanged":
                raise RuntimeError("down")
            return real(event, **k)
        self.w.service.process_event = down
        self.assertEqual(self.w.limit(key="k", channels=["sms", "voice"]).status, 500)
        self.assertTrue(self.w.kept.against(self.w.sender, "sms") and self.w.kept.against(self.w.sender, "voice"))
        self.w.service.process_event = real
        self.w.ask("sender", "LimitProcessing", key="k", channels=["sms", "voice"])
        self.assertEqual(len(self.w.events("SuppressionChanged")), 2)

    def test_the_same_action_asked_of_a_trusted_sender_is_still_a_request(self):
        r = self.w.ask("owner", "LimitProcessing", to=self.w.ts, channels=["sms"])
        self.assertEqual(r.body["status"], "open")
        self.assertEqual(self.w.answer("sender", r.body["requestId"], "refused", reason="no").body["status"], "refused")
        self.assertEqual(self.w.read("sender").body["channels"], {})
        self.assertEqual(self.w.limit("recipient", channels=["sms"]).body["status"], "open")

    def test_who_may_read(self):
        self.w.limit(channels=["sms"])
        self.assertEqual(set(self.w.read("helper", trusted_sender=self.w.ts).body["channels"]), {"sms"})
        self.assertEqual(self.w.read("sender").body["listed"], sorted(LISTED))
        self.assertEqual(self.w.read("sender2", trusted_sender=self.w.ts).status, 403)
        self.assertEqual(self.w.read("recipient").status, 403)
        self.assertEqual(self.w.read("owner", trusted_sender="bad id").status, 400)
        self.assertEqual(self.w.read("owner", other="x").status, 400)
        self.assertEqual(self.w.read("owner", trusted_sender="0" * len(self.w.ts)).status, 404)
        self.w.deps.limits = None
        self.assertEqual(self.w.read("sender").status, 503)

    def test_the_log_does_not_name_the_intermediary(self):
        self.w.limit(intermediaries=["Example Mail Service"])
        self.assertNotIn("Example Mail", json.dumps(list(self.w.store._events.values()), default=str))


class TheList(unittest.TestCase):
    def test_how_it_is_written(self):
        self.assertEqual(limits.parse_intermediaries(" Example Mail Service=ses; Other Post = other ;"), LISTED)
        self.assertEqual(limits.parse_intermediaries(""), {})
        for bad in ("ses", "=ses", "A=", "A=b=c", "A=x;a=y", "A=x;B=x"):
            with self.assertRaises(ValueError, msg=bad):
                limits.parse_intermediaries(bad)


if boto3 is not None:
    class LimitingOnDynamo(Limiting):
        def setUp(self):
            mock = mock_aws()
            mock.start()
            self.addCleanup(mock.stop)
            client = boto3.client("dynamodb", region_name="us-east-1", aws_access_key_id="x", aws_secret_access_key="x")
            rg.DynamoItems.create_table(client, "requests")
            before, base.NEW_ITEMS = base.NEW_ITEMS, lambda: rg.DynamoItems(client, "requests")
            self.addCleanup(setattr, base, "NEW_ITEMS", before)
            super().setUp()

        def test_the_deployed_app_keeps_them(self):
            with open(app.__file__.replace("app.py", "../data-dictionary/dictionary.source.json"), encoding="utf-8") as f:
                deps = app.build_deps(ddb=self.w.items.client, s3=None, events_table="events", state_table="state", bucket="b", dictionary=json.load(f),
                                      requests_table="requests", registry_table="registry", owner="ent_a", system="ent_b", intermediaries=LISTED)
            self.assertIs(deps.desk._limits, deps.limits)
            self.assertEqual((deps.limits._listed, deps.limits._items.table), (LISTED, "requests"))
            self.assertIn("getLimits", [o.operation_id for o in app.OPERATIONS])


if __name__ == "__main__":
    unittest.main()
