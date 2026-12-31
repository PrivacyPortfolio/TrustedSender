"""A message of the Host's own that waits because of a stop word: a person looks at it and lets it go. No agent can, and no TrustedSender hears of it."""
import contextlib
import io
import json
import os
import unittest
from unittest import mock

import boto3
from moto import mock_aws

import support as s
import carry_out
import held_mail
import messages
import request_desk
import test_request_routes as base
import transport_adapter as ta
import message_routes

PATH = "/trusted-sender/messages"


class World(base.Desk):
    def __init__(self, s3):
        super().__init__()
        self.s3, self.held = s3, held_mail.HeldMail(self.items, s3, "kept", clock_ms=self.clock)
        self.states = messages.ms.MessageStates(self.items)
        self.deps.messages = messages.Messages(self.service, self.store, self.states, self.org, s.rg.Directory(self.registry.items), s3=s3, system=self.system,
                                               clock_ms=self.clock, held=self.held)
        self.deps.desk = self.desk = request_desk.RequestDesk(
            self.service, self.items, self.org, self.system, s.DICTIONARY["requests"]["statuses"], registry=self.registry, clock_ms=self.clock, mail=self.deps.messages,
            carriers={"ReleaseMessage": carry_out.Releases(self.service, self.store, self.states, self.org, self.system, self.held)})
        self.router = s.Router([*base.request_routes.OPERATIONS, *message_routes.OPERATIONS], self.deps)

    def waits(self, text="the biopsy"):
        self.n += 1
        message = s.idmint.mint_event_id()[0] if hasattr(s, "idmint") else base.idmint.mint_event_id()[0]
        request = ta.SendRequest(task_id="t", message_id=message, idempotency_key=message, sender="me@host.example", to=["ann@shop.example"], subject="Hello", text=text)
        return self.held.hold(request, {"program": False, "asked": False, "template": None, "filled": None}, "stop-word", lambda: self.service.process_event({
            "type": "SendWithheld", "idempotency_key": f"w{self.n}", "actor_type": "system", "actor": self.system, "acted_for": self.system, "message": message,
            "evidence": {"reason": "stop-word"}}, principal=s.tss.Principal(self.system, "system"))["event_id"])

    def copy(self, who, event_id, **query):
        r = self.req(who, "GET", f"{PATH}/{event_id}/copy", query=query)
        return r.body if r.status == 200 else (r.status, r.body["code"])


class Waiting(unittest.TestCase):
    def setUp(self):
        aws = mock_aws()
        aws.start()
        self.addCleanup(aws.stop)
        s3 = boto3.client("s3", region_name="us-east-1")
        s3.create_bucket(Bucket="kept")
        s3.put_bucket_versioning(Bucket="kept", VersioningConfiguration={"Status": "Enabled"})
        self.w = World(s3)

    def left(self):
        found = self.w.s3.list_object_versions(Bucket="kept")
        return len(found.get("Versions", [])), len(found.get("DeleteMarkers", []))

    def test_the_host_in_person_looks_and_lets_it_go(self):
        m = self.w.waits()
        got = self.w.copy("owner", m)
        self.assertEqual((got["to"], got["subject"], got["text"]), (["ann@shop.example"], "Hello", "the biopsy"))
        [e] = self.w.events("RecordAccessed")
        self.assertEqual((e["evidence"]["recordEventId"], e["subject"]), (m, self.w.person))
        self.assertEqual(self.w.ask("owner", "ReleaseMessage", event_id=m).body["status"], "done")
        [e] = self.w.events("MessageReleased")
        self.assertEqual((e["evidence"]["withheldEventId"], "emailReceivedEventId" in e["evidence"], e["actor"], e["actor_type"]), (m, False, self.w.person, "human"))
        self.assertEqual((self.w.held.state(m), self.w.copy("owner", m)), ("released", (409, "not_held")))
        self.assertEqual(self.w.ask("owner", "ReleaseMessage", event_id=m).body["status"], "done")
        self.assertEqual(len(self.w.events("MessageReleased")), 1)
        self.assertNotIn("iopsy", json.dumps(list(self.w.store._events.values())) + json.dumps(self.w.logs))

    def test_no_agent_can_whatever_its_role(self):
        m = self.w.waits()
        trusted = (self.w.client("owner"), "agent", self.w.org)
        self.assertEqual(self.w.copy(trusted, m), (403, "a_person_looks"))
        r = self.w.ask(trusted, "ReleaseMessage", event_id=m)
        self.assertEqual((r.status, r.body.get("status")), (202, "open"), r.body)
        other = (self.w.client("owner"), "agent", self.w.org)
        self.assertEqual(self.w.answer(other, r.body["requestId"], "accepted").status, 403)
        self.assertEqual(self.w.held.state(m), "waiting")
        with self.assertRaises(carry_out.NotDone):
            self.w.desk._carriers["ReleaseMessage"].run("ReleaseMessage", {"event_id": m}, "r", s.tss.Principal(trusted[0], "agent"))
        self.assertEqual(self.w.answer("owner", r.body["requestId"], "accepted").body["status"], "done")
        self.assertEqual(self.w.held.state(m), "released")

    def test_a_decision_maker_that_says_yes_to_agents_does_not_help(self):
        class Yes:
            def decide(self, ask):
                return request_desk.permissions.Answer(request_desk.permissions.YES, "rule:x")
        self.w.desk._decider = Yes()
        m = self.w.waits()
        self.assertEqual(self.w.ask((self.w.client("owner"), "agent", self.w.org), "ReleaseMessage", event_id=m).body["status"], "open")
        self.assertEqual(self.w.held.state(m), "waiting")

    def test_a_trusted_sender_and_a_lesser_role_learn_nothing(self):
        m = self.w.waits()
        self.assertEqual(self.w.copy("sender", m), (404, "unknown_message"))
        r = self.w.ask("sender", "ReleaseMessage", event_id=m)
        self.assertEqual((r.status, r.body["code"]), (404, "unknown_message"))
        self.assertEqual(self.w.copy((self.w.client("manager"), "human", self.w.org), m), (403, "forbidden"))
        self.assertEqual(self.w.held.state(m), "waiting")

    def test_a_dropped_one_is_gone(self):
        m = self.w.waits()
        self.assertEqual(self.w.held.end(m, "dropped"), "dropped")
        r = self.w.ask("owner", "ReleaseMessage", event_id=m)
        self.assertEqual((r.status, r.body["code"]), (409, "dropped"))
        self.assertEqual(self.left(), (0, 0))                                                         # no older version stays behind

    def test_the_tool(self):
        outer = self

        class Session:
            def client(self, name):
                class Cloud:
                    def describe_stacks(self, StackName):
                        return {"Stacks": [{"Outputs": [{"OutputKey": "RequestsTableName", "OutputValue": "t"}, {"OutputKey": "PolicyBucketName", "OutputValue": "kept"}]}]}
                return Cloud() if name == "cloudformation" else outer.w.s3

        def run(*argv):
            out = io.StringIO()
            with mock.patch.object(s.rg, "DynamoItems", lambda *a: outer.w.items), contextlib.redirect_stdout(out):
                code = held_mail.main([*argv, "--stack", "x"], Session())
            return code, out.getvalue()
        with mock.patch.object(held_mail.time, "time_ns", lambda: self.w.clock.ms * 1_000_000):
            a, b = self.w.waits(), self.w.waits()
            code, said = run("waiting")
            self.assertEqual((code, a in said, b in said, "stop-word" in said, "iopsy" in said), (0, True, True, True, False))
            self.assertIn("the biopsy", run("show", a)[1])
            self.assertEqual((run("drop", a)[0], run("drop", a)[0], run("show", a)[0], run("drop", "none")[0]), (0, 0, 1, 1))
            self.w.held.end(b, "released")
            self.assertEqual(run("drop", b), (1, "Too late: somebody let it go already.\n"))


if __name__ == "__main__":
    unittest.main()
