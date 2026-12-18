"""replay_policy.py on mocked AWS, using the same world as test_applier_app: the real API, applier and stores, and a fake
Mail Manager. Proves the script finds the right changes, applies them in the stream's order, stops where the stream would
retry, and says nothing it should not. Skips without boto3 and moto."""
import datetime
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))

from test_applier_app import AppliedWorld, boto3  # noqa: E402  (puts the other paths on sys.path)

if boto3 is not None:
    import idmint
    import policy_adapter as pa
    import replay_policy
    from test_mailmanager_policy_adapter import client_error


@unittest.skipIf(boto3 is None, "needs boto3 and moto")
class ReplayTests(AppliedWorld, unittest.TestCase):
    def setUp(self):
        super().setUp()
        self.a = self.put(["a@x.example"], "k1", **{"If-None-Match": "*"})
        self.b = self.put(["b@x.example"], "k2", **{"If-Match": f'"{self.a["etag"]}"'})
        self.c = self.put(["c@x.example"], "k3", **{"If-Match": f'"{self.b["etag"]}"'})
        self.ids = [x["event_id"] for x in (self.a, self.b, self.c)]
        self.lines = []

    def run_main(self, *argv):
        return replay_policy.main(list(argv), build=lambda: (self.applier, self.store), ddb=self.ddb, events_table="events",
                                  out=self.lines.append)

    def outcomes(self):
        return [e["evidence"]["outcome"] for e in sorted(self.applied_events(), key=lambda e: e["evidence"]["changedEventId"])]

    def test_it_finds_every_change_the_gateway_never_got_oldest_first(self):
        self.assertEqual(replay_policy.find_unapplied(self.ddb, "events"), self.ids)

    def test_a_change_the_stream_already_applied_is_not_listed(self):
        self.applier_handler(self.stream_event(self.a["event_id"]))
        self.assertEqual(replay_policy.find_unapplied(self.ddb, "events"), self.ids[1:])

    def test_an_applied_event_from_another_gateway_does_not_count(self):
        self.ddb.put_item(TableName="events", Item={
            "pk": {"S": "EVENT#other"}, "event_id": {"S": "other"}, "type": {"S": pa.APPLIED},
            "evidence": {"M": {"changedEventId": {"S": self.ids[0]}, "implementation": {"S": "some-other-gateway"}}}})
        self.assertEqual(replay_policy.find_unapplied(self.ddb, "events"), self.ids)

    def test_a_dry_run_changes_nothing_anywhere(self):
        self.assertEqual(self.run_main(), 0)
        self.assertEqual([l for l in self.lines if l.startswith("would apply ")][:3], [f"would apply {i} (addresses)" for i in self.ids])
        self.assertEqual((self.fake.calls, self.applied_events()), ([], []))

    def test_apply_does_what_the_stream_would_have_done(self):
        self.assertEqual(self.run_main("--apply"), 0)
        self.assertEqual(self.outcomes(), ["applied"] * 3)                  # oldest first: each change gets its own outcome
        self.assertEqual(self.fake.members, ["c@x.example"])
        self.assertEqual(replay_policy.find_unapplied(self.ddb, "events"), [])
        self.lines.clear()
        self.assertEqual(self.run_main("--apply"), 0)
        self.assertEqual(self.lines, ["nothing to replay: every MailPolicyChanged has a MailPolicyApplied"])

    def test_a_transient_error_stops_the_run_where_the_stream_would_retry(self):
        self.run_main("--apply", "--event-id", self.ids[0])
        self.fake.fail = client_error("ThrottlingException")
        self.lines.clear()
        self.assertEqual(self.run_main("--apply"), 2)
        self.assertEqual(len(self.applied_events()), 1)                     # nothing after the failure was touched
        self.assertTrue(self.lines[0].startswith(f"stopped at {self.ids[1]} (addresses)"), self.lines)
        self.assertIn("2 left", self.lines[0])
        self.fake.fail = None
        self.assertEqual(self.run_main("--apply"), 0)
        self.assertEqual(self.fake.members, ["c@x.example"])

    def test_a_change_that_cannot_be_applied_is_reported_and_the_run_goes_on(self):
        self.s3.delete_object(Bucket="specs", Key=f"policies/addresses/{self.b['etag']}.json")
        self.assertEqual(self.run_main("--apply"), 3)
        self.assertIn(f"{self.ids[1]} (addresses): failed, spec_not_found", self.lines)
        self.assertEqual(self.outcomes(), ["applied", "failed", "applied"])
        self.assertEqual(self.fake.members, ["c@x.example"])

    def test_one_named_change_can_be_replayed_and_only_a_changed_event_will_do(self):
        self.assertEqual(self.run_main("--apply", "--event-id", self.ids[0]), 0)
        self.assertEqual(self.outcomes(), ["applied"])
        applied_id = self.applied_events()[0]["event_id"]
        for bad in (applied_id, idmint.mint_event_id()[0]):
            self.lines.clear()
            self.assertEqual(self.run_main("--apply", "--event-id", bad), 1)
            self.assertEqual(self.lines, [f"{bad}: not a MailPolicyChanged in this table"])
        self.assertEqual(len(self.applied_events()), 1)

    def test_since_keeps_only_events_from_that_moment(self):
        ms = idmint.event_id_time_ms(self.ids[1])
        day = (datetime.datetime(1970, 1, 1, tzinfo=datetime.timezone.utc) + datetime.timedelta(milliseconds=ms)).isoformat()
        bound = replay_policy.since_bound(day)
        self.assertLessEqual(bound, self.ids[1])
        self.assertGreater(bound, idmint.mint_event_id(ms - 1)[0])
        self.assertEqual(replay_policy.find_unapplied(self.ddb, "events", since=bound), self.ids[1:])

    def test_too_many_is_a_stop_not_a_flood(self):
        self.assertEqual(self.run_main("--apply", "--max", "2"), 1)
        self.assertIn("3 changes are unapplied, more than --max 2", self.lines[0])
        self.assertEqual((self.fake.calls, self.applied_events()), ([], []))

    def test_the_output_holds_no_address(self):
        self.run_main()
        self.run_main("--apply")
        self.assertTrue(self.lines)
        self.assertFalse([l for l in self.lines if "@" in l])


if __name__ == "__main__":
    unittest.main()
