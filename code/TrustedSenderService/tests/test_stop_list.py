"""Looking at the stop list, and stopping and resuming by hand, on the tables as they are made."""
import contextlib
import io
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import idmint
import registry as rg
import stop_list

try:
    import boto3
    from moto import mock_aws
except ImportError:  # pragma: no cover
    boto3 = None

ADDR = "sam@elsewhere.example"


@unittest.skipIf(boto3 is None, "needs boto3 and moto")
class ByHand(unittest.TestCase):
    def setUp(self):
        import dynamodb_store
        aws = mock_aws()
        aws.start()
        self.addCleanup(aws.stop)
        self.client, self.secrets = (boto3.client(n, region_name="us-east-1") for n in ("dynamodb", "secretsmanager"))
        self.secrets.create_secret(Name="key", SecretString="k" * 64)
        dynamodb_store.create_table(self.client, "events")
        rg.DynamoItems.create_table(self.client, "registry")
        self.people, self.system = rg.Registry(rg.DynamoItems(self.client, "registry"), b"k" * 64), idmint.mint_entity_id()

    def run_it(self, what, address=ADDR):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = stop_list.main([what, address, "--registry", "registry", "--events", "events", "--system", self.system, "--hash-key-secret", "key"],
                                  self.client, self.secrets)
        return code, out.getvalue().strip()

    def changes(self):
        items = [i for i in self.client.scan(TableName="events")["Items"] if i.get("type", {}).get("S") == "SuppressionChanged"]
        return len(items)

    def test_stopped_shown_resumed(self):
        self.assertEqual(self.run_it("show"), (0, "Not stopped."))
        self.assertEqual(self.people.find(ADDR), None)                                       # looking makes nobody known
        self.assertRegex(self.run_it("stop", " Sam@Elsewhere.example ")[1], "^Stopped since .*reason: owner")
        self.assertRegex(self.run_it("show")[1], "^Stopped since")
        self.assertEqual((self.run_it("resume"), self.run_it("resume"), self.changes()), ((0, "Not stopped."), (0, "Not stopped."), 2))

    def test_it_resumes_whatever_the_reason_was(self):
        import stops
        listed = stops.Stops(self.people, None, self.system)
        for reason in ("unsubscribe", "complaint", "bounce"):
            listed.log = lambda *a, **k: None
            listed.stop(self.people.resolve_or_create(ADDR), idmint.mint_event_id()[0], reason)
            self.assertEqual(self.run_it("resume"), (0, "Not stopped."), reason)

    def test_resuming_who_was_never_stopped_changes_nothing(self):
        self.people.resolve_or_create(ADDR)
        self.assertEqual((self.run_it("resume"), self.changes()), ((0, "Not stopped."), 0))
        self.assertEqual(self.run_it("stop", "no address")[0], 1)


if __name__ == "__main__":
    unittest.main()
