"""Suspending and giving back, on the tables as they are made."""
import contextlib
import io
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import idmint
import registry as rg
import standing

try:
    import boto3
    from moto import mock_aws
except ImportError:  # pragma: no cover
    boto3 = None

ADDR = "ann@supplier.example"


@unittest.skipIf(boto3 is None, "needs boto3 and moto")
class Moving(unittest.TestCase):
    def setUp(self):
        import dynamodb_store
        aws = mock_aws()
        aws.start()
        self.addCleanup(aws.stop)
        self.client = boto3.client("dynamodb", region_name="us-east-1")
        dynamodb_store.create_table(self.client, "events")
        rg.DynamoItems.create_table(self.client, "registry")
        self.people = rg.Registry(rg.DynamoItems(self.client, "registry"), b"the real key")
        self.tsid = self.people.add_trusted_sender("accepted")
        self.people.bind(ADDR, self.tsid, added_by="contact", confirmed=True)
        self.system = idmint.mint_entity_id()

    def run_it(self, what, tsid=None):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = standing.main([what, tsid or self.tsid, "--registry", "registry", "--events", "events", "--system", self.system], self.client)
        return code, out.getvalue()

    def logged(self):
        items = self.client.scan(TableName="events")["Items"]
        return [json.dumps(i) for i in items if i.get("type", {}).get("S") == "RegistrationStatusChanged"]

    def test_suspended_and_given_back_and_logged(self):
        self.assertTrue(self.people.in_good_standing(ADDR))
        self.assertEqual(self.run_it("suspend")[0], 0)
        self.assertEqual((self.people.status(self.tsid), self.people.in_good_standing(ADDR)), ("suspended", False))
        self.assertEqual(self.run_it("reinstate")[0], 0)
        self.assertTrue(self.people.in_good_standing(ADDR))
        self.assertEqual(len(self.logged()), 2)
        self.assertNotIn("supplier", "".join(self.logged()))

    def test_only_what_makes_sense(self):
        ended = self.people.add_trusted_sender("revoked")
        for what, tsid in (("reinstate", self.tsid), ("suspend", ended), ("reinstate", ended), ("suspend", "0" * 26)):
            code, said = self.run_it(what, tsid)
            self.assertEqual((code, said[:8]), (1, "Not done"))
        self.assertEqual(self.logged(), [])


if __name__ == "__main__":
    unittest.main()
