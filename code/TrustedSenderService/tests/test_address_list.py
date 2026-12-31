"""The one place to look at an address and to change what only a person of the Host's may, on the tables as the stack names them."""
import contextlib
import io
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import address_list
import idmint
import policy_adapter as pa
import policy_stores as ps
import registry as rg

try:
    import boto3
    from moto import mock_aws
except ImportError:  # pragma: no cover
    boto3 = None

SAM = "sam@news.elsewhere.example"


class Session:
    """The real clients of moto, and a stack that says how the tables are called."""

    def __init__(self, owner, system):
        self.owner, self.system = owner, system

    def client(self, name):
        return self if name == "cloudformation" else boto3.client(name, region_name="us-east-1")

    def describe_stacks(self, StackName):
        return {"Stacks": [{"Parameters": [{"ParameterKey": k, "ParameterValue": v} for k, v in
                                           (("OwnerEntityId", self.owner), ("SystemEntityId", self.system), ("EventsTableName", "events"))],
                            "Outputs": [{"OutputKey": k + "Name", "OutputValue": v} for k, v in (("RegistryTable", "registry"), ("RequestsTable", "requests"),
                                                                                                 ("StateTable", "state"), ("PolicyBucket", "specs"))]
                            + [{"OutputKey": "AddressHashKeyArn", "OutputValue": "key"}]}]}


@unittest.skipIf(boto3 is None, "needs boto3 and moto")
class ByHand(unittest.TestCase):
    def setUp(self):
        import dynamodb_store
        import oauth_clients
        aws = mock_aws()
        aws.start()
        self.addCleanup(aws.stop)
        self.session = Session(idmint.mint_entity_id(), idmint.mint_entity_id())
        self.db = self.session.client("dynamodb")
        self.session.client("secretsmanager").create_secret(Name="key", SecretString="k" * 64)
        self.session.client("s3").create_bucket(Bucket="specs")
        dynamodb_store.create_table(self.db, "events")
        oauth_clients.create_table(self.db, "state")
        for name in ("registry", "requests"):
            rg.DynamoItems.create_table(self.db, name)
        self.book = address_list.connect(self.session, "ts-api")
        self.people, self.states = self.book.people, self.book.states

    def run_it(self, what, address=SAM):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = address_list.main([what, address, "--stack", "ts-api"], self.session)
        said = dict(line.strip().split("  ", 1) for line in out.getvalue().splitlines() if line.startswith("  "))
        return (code, {k: v.strip() for k, v in said.items()}) if said else (code, out.getvalue().strip())

    def events(self, kind):
        return [json.dumps(i) for i in self.db.scan(TableName="events")["Items"] if i.get("type", {}).get("S") == kind]

    def close(self, address=SAM):
        request = idmint.mint_event_id()[0]
        for message, sender in (("reported", address), ("another", address)):
            self.states.decided(message, 1, "e", "allow", "r", self.people.sender_key(sender))
        self.states.hold("reported", request)
        self.states.close("reported", request)

    def test_nothing_is_known_and_looking_changes_that_for_nobody(self):
        self.assertEqual(self.run_it("show"), (0, {"good standing": "no", "on the lists": "no", "closed": "no", "stopped": "no", "limited": "no"}))
        self.assertIsNone(self.people.find(SAM))
        self.assertEqual(self.run_it("show", "no address")[0], 1)

    def test_everything_that_counts_is_shown(self):
        policy = pa.AddressPolicy(allow=[SAM], block=["@news.elsewhere.example"], hold=["@example.example"], entries=[
            {"action": "block", "value": "@elsewhere.example", "includeSubdomains": True, "reason": "r"},
            {"action": "block", "value": "@other.example", "includeSubdomains": True, "reason": "r"},
            {"action": "hold", "value": "other@news.elsewhere.example", "reason": "r"}])
        for n, written in enumerate((policy, pa.hashed(policy, self.people.list_value))):                 # as an older version kept it, and as it is kept now
            sha = ps.S3SpecStore(self.session.client("s3"), "specs").put(written)
            ps.DynamoPolicyHeads(self.db, "state").advance(self.session.owner, "addresses", idmint.mint_event_id(1_796_000_000_000 + n)[0], sha)
            self.assertEqual(self.run_it("show", " Sam@News.Elsewhere.example ")[1]["on the lists"], "allow, the address, block, its domain, block, its domain")
        tsid = self.people.add_trusted_sender("accepted")
        self.people.bind(SAM, tsid, added_by="contact", confirmed=True)
        self.book.limits._items.put((f"LIMIT#{self.people.entity_of(tsid)}", "CHANNEL#sms#r", {"request": "r", "limit": "CHANNEL#sms"}),
                                    (f"LIMIT#{self.people.entity_of(tsid)}", "VIA#*#r", {"request": "r", "limit": "VIA#*"}))
        shown = self.run_it("show")[1]
        self.assertEqual((shown["good standing"], shown["limited"]), ("yes", "no sms, not through any intermediary"))

    def test_stopped_and_resumed(self):
        self.assertEqual(self.run_it("stop")[1]["stopped"], "owner")
        self.assertEqual((self.run_it("resume")[1]["stopped"], self.run_it("resume")[1]["stopped"], len(self.events("SuppressionChanged"))), ("no", "no", 2))
        for reason in ("unsubscribe", "complaint", "bounce"):
            self.book.stops.stop(self.people.find(SAM), idmint.mint_event_id()[0], reason)
            self.assertEqual(self.run_it("show")[1]["stopped"], reason)
            self.assertEqual(self.run_it("resume")[1]["stopped"], "no", reason)

    def test_reopening_opens_the_address_and_not_what_was_reported(self):
        self.close()
        self.assertNotEqual(self.run_it("show")[1]["closed"], "no")
        self.assertEqual((self.states.now("reported"), self.states.now("another")), ("block", "block"))
        self.assertEqual(self.run_it("reopen")[1]["closed"], "no")
        self.assertEqual((self.states.now("reported"), self.states.now("another")), ("block", "allow"))
        [event] = self.events("SuppressionChanged")
        self.assertIn("reopened", event)
        self.assertNotIn("elsewhere", event)
        self.close()                                                                                      # and closed again by the next complaint
        self.assertEqual(self.states.now("another"), "block")

    def test_reopening_what_was_not_closed_logs_nothing(self):
        self.run_it("reopen")
        self.assertEqual(self.events("SuppressionChanged"), [])

    def test_resuming_the_hosts_mail_does_not_open_a_closed_address(self):
        self.close()
        self.assertNotEqual(self.run_it("resume")[1]["closed"], "no")

    def test_no_table_holds_the_address(self):
        self.close()
        for what in ("stop", "resume", "reopen", "stop"):
            self.run_it(what)
        for table in ("registry", "requests", "events", "state"):
            self.assertNotIn("elsewhere", json.dumps(self.db.scan(TableName=table)["Items"]), table)


class Written(unittest.TestCase):
    def test_a_hash_is_recognised_by_both_and_hashed_once(self):
        people = rg.Registry(rg.MemoryItems(), b"k" * 32)
        for value in (SAM, "@elsewhere.example"):
            written = people.list_value(value)
            self.assertTrue(rg.HASHED.fullmatch(written) and pa.HASHED.fullmatch(written), written)
            self.assertEqual((people.list_value(written), people.list_value(value.upper())), (written, written))
        self.assertNotEqual(people.list_value("@elsewhere.example"), rg.Registry(rg.MemoryItems(), b"j" * 32).list_value("@elsewhere.example"))
        self.assertEqual(people.list_value(SAM), people.sender_key(SAM))                                  # one hash for an address, on a list or in a complaint


if __name__ == "__main__":
    unittest.main()
