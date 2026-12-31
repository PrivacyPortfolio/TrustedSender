"""The whole API on mocked AWS: events and state in DynamoDB, specs in S3, built the way app.build_deps builds them.
Proves the wiring and that the pieces agree with each other, not that AWS behaves. Skips without boto3 and moto."""
import json
import unittest

import support as s
import app
import dynamodb_store
import oauth_clients
import policy_adapter as pa
import representation_store as rs

try:
    import boto3
    from moto import mock_aws
except ImportError:
    boto3 = None


@unittest.skipIf(boto3 is None, "needs boto3 and moto")
class FullStackTests(unittest.TestCase):
    def setUp(self):
        self.mock = mock_aws()
        self.mock.start()
        self.ddb = boto3.client("dynamodb", region_name="us-east-1")
        self.s3 = boto3.client("s3", region_name="us-east-1")
        dynamodb_store.create_table(self.ddb, "events")
        oauth_clients.create_table(self.ddb, "state")
        self.s3.create_bucket(Bucket="specs")
        self.clock = s.Clock()
        s.rg.DynamoItems.create_table(self.ddb, "registry")
        self.people = s.rg.Registry(s.rg.DynamoItems(self.ddb, "registry"), b"k")
        self.logs, org = [], s.idmint.mint_entity_id()
        self.deps = app.build_deps(ddb=self.ddb, s3=self.s3, events_table="events", state_table="state", bucket="specs",
                                   dictionary=s.DICTIONARY, clock=self.clock, log=self.logs.append, registry=self.people, owner=org)
        self.router = app.build_router(self.deps)
        self.org, self.owner, self.viewer = org, s.idmint.mint_entity_id(), s.idmint.mint_entity_id()
        self.reps = rs.DynamoRepresentations(self.ddb, "state")
        self.reps.add(self.owner, self.org, "owner", s.NOW - 1)
        self.reps.add(self.viewer, self.org, "viewer", s.NOW - 1)

    def tearDown(self):
        self.mock.stop()

    def call(self, method, path, client, **kw):
        self.clock.ms += 10
        out = app.handler(s.api_event(method, path, entity=client, **kw), router=self.router)
        return out["statusCode"], out["headers"], json.loads(out["body"]) if out["body"] else None

    def put(self, client, spec, key, **headers):
        return self.call("PUT", "/trusted-sender/policy/addresses", client, headers={"Idempotency-Key": key, **headers},
                         actor_type="human", body={"acted_for": self.org, "policy": spec})

    def get(self, client):
        return self.call("GET", "/trusted-sender/policy/addresses", client, query={"acted_for": self.org})

    def test_decide_read_change_and_revoke(self):
        status, headers, body = self.put(self.owner, {"block": ["a@x.example"]}, "k1", **{"If-None-Match": "*"})
        self.assertEqual((status, body["status"]), (202, "logged"))
        sha = body["etag"]
        # in S3, in the table, and without an address in it
        hashed = [self.people.list_value("a@x.example")]
        self.assertEqual(self.s3.get_object(Bucket="specs", Key=f"policies/addresses/{sha}.json")["Body"].read().decode(),
                         pa.canonical_json(pa.AddressPolicy(block=hashed)))
        self.assertEqual(self.deps.heads.get(self.org, "addresses")["sha256"], sha)
        status, _, got = self.get(self.owner)
        self.assertEqual((status, got["policy"]["block"], got["event_id"]), (200, hashed, body["event_id"]))
        # the event is in the event table as the processor wrote it
        record = self.deps.service._store.get(body["event_id"])
        self.assertEqual((record["type"], record["evidence"]["toSha256"]), (pa.CHANGED, sha))
        # change it, then retry the change: same event
        status, _, second = self.put(self.owner, {"block": [*got["policy"]["block"], "b@x.example"]}, "k2", **{"If-Match": f'"{sha}"'})   # what was read can be sent back
        self.assertEqual(status, 202)
        status, _, again = self.put(self.owner, {"block": ["a@x.example", "b@x.example"]}, "k2", **{"If-Match": f'"{sha}"'})
        self.assertEqual((status, again["event_id"]), (200, second["event_id"]))
        self.assertEqual(self.get(self.owner)[2]["etag"], second["etag"])
        # a viewer cannot; revoking the owner's role stops the owner at once
        self.assertEqual(self.put(self.viewer, {"block": []}, "k3", **{"If-Match": "*"})[0], 403)
        self.reps.end(self.owner, self.org, "owner", self.clock.ms)
        self.clock.ms += 1
        self.assertEqual(self.put(self.owner, {"block": []}, "k4", **{"If-Match": "*"})[0], 403)
        self.assertEqual(self.get(self.owner)[0], 403)

    def test_no_address_reaches_the_logs_on_the_real_stores_either(self):
        self.put(self.owner, {"block": ["secret.person@example.com"]}, "k1", **{"If-None-Match": "*"})
        self.assertNotIn("secret.person", json.dumps(self.logs))


if __name__ == "__main__":
    unittest.main()
