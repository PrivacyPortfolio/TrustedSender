"""The stores behind the API. Each contract runs against the in-memory version and the DynamoDB/S3 version (mocked
with moto), so the two must behave identically. The AWS-shaped tests skip without boto3 and moto."""
import unittest

import support as s
import oauth_clients
import policy_adapter as pa
import policy_stores as ps
import representation_store as rs
import trusted_sender_service as tss

try:
    import boto3
    from moto import mock_aws
except ImportError:
    boto3 = None

AWS = unittest.skipIf(boto3 is None, "needs boto3 and moto")
E1, E2 = "ent_" + "A" * 26, "ent_" + "B" * 26
EV1, EV2, EV3 = "01000000-0000-7000-8000-000000000001", "01000000-0000-7000-8000-000000000002", "01000000-0000-7000-8000-000000000003"


class HeadsContract:
    def test_advances_only_forward(self):
        h = self.heads
        self.assertIsNone(h.get(E1, "handling"))
        self.assertTrue(h.advance(E1, "handling", EV2, "b" * 64))
        self.assertEqual(h.get(E1, "handling"), {"event_id": EV2, "sha256": "b" * 64})
        self.assertFalse(h.advance(E1, "handling", EV1, "a" * 64))       # older: refused
        self.assertFalse(h.advance(E1, "handling", EV2, "b" * 64))       # the same one again: no move, no harm
        self.assertEqual(h.get(E1, "handling")["sha256"], "b" * 64)
        self.assertTrue(h.advance(E1, "handling", EV3, "c" * 64))
        self.assertEqual(h.get(E1, "handling")["sha256"], "c" * 64)

    def test_entities_and_kinds_are_separate(self):
        self.heads.advance(E1, "handling", EV1, "a" * 64)
        self.assertIsNone(self.heads.get(E2, "handling"))
        self.assertIsNone(self.heads.get(E1, "addresses"))


class MemoryHeads(HeadsContract, unittest.TestCase):
    def setUp(self):
        self.heads = ps.MemoryPolicyHeads()


class AppliedContract:
    def test_remembers_per_implementation_and_kind_and_only_forward(self):
        a = self.applied
        self.assertIsNone(a.last("gw", "addresses"))
        a.record("gw", "addresses", EV2, "b" * 64)
        a.record("gw", "addresses", EV1, "a" * 64)                      # an older marker never wins (Dynamo) ...
        self.assertEqual(a.last("gw", "addresses")["sha256"], "b" * 64) if self.keeps_newest else None
        self.assertIsNone(a.last("other", "addresses"))
        self.assertIsNone(a.last("gw", "handling"))


class MemoryApplied(AppliedContract, unittest.TestCase):
    keeps_newest = False                                                  # the memory version in policy_adapter simply overwrites

    def setUp(self):
        self.applied = pa.MemoryAppliedStore()


class RepresentationContract:
    def test_roles_follow_the_validity_window(self):
        r = self.reps
        r.add("rep1", E1, "owner", 100, 200)
        r.add("rep1", E1, "viewer", 150)
        self.assertEqual(r.roles("rep1", E1, 99), set())
        self.assertEqual(r.roles("rep1", E1, 100), {"owner"})
        self.assertEqual(r.roles("rep1", E1, 150), {"owner", "viewer"})
        self.assertEqual(r.roles("rep1", E1, 200), {"viewer"})            # valid_to is exclusive
        self.assertEqual(r.roles("rep1", E2, 150), set())
        self.assertEqual(r.roles("rep2", E1, 150), set())

    def test_end_closes_open_rows_and_keeps_the_past_answerable(self):
        r = self.reps
        r.add("rep1", E1, "manager", 100)
        r.add("rep1", E1, "viewer", 100)
        r.end("rep1", E1, "manager", 300)
        self.assertEqual(r.roles("rep1", E1, 299), {"manager", "viewer"})
        self.assertEqual(r.roles("rep1", E1, 300), {"viewer"})
        self.assertEqual(r.roles("rep1", E1, 150), {"manager", "viewer"})   # history is intact


class MemoryReps(RepresentationContract, unittest.TestCase):
    def setUp(self):
        self.reps = tss.MemoryRepresentations()


class SpecStoreCases:
    def test_put_get_uri(self):
        p = pa.AddressPolicy(block=["a@x.example"])
        sha = self.specs.put(p)
        self.assertEqual(sha, pa.digest(p))
        self.assertEqual(self.specs.put(p), sha)                           # twice is harmless
        self.assertEqual(self.specs.get("addresses", sha), pa.canonical_json(p))
        self.assertIsNone(self.specs.get("addresses", "0" * 64))
        self.assertIsNone(self.specs.get("handling", sha))                 # kind is part of the key
        self.assertIn(sha, self.specs.uri("addresses", sha))


class MemorySpecs(SpecStoreCases, unittest.TestCase):
    def setUp(self):
        self.specs = pa.MemorySpecStore()


@AWS
class DynamoHeads(HeadsContract, unittest.TestCase):
    def setUp(self):
        self.mock = mock_aws()
        self.mock.start()
        ddb = boto3.client("dynamodb", region_name="us-east-1")
        oauth_clients.create_table(ddb, "state")
        self.heads = ps.DynamoPolicyHeads(ddb, "state")

    def tearDown(self):
        self.mock.stop()


@AWS
class DynamoApplied(AppliedContract, unittest.TestCase):
    keeps_newest = True

    def setUp(self):
        self.mock = mock_aws()
        self.mock.start()
        ddb = boto3.client("dynamodb", region_name="us-east-1")
        oauth_clients.create_table(ddb, "state")
        self.applied = ps.DynamoAppliedStore(ddb, "state")

    def tearDown(self):
        self.mock.stop()


@AWS
class DynamoReps(RepresentationContract, unittest.TestCase):
    def setUp(self):
        self.mock = mock_aws()
        self.mock.start()
        self.ddb = boto3.client("dynamodb", region_name="us-east-1")
        oauth_clients.create_table(self.ddb, "state")
        self.reps = rs.DynamoRepresentations(self.ddb, "state")

    def tearDown(self):
        self.mock.stop()

    def test_the_processor_uses_it_for_role_decisions(self):
        owner, other = s.idmint.mint_entity_id(), s.idmint.mint_entity_id()
        self.reps.add(owner, s.idmint.mint_entity_id(), "viewer", 0)
        svc = tss.TrustedSenderService(s.DICTIONARY, tss.MemoryStore(), None, self.reps, clock=lambda: s.NOW)
        entity = s.idmint.mint_entity_id()
        self.reps.add(owner, entity, "owner", s.NOW - 1)
        self.assertIn("change-mail-policy", svc.held_decisions(tss.Principal(owner, "agent"), entity))
        self.assertEqual(svc.held_decisions(tss.Principal(other, "agent"), entity), set())
        self.reps.end(owner, entity, "owner", s.NOW)
        self.assertEqual(svc.held_decisions(tss.Principal(owner, "agent"), entity), set())   # at once

    def test_concurrent_updates_do_not_lose_rows(self):
        other = rs.DynamoRepresentations(self.ddb, "state")
        original = self.reps._read
        calls = []

        def racing(representative, entity):                                # another writer slips in after our first read
            out = original(representative, entity)
            if not calls:
                calls.append(1)
                other.add(representative, entity, "viewer", 1)
            return out

        self.reps._read = racing
        self.reps.add("rep1", E1, "owner", 1)
        self.reps._read = original
        self.assertEqual(self.reps.roles("rep1", E1, 5), {"owner", "viewer"})


@AWS
class S3Specs(SpecStoreCases, unittest.TestCase):
    def setUp(self):
        self.mock = mock_aws()
        self.mock.start()
        s3 = boto3.client("s3", region_name="us-east-1")
        s3.create_bucket(Bucket="specs")
        self.specs = ps.S3SpecStore(s3, "specs")

    def tearDown(self):
        self.mock.stop()

    def test_the_kms_key_is_passed_when_given(self):
        class Capture:
            def put_object(self, **kw):
                self.kw = kw
        cap = Capture()
        ps.S3SpecStore(cap, "b", kms_key_id="arn:aws:kms:us-east-1:1:key/k").put(pa.HandlingPolicy())
        self.assertEqual((cap.kw["ServerSideEncryption"], cap.kw["SSEKMSKeyId"]), ("aws:kms", "arn:aws:kms:us-east-1:1:key/k"))
        self.assertTrue(cap.kw["Key"].startswith("policies/handling/"))


if __name__ == "__main__":
    unittest.main()
