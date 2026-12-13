"""The same EventStore contract is run against MemoryStore and DynamoDBStore (DynamoDB mocked with moto), then
the processor is exercised end to end on DynamoDB. Needs boto3 and moto; the DynamoDB tests skip without them."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))  # the code under test
import idmint
import trusted_sender_service as tss
from test_trusted_sender_service import D, NOW, SYS, ORG, OWNER, role_ev, representations, sys_ev  # helpers only

try:
    import boto3
    from moto import mock_aws
    import dynamodb_store as ds
except ImportError:  # pragma: no cover
    boto3 = None

TTL = 7 * 24 * 3600


class NoOldItem:
    """Wraps a client so cancellation reasons omit the old item, forcing the store's fallback read."""

    def __init__(self, inner):
        self._i = inner

    def __getattr__(self, name):
        return getattr(self._i, name)

    def transact_write_items(self, **kw):
        from botocore.exceptions import ClientError
        try:
            return self._i.transact_write_items(**kw)
        except ClientError as exc:
            for r in exc.response.get("CancellationReasons", []):
                r.pop("Item", None)
            raise


def rec(ms=NOW, **extra):
    eid, ms = idmint.mint_event_id(ms)
    r = {"event_id": eid, "type": "EmailSent", "log_type": "email.sent", "recorded_at_ms": ms,
         "recorded_at": "2026-11-30T00:00:00.000Z", "actor_type": "system", "actor": "ent_x", "acted_for": "ent_x",
         "evidence": {"tlsVersion": "TLS1_3", "score": 1.5, "n": 3, "tags": ["a", "b"], "nested": {"ok": True}},
         "authorization": {"by": "system"}, "dictionary_version": "2.0.0-draft", "published": False}
    r.update(extra)
    return r


class StoreContract:
    def make_store(self):
        raise NotImplementedError

    def setUp(self):
        self.store = self.make_store()

    def test_records_and_reads_back_exactly(self):
        r = rec()
        self.assertEqual(self.store.record_event("k", "fp1", r), (r["event_id"], "fp1", True))
        self.assertEqual(self.store.get(r["event_id"]), r)          # floats, ints, bools, lists and maps survive

    def test_same_key_same_fingerprint_writes_nothing(self):
        a, b = rec(), rec()
        self.store.record_event("k", "fp", a)
        self.assertEqual(self.store.record_event("k", "fp", b), (a["event_id"], "fp", False))
        self.assertIsNone(self.store.get(b["event_id"]))

    def test_same_key_different_fingerprint_reports_the_bound_one(self):
        a, b = rec(), rec()
        self.store.record_event("k", "fp-a", a)
        self.assertEqual(self.store.record_event("k", "fp-b", b), (a["event_id"], "fp-a", False))
        self.assertIsNone(self.store.get(b["event_id"]))

    def test_different_keys_are_independent(self):
        a, b = rec(), rec()
        self.assertTrue(self.store.record_event("k1", "fp", a)[2]); self.assertTrue(self.store.record_event("k2", "fp", b)[2])

    def test_an_id_collision_writes_nothing_and_leaves_the_key_unbound(self):
        a = rec(); self.store.record_event("k1", "fp", a)
        with self.assertRaises(tss.EventIdCollision):
            self.store.record_event("k2", "fp", rec(event_id=a["event_id"]))
        fresh = rec()
        self.assertEqual(self.store.record_event("k2", "fp", fresh), (fresh["event_id"], "fp", True))  # k2 was not bound

    def test_unpublished_is_oldest_first_and_limited_and_shrinks_when_published(self):
        a, b, c = rec(ms=NOW), rec(ms=NOW + 1000), rec(ms=NOW + 2000)
        for i, r in enumerate((c, a, b)):
            self.store.record_event(f"k{i}", "fp", r)
        ids = lambda rows: [x["event_id"] for x in rows]
        self.assertEqual(ids(self.store.unpublished(10)), [a["event_id"], b["event_id"], c["event_id"]])
        self.assertEqual(ids(self.store.unpublished(2)), [a["event_id"], b["event_id"]])
        self.store.mark_published(a["event_id"])
        self.assertTrue(self.store.get(a["event_id"])["published"])
        self.assertEqual(ids(self.store.unpublished(10)), [b["event_id"], c["event_id"]])

    def test_a_missing_event_is_none(self):
        self.assertIsNone(self.store.get(idmint.mint_event_id(NOW)[0]))


class MemoryContract(StoreContract, unittest.TestCase):
    def make_store(self):
        return tss.MemoryStore()


class DynamoBase(unittest.TestCase):
    def setUp(self):
        self.mock = mock_aws(); self.mock.start()
        self.client = boto3.client("dynamodb", region_name="us-east-1")
        ds.create_table(self.client, "events")
        self.store = self.make_store()

    def tearDown(self):
        self.mock.stop()

    def make_store(self):
        return ds.DynamoDBStore(self.client, "events", idempotency_ttl_seconds=TTL, clock=lambda: NOW / 1000)

    def items(self):
        return self.client.scan(TableName="events")["Items"]


@unittest.skipIf(boto3 is None, "boto3 and moto are not installed")
class DynamoContract(DynamoBase, StoreContract):  # DynamoBase first, so its setUp and make_store win
    pass


@unittest.skipIf(boto3 is None, "boto3 and moto are not installed")
class DynamoSpecifics(DynamoBase):
    def test_table_is_stream_and_ttl_ready(self):
        t = self.client.describe_table(TableName="events")["Table"]
        self.assertTrue(t["StreamSpecification"]["StreamEnabled"])
        self.assertEqual(t["StreamSpecification"]["StreamViewType"], "NEW_IMAGE")
        ttl = self.client.describe_time_to_live(TableName="events")["TimeToLiveDescription"]
        self.assertEqual(ttl["AttributeName"], "expires_at")

    def test_item_shapes(self):
        r = rec(); self.store.record_event("k", "fp", r)
        by_kind = {i["kind"]["S"]: i for i in self.items()}
        self.assertEqual(set(by_kind), {"event", "idem"})
        self.assertEqual(by_kind["event"]["pk"]["S"], f"EVENT#{r['event_id']}")
        self.assertEqual(by_kind["event"]["unpublished"]["S"], "1")
        self.assertEqual(by_kind["idem"]["pk"]["S"], "IDEM#k")
        self.assertEqual(by_kind["idem"]["event_id"]["S"], r["event_id"])
        self.assertEqual(int(by_kind["idem"]["expires_at"]["N"]), NOW // 1000 + TTL)
        self.store.mark_published(r["event_id"])
        event = next(i for i in self.items() if i["kind"]["S"] == "event")
        self.assertNotIn("unpublished", event)

    def test_retry_bindings_never_appear_in_the_unpublished_index(self):
        for i in range(3):
            self.store.record_event(f"k{i}", "fp", rec())
        self.assertEqual(len(self.items()), 6)                       # 3 events + 3 bindings
        self.assertEqual(len(self.store.unpublished(50)), 3)         # the index holds events only

    def test_duplicate_falls_back_to_a_read_when_the_old_item_is_not_returned(self):
        store = ds.DynamoDBStore(NoOldItem(self.client), "events")
        a, b = rec(), rec()
        store.record_event("k", "fp", a)
        self.assertEqual(store.record_event("k", "fp", b), (a["event_id"], "fp", False))

    def test_other_errors_are_not_swallowed(self):
        bad = ds.DynamoDBStore(self.client, "no-such-table")
        with self.assertRaises(Exception):
            bad.record_event("k", "fp", rec())


@unittest.skipIf(boto3 is None, "boto3 and moto are not installed")
class ProcessorOnDynamo(DynamoBase):
    def setUp(self):
        super().setUp()
        self.pub = tss.ListPublisher()
        self.svc = tss.TrustedSenderService(D, self.store, self.pub, representations(), clock=lambda: NOW)

    def test_logged_then_duplicate(self):
        e = sys_ev()
        a = self.svc.process_event(e, principal=SYS); b = self.svc.process_event(e, principal=SYS)
        self.assertEqual((a["status"], b["status"]), ("logged", "duplicate")); self.assertEqual(a["event_id"], b["event_id"])
        self.assertEqual(len(self.pub.sent), 1); self.assertEqual(len(self.items()), 2)
        stored = self.store.get(a["event_id"])
        self.assertEqual(stored["authorization"], {"by": "system"})
        self.assertEqual(stored["recorded_at_ms"], idmint.event_id_time_ms(a["event_id"]))
        self.assertTrue(stored["published"])

    def test_key_reuse_with_a_different_event_conflicts_and_writes_nothing_more(self):
        e = sys_ev(); self.svc.process_event(e, principal=SYS)
        with self.assertRaises(tss.IdempotencyConflict):
            self.svc.process_event({**e, "evidence": {"tlsVersion": "TLS1_2"}}, principal=SYS)
        self.assertEqual(len(self.items()), 2)

    def test_denied_and_invalid_events_write_nothing(self):
        with self.assertRaises(tss.NotAuthorized):
            self.svc.process_event(role_ev(OWNER, actor_type="human"), principal=SYS)
        with self.assertRaises(tss.EventValidationError):
            self.svc.process_event(sys_ev(type="Nope"), principal=SYS)
        self.assertEqual(self.items(), [])

    def test_role_event_records_why_it_was_allowed(self):
        r = self.svc.process_event(role_ev(OWNER), principal=tss.Principal(OWNER, "human"))
        self.assertEqual(self.store.get(r["event_id"])["authorization"],
                         {"by": "role", "role": "owner", "decision": "declare-sender", "policy": "default"})

    def test_publish_failure_is_found_in_the_index_and_redriven(self):
        self.pub.fail = True
        r = self.svc.process_event(sys_ev(), principal=SYS)
        self.assertFalse(r["published"]); self.assertEqual([x["event_id"] for x in self.store.unpublished(10)], [r["event_id"]])
        self.pub.fail = False
        self.assertEqual(self.svc.republish_pending(), 1)
        self.assertEqual(self.store.unpublished(10), []); self.assertTrue(self.store.get(r["event_id"])["published"])
        self.assertEqual(len(self.pub.sent), 1)

    # Racing transactions are NOT tested here: moto does not apply a transaction atomically under threads, so such a
    # test would measure the mock. Run race_check.py against a real DynamoDB table instead.


class ConflictingClient:
    """Wraps a client; the first `n` transactions are cancelled with TransactionConflict."""

    def __init__(self, inner, n):
        self._i, self.n, self.calls = inner, n, 0

    def __getattr__(self, name):
        return getattr(self._i, name)

    def transact_write_items(self, **kw):
        from botocore.exceptions import ClientError
        self.calls += 1
        if self.calls <= self.n:
            raise ClientError({"Error": {"Code": "TransactionCanceledException", "Message": "cancelled"},
                               "CancellationReasons": [{"Code": "TransactionConflict"}, {"Code": "TransactionConflict"}]},
                              "TransactWriteItems")
        return self._i.transact_write_items(**kw)


@unittest.skipIf(boto3 is None, "boto3 and moto are not installed")
class ConflictRetryTests(DynamoBase):
    def test_a_transaction_conflict_is_retried_with_backoff(self):
        waits, client = [], None
        client = ConflictingClient(self.client, 2)
        store = ds.DynamoDBStore(client, "events", sleep=waits.append)
        r = rec()
        self.assertEqual(store.record_event("k", "fp", r), (r["event_id"], "fp", True))
        self.assertEqual((client.calls, waits), (3, [0.025, 0.05]))

    def test_a_persistent_conflict_is_raised_for_the_caller_to_retry(self):
        from botocore.exceptions import ClientError
        client = ConflictingClient(self.client, 99)
        store = ds.DynamoDBStore(client, "events", conflict_retries=2, sleep=lambda s: None)
        with self.assertRaises(ClientError):
            store.record_event("k", "fp", rec())
        self.assertEqual(client.calls, 3); self.assertEqual(self.items(), [])


if __name__ == "__main__":
    unittest.main()
