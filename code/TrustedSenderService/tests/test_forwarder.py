"""Stream records here are built from items actually written by DynamoDBStore (mocked with moto), so the forwarder
is tested against the real item shape. Needs boto3 and moto."""
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))  # the code under test
import idmint
import trusted_sender_service as tss
from test_trusted_sender_service import D, NOW, SYS, SYS_ENT, sys_ev  # helpers only

try:
    import boto3
    from moto import mock_aws
    import dynamodb_store as ds
    import forwarder as fw
    import kafka_publisher as kp
except ImportError:  # pragma: no cover
    boto3 = None

INFRA = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "..", "config", "implementation_guides", "aws", "forwarder-event-source-mapping.json")
PRIVATE = ("ent_", "idn_")


class FailAt(tss.ListPublisher):
    """Fails on the listed call numbers (1-based) while armed."""

    def __init__(self, fail_calls=()):
        super().__init__(); self.fail_calls, self.calls = set(fail_calls), 0

    def publish(self, projection):
        self.calls += 1
        if self.calls in self.fail_calls:
            raise ConnectionError("downstream unavailable")
        super().publish(projection)


@unittest.skipIf(boto3 is None, "boto3 and moto are not installed")
class ForwarderBase(unittest.TestCase):
    def setUp(self):
        self.mock = mock_aws(); self.mock.start()
        self.client = boto3.client("dynamodb", region_name="us-east-1")
        ds.create_table(self.client, "events")
        self.store = ds.DynamoDBStore(self.client, "events", clock=lambda: NOW / 1000)
        self.svc = tss.TrustedSenderService(D, self.store, None, clock=lambda: NOW)   # production mode: no inline publisher
        self.pub, self.lines, self.now = FailAt(), [], NOW + 10_000
        self.fwd = self.make_forwarder(self.pub)

    def tearDown(self):
        self.mock.stop()

    def make_forwarder(self, publisher, dictionary=D):
        return fw.Forwarder(dictionary, self.store, publisher, log=self.lines.append, clock=lambda: self.now)

    def log(self, msg):
        return [l for l in self.lines if l["msg"] == msg]

    def write(self, n=1, **over):
        """Log n events through the processor (nothing is published) and return their event ids."""
        return [self.svc.process_event(sys_ev(idempotency_key=f"k{i}-{len(self.lines)}", **over), principal=SYS)["event_id"]
                for i in range(n)]

    def stream(self, event_ids, **kw):
        """A stream batch of INSERT records built from the stored items."""
        items = {i["pk"]["S"]: i for i in self.client.scan(TableName="events")["Items"]}
        records = []
        for n, eid in enumerate(event_ids, start=1):
            records.append({"eventName": "INSERT", "dynamodb": {"NewImage": items[f"EVENT#{eid}"], "SequenceNumber": str(100 + n)}, **kw})
        return {"Records": records}

    def published(self, eid):
        return self.store.get(eid)["published"]


class StreamPathTests(ForwarderBase):
    def test_publishes_the_projection_marks_it_and_logs_only_public_fields(self):
        (eid,) = self.write()
        result = self.fwd.handle_stream(self.stream([eid]))
        self.assertEqual(result, {"batchItemFailures": []})
        self.assertTrue(self.published(eid)); self.assertEqual([p["event_id"] for p in self.pub.sent], [eid])
        self.assertEqual(self.pub.sent[0], tss.public_projection(D, self.store.get(eid)))
        (line,) = self.log("event_forwarded")
        self.assertEqual(set(line), {"level", "msg", "event_id", "type", "program"} - ({"program"} if "program" not in line else set()))
        text = json.dumps(self.lines) + json.dumps(self.pub.sent)
        for private in PRIVATE:
            self.assertNotIn(f'"{private}', text.replace("event_id", ""))   # no private ids in logs or messages

    def test_program_is_logged_when_present(self):
        prog = "0" * 26
        (eid,) = self.write(program=prog)
        self.fwd.handle_stream(self.stream([eid]))
        self.assertEqual(self.log("event_forwarded")[0]["program"], prog)

    def test_ignores_retry_bindings_updates_and_ttl_deletions(self):
        (eid,) = self.write()
        items = {i["pk"]["S"]: i for i in self.client.scan(TableName="events")["Items"]}
        idem = next(i for k, i in items.items() if k.startswith("IDEM#"))
        records = [
            {"eventName": "INSERT", "dynamodb": {"NewImage": idem, "SequenceNumber": "1"}},                 # a retry binding
            {"eventName": "MODIFY", "dynamodb": {"NewImage": items[f"EVENT#{eid}"], "SequenceNumber": "2"}},  # the published update
            {"eventName": "REMOVE", "userIdentity": {"type": "Service", "principalId": "dynamodb.amazonaws.com"},
             "dynamodb": {"Keys": {"pk": {"S": "IDEM#old"}}, "SequenceNumber": "3"}},                        # a TTL deletion
        ]
        self.assertEqual(self.fwd.handle_stream({"Records": records}), {"batchItemFailures": []})
        self.assertEqual(self.pub.sent, []); self.assertFalse(self.published(eid))

    def test_a_redelivered_record_is_not_published_twice(self):
        (eid,) = self.write(); batch = self.stream([eid])
        self.fwd.handle_stream(batch); self.fwd.handle_stream(batch)
        self.assertEqual(len(self.pub.sent), 1); self.assertEqual(len(self.log("already_published")), 1)

    def test_a_missing_event_is_not_a_failure(self):
        batch = {"Records": [{"eventName": "INSERT", "dynamodb": {"SequenceNumber": "5", "NewImage": {
            "kind": {"S": "event"}, "event_id": {"S": idmint.mint_event_id(NOW)[0]}}}}]}
        self.assertEqual(self.fwd.handle_stream(batch), {"batchItemFailures": []})
        self.assertEqual(len(self.log("event_missing")), 1)

    def test_downstream_failure_reports_the_first_failed_record_and_stops(self):
        a, b, c = self.write(3)
        pub = FailAt(fail_calls={2}); fwd = self.make_forwarder(pub)
        result = fwd.handle_stream(self.stream([a, b, c]))
        self.assertEqual(result, {"batchItemFailures": [{"itemIdentifier": "102"}]})   # the second record
        self.assertTrue(self.published(a)); self.assertFalse(self.published(b)); self.assertFalse(self.published(c))
        self.assertEqual(pub.calls, 2)                                                  # c was never attempted: order is kept

    def test_retry_from_the_failed_record_completes_the_batch_in_order(self):
        a, b, c = self.write(3)
        pub = FailAt(fail_calls={2}); fwd = self.make_forwarder(pub)
        batch = self.stream([a, b, c])
        fwd.handle_stream(batch)
        retry = {"Records": batch["Records"][1:]}                  # Lambda retries from the failed record onwards
        self.assertEqual(fwd.handle_stream(retry), {"batchItemFailures": []})
        self.assertEqual([p["event_id"] for p in pub.sent], [a, b, c])

    def test_a_retry_that_includes_an_already_published_record_does_not_resend_it(self):
        a, b = self.write(2)
        pub = FailAt(fail_calls={2}); fwd = self.make_forwarder(pub)
        batch = self.stream([a, b])
        fwd.handle_stream(batch)
        fwd.handle_stream(batch)                                   # Lambda resent the whole batch
        self.assertEqual([p["event_id"] for p in pub.sent], [a, b])

    def test_a_failure_after_publishing_but_before_marking_is_retried_safely(self):
        (eid,) = self.write()
        class MarkFails(ds.DynamoDBStore):
            armed = True
            def mark_published(self, event_id):
                if MarkFails.armed:
                    MarkFails.armed = False
                    raise ConnectionError("throttled")
                super().mark_published(event_id)
        store = MarkFails(self.client, "events", clock=lambda: NOW / 1000)
        fwd = fw.Forwarder(D, store, self.pub, log=self.lines.append, clock=lambda: self.now)
        batch = self.stream([eid])
        self.assertEqual(len(fwd.handle_stream(batch)["batchItemFailures"]), 1)
        self.assertEqual(fwd.handle_stream(batch), {"batchItemFailures": []})
        self.assertEqual(len(self.pub.sent), 2)                    # at-least-once: this is why consumers dedupe on event_id
        self.assertEqual({p["event_id"] for p in self.pub.sent}, {eid}); self.assertTrue(self.published(eid))


class PoisonTests(ForwarderBase):
    def broken_dictionary(self):
        d = json.loads(json.dumps(D)); del d["events"]["EmailSent"]   # this forwarder no longer knows the type
        return d

    def test_a_poison_event_does_not_block_its_batch_or_the_stream(self):
        (bad,) = self.write()
        (good,) = [self.svc.process_event(sys_ev(type="TlsAuditCompleted", idempotency_key="g", evidence={"verdict": "pass"}),
                                          principal=SYS)["event_id"]]
        fwd = self.make_forwarder(self.pub, self.broken_dictionary())     # cannot project EmailSent; TlsAuditCompleted is fine
        result = fwd.handle_stream(self.stream([bad, good]))
        self.assertEqual(result, {"batchItemFailures": []})               # nothing to retry: retrying cannot help
        self.assertFalse(self.published(bad)); self.assertTrue(self.published(good))
        self.assertEqual([l["event_id"] for l in self.log("poison_event")], [bad])

    def test_the_sweeper_skips_poison_events_reports_them_and_still_delivers_the_rest(self):
        (bad,) = self.write()
        (good,) = [self.svc.process_event(sys_ev(type="TlsAuditCompleted", idempotency_key="g", evidence={"verdict": "pass"}),
                                          principal=SYS)["event_id"]]
        fwd = self.make_forwarder(self.pub, self.broken_dictionary())
        self.now = NOW + 3_600_000
        s = fwd.sweep(grace_ms=300_000)
        self.assertEqual((s["poison"], s["republished"], s["failed"]), (1, 1, 0))
        self.assertTrue(self.published(good)); self.assertFalse(self.published(bad))
        self.assertEqual(self.fwd.sweep(grace_ms=300_000)["republished"], 1)   # a fixed forwarder delivers the poison event


class SweeperTests(ForwarderBase):
    def test_republishes_only_events_older_than_the_grace_period_and_reports_lateness(self):
        old = self.write(2)
        self.now = NOW + 600_000                                  # ten minutes later
        young = [self.svc.process_event(sys_ev(idempotency_key="young"), principal=SYS)["event_id"]]
        # the young event is recorded at the fixed processor clock (NOW), so move its time forward instead
        rec = self.store.get(young[0])
        self.assertEqual(rec["recorded_at_ms"], NOW)
        fwd = self.make_forwarder(self.pub); self.now = NOW + 200_000
        s = fwd.sweep(grace_ms=300_000)
        self.assertEqual(s["waiting"], 3); self.assertEqual(s["republished"], 0)         # all within grace
        self.now = NOW + 600_000
        s = fwd.sweep(grace_ms=300_000)
        self.assertEqual((s["republished"], s["failed"], s["waiting"]), (3, 0, 0)); self.assertEqual(s["oldest_age_ms"], 600_000)
        self.assertEqual(fwd.sweep(grace_ms=300_000)["republished"], 0)                   # idempotent
        self.assertTrue(all(self.published(i) for i in old + young))

    def test_stops_at_the_first_downstream_failure_and_recovers(self):
        ids = self.write(3); self.now = NOW + 900_000
        pub = FailAt(fail_calls={1, 2, 3}); fwd = self.make_forwarder(pub)
        s = fwd.sweep(grace_ms=300_000)
        self.assertEqual((s["failed"], s["republished"]), (1, 0)); self.assertEqual(pub.calls, 1)   # did not hammer it
        pub.fail_calls = set()
        self.assertEqual(fwd.sweep(grace_ms=300_000)["republished"], 3)
        self.assertTrue(all(self.published(i) for i in ids))

    def test_the_stream_loses_a_record_and_the_sweeper_still_delivers(self):
        (eid,) = self.write()                                      # the stream record never reaches the forwarder
        self.now = NOW + 3_600_000
        self.assertEqual(self.fwd.sweep()["republished"], 1); self.assertTrue(self.published(eid))


class GlueTests(ForwarderBase):
    def test_entry_points_use_the_built_forwarder(self):
        (eid,) = self.write()
        fw._forwarder = self.fwd
        try:
            self.assertEqual(fw.handler(self.stream([eid])), {"batchItemFailures": []})
            self.assertTrue(self.published(eid))
            self.assertEqual(fw.sweeper_handler()["republished"], 0)
        finally:
            fw._forwarder = None


class MappingTests(unittest.TestCase):
    def test_event_source_mapping_settings_are_safe(self):
        with open(INFRA, encoding="utf-8") as f:
            m = json.load(f)
        self.assertIn("ReportBatchItemFailures", m["FunctionResponseTypes"])
        self.assertTrue(m["BisectBatchOnFunctionError"])
        self.assertGreaterEqual(m["MaximumRetryAttempts"], 0)                    # -1 would retry until the record expires
        self.assertTrue(60 <= m["MaximumRecordAgeInSeconds"] <= 24 * 3600)      # never beyond the stream's 24 h retention
        pattern = json.loads(m["FilterCriteria"]["Filters"][0]["Pattern"])
        self.assertEqual(pattern, {"eventName": ["INSERT"], "dynamodb": {"NewImage": {"kind": {"S": ["event"]}}}})
        self.assertIn("OnFailure", m["DestinationConfig"])


class FakeProducer:
    def __init__(self, error=None, queued=0):
        self.error, self.queued, self.sent = error, queued, []

    def produce(self, topic, key=None, value=None, on_delivery=None):
        self.sent.append((topic, key, value)); self._cb = on_delivery

    def flush(self, timeout):
        self._cb(self.error, None)
        return self.queued


@unittest.skipIf(boto3 is None, "boto3 and moto are not installed")
class KafkaPublisherTests(unittest.TestCase):
    P = {"event_id": "e", "type": "EmailSent", "program": "PROG", "workflow": "WF"}

    def test_sends_compact_sorted_json_keyed_by_program(self):
        prod = FakeProducer(); kp.KafkaPublisher(prod, "te").publish(self.P)
        (topic, key, value), = prod.sent
        self.assertEqual((topic, key), ("te", b"PROG")); self.assertEqual(json.loads(value), self.P)
        self.assertNotIn(b" ", value)

    def test_key_falls_back_to_workflow_then_event_id(self):
        self.assertEqual(kp.KafkaPublisher.key_for({"event_id": "e", "workflow": "WF"}), b"WF")
        self.assertEqual(kp.KafkaPublisher.key_for({"event_id": "e"}), b"e")

    def test_a_delivery_error_or_timeout_raises(self):
        with self.assertRaises(kp.KafkaDeliveryError):
            kp.KafkaPublisher(FakeProducer(error="broker down"), "t").publish(self.P)
        with self.assertRaises(TimeoutError):
            kp.KafkaPublisher(FakeProducer(queued=1), "t").publish(self.P)


if __name__ == "__main__":
    unittest.main()
