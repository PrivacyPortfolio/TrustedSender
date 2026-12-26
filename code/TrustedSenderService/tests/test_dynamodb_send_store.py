"""The DynamoDB send store (mocked with moto): the same contract as the in-memory one, plus surviving a restart and expiring."""
import json
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

import transport_adapter as ta  # noqa: E402

try:
    import boto3
    from moto import mock_aws
    import dynamodb_send_store as dss
    import idmint
    import send_one
    import trusted_sender_service as tss
except ImportError:  # pragma: no cover
    boto3 = None

TASK, MESSAGE = "3f2c9a60-1111-4222-8333-444455556666", "01890a5d-ac96-774b-bcce-b302099a8057"


class Clock:
    def __init__(self):
        self.t = 1_800_000_000.0

    def __call__(self):
        return self.t


class FakeSes:
    def __init__(self, fail=None):
        self.calls, self.fail = [], fail

    def send_email(self, **kw):
        self.calls.append(kw)
        if self.fail:
            raise self.fail
        return {"MessageId": "0100abc-000000"}


@unittest.skipIf(boto3 is None, "boto3 or moto is not available")
class Store(unittest.TestCase):
    def setUp(self):
        self.mock = mock_aws()
        self.mock.start()
        self.addCleanup(self.mock.stop)
        self.client = boto3.client("dynamodb", region_name="us-east-1")
        self.client.create_table(TableName="sends", BillingMode="PAY_PER_REQUEST",
                                 AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
                                 KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}])
        self.clock = Clock()
        self.store = self.new_store()

    def new_store(self, days=90):
        return dss.DynamoMappingStore(self.client, "sends", days, clock=self.clock)

    def test_a_new_key_is_reserved_and_the_same_key_again_is_a_replay_without_a_vendor_id(self):
        self.assertIsNone(self.store.reserve("k", TASK, MESSAGE))
        again = self.store.reserve("k", TASK, MESSAGE)
        self.assertEqual((again.task_id, again.message_id, again.external_ref, again.replayed), (TASK, MESSAGE, None, True))

    def test_completing_records_the_vendor_id_and_a_replay_then_carries_it(self):
        self.store.reserve("k", TASK, MESSAGE)
        done = self.store.complete("k", "0100abc-000000")
        self.assertEqual((done.task_id, done.external_ref, done.replayed), (TASK, "0100abc-000000", False))
        again = self.store.reserve("k", "other-task", "other-message")
        self.assertEqual((again.task_id, again.external_ref, again.replayed), (TASK, "0100abc-000000", True))
        self.assertEqual(self.store.task_for_external_ref("0100abc-000000"), (TASK, MESSAGE))
        self.assertIsNone(self.store.task_for_external_ref("unknown"))

    def test_release_forgets_an_unfinished_send_but_never_one_the_vendor_accepted(self):
        self.store.reserve("a", TASK, MESSAGE)
        self.store.release("a")
        self.assertIsNone(self.store.reserve("a", TASK, MESSAGE))
        self.store.reserve("b", TASK, MESSAGE)
        self.store.complete("b", "ref-b")
        self.store.release("b")
        self.assertEqual(self.store.reserve("b", TASK, MESSAGE).external_ref, "ref-b")

    def test_a_second_program_instance_sees_the_same_sends(self):
        self.store.reserve("k", TASK, MESSAGE)
        self.store.complete("k", "ref")
        fresh = self.new_store()
        self.assertEqual(fresh.reserve("k", TASK, MESSAGE).external_ref, "ref")
        self.assertEqual(fresh.task_for_external_ref("ref"), (TASK, MESSAGE))

    def test_a_send_is_forgotten_after_the_retention_period_even_before_dynamodb_removes_it(self):
        self.store.reserve("k", TASK, MESSAGE)
        self.store.complete("k", "ref")
        self.clock.t += 89 * 86400
        self.assertEqual(self.store.task_for_external_ref("ref"), (TASK, MESSAGE))
        self.clock.t += 2 * 86400
        self.assertIsNone(self.store.task_for_external_ref("ref"))
        self.assertIsNone(self.store.reserve("k", "new-task", "new-message"))        # the key can be used again
        self.assertEqual(self.store.reserve("k", "x", "y").task_id, "new-task")

    def test_completing_a_reservation_that_is_gone_says_so(self):
        with self.assertRaises(ta.TransportError):
            self.store.complete("never-reserved", "ref")
        self.assertIsNone(self.store.task_for_external_ref("ref"))

    def test_items_carry_an_expiry_time_for_dynamodb_ttl(self):
        self.store.reserve("k", TASK, MESSAGE)
        self.store.complete("k", "ref")
        for pk in ("KEY#k", "REF#ref"):
            item = self.client.get_item(TableName="sends", Key={"pk": {"S": pk}})["Item"]
            self.assertEqual(int(item["expires_at"]["N"]), int(self.clock.t) + 90 * 86400, pk)


@unittest.skipIf(boto3 is None, "boto3 or moto is not available")
class WithTheAdapter(unittest.TestCase):
    setUp = Store.setUp
    new_store = Store.new_store
    def adapter(self, ses, store=None):
        return ta.SesAdapter("us-east-1", "tls", store or self.store, client=ses, capture_bcc="capture@example.test",
                             is_suppressed=lambda a: False)

    def request(self, key="k1"):
        return ta.SendRequest(task_id=TASK, message_id=MESSAGE, idempotency_key=key, sender="a@example.org",
                              to=["b@example.test"], subject="s", text="t")

    def test_a_repeated_send_goes_out_once_even_after_a_restart(self):
        ses = FakeSes()
        first = self.adapter(ses).send(self.request())
        second = self.adapter(ses, self.new_store()).send(self.request())            # a new program, the same table
        self.assertEqual(len(ses.calls), 1)
        self.assertEqual((second.external_ref, second.replayed), (first.external_ref, True))

    def test_a_send_whose_outcome_is_unknown_is_not_repeated(self):
        ses = FakeSes(fail=RuntimeError("connection lost"))                          # no HTTP status: SES may have accepted it
        with self.assertRaises(ta.TransportError):
            self.adapter(ses).send(self.request())
        with self.assertRaises(ta.TransportError):
            self.adapter(FakeSes(), self.new_store()).send(self.request())
        self.assertEqual(len(ses.calls), 1)

    def test_a_bounce_after_a_restart_finds_its_send(self):
        self.adapter(FakeSes()).send(self.request())
        bounce = {"notificationType": "Bounce", "mail": {"messageId": "0100abc-000000", "timestamp": "2026-12-26T00:00:00Z"},
                  "bounce": {"bounceType": "Permanent", "bounceSubType": "General", "timestamp": "2026-12-26T00:00:01Z"}}
        event = self.adapter(FakeSes(), self.new_store()).normalize_event({"Type": "Notification", "Message": json.dumps(bounce)})
        self.assertEqual((event.task_id, event.message_id, event.status), (TASK, MESSAGE, ta.FAILED))

    def test_send_one_keeps_the_ses_id_in_the_store_it_is_given(self):
        import contextlib
        import io
        with open(os.path.join(HERE, "..", "..", "data-dictionary", "dictionary.source.json"), encoding="utf-8") as f:
            dictionary = json.load(f)
        service = tss.TrustedSenderService(dictionary, tss.MemoryStore(), None)
        env = {"TABLE_NAME": "t", "SYSTEM_ENTITY_ID": idmint.mint_entity_id(), "OWN_DOMAINS": "own.test", "SENDER": "me@own.test",
               "CAPTURE_BCC": "capture@inbound.own.test", "CONFIG_SET": "tls"}
        with contextlib.redirect_stdout(io.StringIO()):
            code = send_one.main(["--to", "you@own.test", "--subject", "s", "--text", "t"], environ=env, ses_client=FakeSes(),
                                 service=service, region="us-east-1", send_store=self.store)
        self.assertEqual(code, 0)
        task, message = self.store.task_for_external_ref("0100abc-000000")
        self.assertRegex(message, tss.FORMATS["message-id"])



if __name__ == "__main__":
    unittest.main()
