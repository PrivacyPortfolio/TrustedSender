"""Tests for unarchived.py: matching and time left on plain data, and a real scan against mocked DynamoDB."""
import contextlib
import inspect
import io
import json
import os
import sys
import unittest
from datetime import timezone

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

import unarchived as un  # noqa: E402

try:
    import boto3
    from moto import mock_aws
    import dynamodb_store as ds
    import idmint
    import sent_log
    import trusted_sender_service as tss
except ImportError:  # pragma: no cover
    boto3 = None

HOUR, DAY = 3_600_000, 86_400_000
NOW = 1_800_000_000_000


def item(event_id, kind, age_ms, message=None):
    row = {"pk": {"S": f"EVENT#{event_id}"}, "type": {"S": kind}, "recorded_at_ms": {"N": str(NOW - age_ms)}}
    if message:
        row["evidence"] = {"M": {"rfcMessageId": {"S": message}}}
    return row


def ids(items):
    return [i["pk"]["S"].removeprefix("EVENT#") for i in items]


class Find(unittest.TestCase):
    def test_only_sends_without_an_archived_copy_oldest_first(self):
        items = [item("new", "EmailSent", 2 * HOUR, "<n>"), item("ok", "EmailSent", 3 * HOUR, "<k>"),
                 item("a", "SentEmailArchived", HOUR, "<k>"), item("old", "EmailSent", 5 * HOUR, "<o>")]
        due, recent = un.find(items, NOW, HOUR)
        self.assertEqual((ids(due), recent), (["old", "new"], 0))

    def test_a_bounce_or_a_complaint_is_not_an_archived_copy(self):
        items = [item("s", "EmailSent", 2 * HOUR, "<s>"), item("b", "BounceReceived", HOUR, "<s>"),
                 item("c", "ComplaintReceived", HOUR, "<s>")]
        self.assertEqual(ids(un.find(items, NOW, HOUR)[0]), ["s"])

    def test_a_recent_send_is_counted_and_not_listed(self):
        items = [item("s", "EmailSent", HOUR - 1, "<s>"), item("edge", "EmailSent", HOUR, "<e>")]
        due, recent = un.find(items, NOW, HOUR)
        self.assertEqual((ids(due), recent), (["edge"], 1))

    def test_a_send_with_no_message_id_is_listed_even_beside_an_archive_with_none(self):
        items = [item("s", "EmailSent", 2 * HOUR), item("a", "SentEmailArchived", HOUR)]
        self.assertEqual(ids(un.find(items, NOW, HOUR)[0]), ["s"])

    def test_the_time_left_runs_out_after_the_days_a_send_can_be_matched(self):
        self.assertEqual(un.time_left(NOW - 2 * HOUR, NOW), "6d 22h left")
        self.assertEqual(un.time_left(NOW - 7 * DAY + 1, NOW), "0d 0h left")
        self.assertEqual(un.time_left(NOW - 7 * DAY, NOW), "past 7 days")

    def test_a_missing_table_name_is_named_and_a_negative_grace_is_refused(self):
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            self.assertEqual(un.main([], environ={}), 2)
            with self.assertRaises(SystemExit):
                un.main(["--grace-minutes", "-1"], environ={"TABLE_NAME": "t"})
        self.assertIn("TABLE_NAME", err.getvalue())


@unittest.skipIf(boto3 is None, "boto3 or moto is not available")
class AgainstDynamoDB(unittest.TestCase):
    def setUp(self):
        self.mock = mock_aws()
        self.mock.start()
        self.addCleanup(self.mock.stop)
        self.client = boto3.client("dynamodb", region_name="us-east-1")
        ds.create_table(self.client, "events")
        with open(os.path.join(HERE, "..", "..", "data-dictionary", "dictionary.source.json"), encoding="utf-8") as f:
            dictionary = json.load(f)
        self.entity = idmint.mint_entity_id()
        self.service = tss.TrustedSenderService(dictionary, ds.DynamoDBStore(self.client, "events"), None)

    def log(self, event):
        return self.service.process_event(event, principal=tss.Principal(self.entity, "system"))["event_id"]

    def run_main(self, *argv):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = un.main(list(argv), client=self.client, environ={"TABLE_NAME": "events"}, tz=timezone.utc)
        return code, out.getvalue().splitlines()

    def test_real_events_are_matched_and_the_table_is_left_as_it_was(self):
        self.log(sent_log.sent_event("<kept@x>", self.entity))
        lost = self.log(sent_log.sent_event("<lost@x>", self.entity))
        self.log({"type": "SentEmailArchived", "idempotency_key": "archived|1", "actor_type": "system", "actor": self.entity,
                  "acted_for": self.entity, "evidence": {"rfcMessageId": "<kept@x>", "s3Bucket": "private-bucket-name", "s3Key": "k",
                                                        "sha256": "0" * 64, "sizeBytes": 1}})
        before = self.client.scan(TableName="events")["Items"]
        code, lines = self.run_main("--grace-minutes", "0")
        self.assertEqual((code, len(lines)), (0, 2), lines)                  # a finding is advice, not a failure
        self.assertIn(lost, lines[0])
        self.assertTrue(lines[0].endswith("<lost@x>"))
        self.assertIn("6d 23h left", lines[0])
        self.assertEqual(lines[1], "2 EmailSent, 1 without an archived copy, 0 more too recent to tell")
        self.assertNotIn("private-bucket-name", " ".join(lines))
        self.assertEqual(self.client.scan(TableName="events")["Items"], before)

    def test_by_default_a_send_just_made_is_not_listed(self):
        self.log(sent_log.sent_event("<new@x>", self.entity))
        self.assertEqual(self.run_main(), (0, ["1 EmailSent, 0 without an archived copy, 1 more too recent to tell"]))

    def test_the_days_match_what_the_events_store_keeps(self):
        keeps = inspect.signature(ds.DynamoDBStore.__init__).parameters["idempotency_ttl_seconds"].default
        self.assertEqual(keeps, un.MATCH_DAYS * 86_400)


if __name__ == "__main__":
    unittest.main()
