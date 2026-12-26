"""Tests for tail_events.py: row formatting and ordering on plain data, and the real scan against mocked DynamoDB."""
import contextlib
import io
import json
import os
import sys
import unittest
from datetime import timedelta, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

import tail_events as te  # noqa: E402

try:
    import boto3
    from moto import mock_aws
    import dynamodb_store as ds
    import idmint
    import sent_log
    import trusted_sender_service as tss
except ImportError:  # pragma: no cover
    boto3 = None

PST = timezone(timedelta(hours=-8))


def item(event_id, kind, ms, message=None, extra=None):
    evidence = {"rfcMessageId": {"S": message}} if message else {}
    evidence.update(extra or {})
    row = {"pk": {"S": f"EVENT#{event_id}"}, "type": {"S": kind}, "recorded_at_ms": {"N": str(ms)}}
    if evidence:
        row["evidence"] = {"M": evidence}
    return row


class Rows(unittest.TestCase):
    def test_oldest_first_and_only_the_last_n(self):
        items = [item("c", "EmailSent", 3000), item("a", "EmailSent", 1000), item("b", "SentEmailArchived", 2000)]
        lines = te.rows(items, 2, PST)
        self.assertEqual([ln.split()[3] for ln in lines], ["b", "c"])

    def test_the_time_is_readable_and_carries_its_offset(self):
        (line,) = te.rows([item("a", "EmailSent", 1798293473133)], 5, PST)
        self.assertTrue(line.startswith("2026-12-26 05:57:53-0800  EmailSent"), line)
        (utc,) = te.rows([item("a", "EmailSent", 1798293473133)], 5, timezone.utc)
        self.assertTrue(utc.startswith("2026-12-26 13:57:53+0000"), utc)

    def test_the_message_id_is_shown_when_there_is_one_and_a_dash_when_not(self):
        with_id, without = te.rows([item("a", "EmailSent", 1, "<x@email.amazonses.com>"), item("b", "Other", 2)], 5, PST)
        self.assertTrue(with_id.endswith("a  <x@email.amazonses.com>"), with_id)
        self.assertTrue(without.endswith("b  -"), without)

    def test_no_other_evidence_is_printed(self):
        (line,) = te.rows([item("a", "EmailSent", 1, "<x@y>", {"secret": {"S": "do-not-print"}})], 5, PST)
        self.assertNotIn("do-not-print", line)


class Cli(unittest.TestCase):
    def run_main(self, argv, environ, client=None):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = te.main(argv, client=client, environ=environ, tz=PST)
        return code, out.getvalue(), err.getvalue()

    def test_a_missing_table_name_is_named(self):
        code, out, err = self.run_main([], {})
        self.assertEqual((code, out), (2, ""))
        self.assertIn("TABLE_NAME", err)

    def test_n_must_be_positive(self):
        with self.assertRaises(SystemExit) as caught, contextlib.redirect_stderr(io.StringIO()):
            te.main(["-n", "0"], environ={"TABLE_NAME": "t"})
        self.assertEqual(caught.exception.code, 2)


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
        self.service = tss.TrustedSenderService(dictionary, ds.DynamoDBStore(self.client, "events"), None)
        self.entity = idmint.mint_entity_id()

    def log_sent(self, rfc):
        self.service.process_event(sent_log.sent_event(rfc, self.entity), principal=tss.Principal(self.entity, "system"))

    def test_a_real_event_comes_back_with_its_message_id_and_retry_keys_are_skipped(self):
        for n in range(3):
            self.log_sent(f"<m{n}@email.amazonses.com>")
        raw = self.client.scan(TableName="events")["Items"]
        self.assertGreater(len(raw), 3)                                    # the retry-key rows are in the table
        code, out, err = Cli().run_main(["-n", "50"], {"TABLE_NAME": "events"}, self.client)
        lines = out.splitlines()
        self.assertEqual((code, err, len(lines)), (0, "", 3))              # three events, no retry-key rows
        self.assertTrue(all("EmailSent" in ln and ln.endswith("@email.amazonses.com>") for ln in lines), lines)
        self.assertEqual(lines, sorted(lines))                              # oldest first
        self.assertEqual(len(Cli().run_main(["-n", "2"], {"TABLE_NAME": "events"}, self.client)[1].splitlines()), 2)

    def test_the_type_filter_and_an_empty_table(self):
        self.assertEqual(Cli().run_main([], {"TABLE_NAME": "events"}, self.client)[1].strip(), "no events")
        self.log_sent("<a@email.amazonses.com>")
        self.assertEqual(Cli().run_main(["--type", "SentEmailArchived"], {"TABLE_NAME": "events"}, self.client)[1].strip(), "no events")
        self.assertIn("EmailSent", Cli().run_main(["--type", "EmailSent"], {"TABLE_NAME": "events"}, self.client)[1])

    def test_every_page_is_followed(self):
        pages = [{"Items": [item("a", "EmailSent", 1)], "LastEvaluatedKey": {"pk": {"S": "EVENT#a"}}},
                 {"Items": [item("b", "EmailSent", 2)]}]

        class Paged:
            def __init__(self):
                self.calls = []

            def scan(self, **kw):
                self.calls.append(kw)
                return pages[len(self.calls) - 1]

        paged = Paged()
        self.assertEqual(len(te.scan_events(paged, "t")), 2)
        projection = paged.calls[0]["ProjectionExpression"].replace(" ", "").split(",")
        self.assertEqual(projection, ["pk", "#t", "recorded_at_ms", "evidence.rfcMessageId"])   # not the whole evidence
        self.assertEqual("ExclusiveStartKey" in paged.calls[1], True)


if __name__ == "__main__":
    unittest.main()
