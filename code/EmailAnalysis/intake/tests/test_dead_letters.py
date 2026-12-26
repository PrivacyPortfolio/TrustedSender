"""dead_letters.py against mocked SQS: looking changes nothing, and purging is hard to do by accident."""
import contextlib
import io
import json
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.dirname(HERE))

try:
    import boto3
    from moto import mock_aws
except ImportError:  # pragma: no cover
    boto3 = None

import dead_letters as dl  # noqa: E402


def notice(ses_id, address="someone@example.org"):
    inner = {"notificationType": "Received", "mail": {"messageId": ses_id, "source": address, "destination": [address]}}
    return json.dumps({"Type": "Notification", "Message": json.dumps(inner)})


def run(argv, client):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = dl.main(argv, client=client)
    return code, out.getvalue(), err.getvalue()


class SesId(unittest.TestCase):
    def test_reads_the_ses_message_id_or_gives_a_question_mark(self):
        self.assertEqual(dl.ses_id(notice("abc123")), "abc123")
        for body in ("not json", "{}", json.dumps({"Message": "no"}), json.dumps({"Message": json.dumps({})})):
            self.assertEqual(dl.ses_id(body), "?", body)


@unittest.skipIf(boto3 is None, "boto3 or moto is not available")
class Queues(unittest.TestCase):
    def setUp(self):
        self.mock = mock_aws()
        self.mock.start()
        self.addCleanup(self.mock.stop)
        self.sqs = boto3.client("sqs", region_name="us-east-1")
        self.dlq = self.sqs.create_queue(QueueName="ts-capture-CaptureDeadLetterQueue-X")["QueueUrl"]
        self.main_q = self.sqs.create_queue(QueueName="ts-capture-CaptureQueue-X")["QueueUrl"]

    def count(self, url):
        a = self.sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["All"])["Attributes"]
        return int(a["ApproximateNumberOfMessages"]) + int(a["ApproximateNumberOfMessagesNotVisible"])

    def test_looking_shows_ids_and_counts_but_no_address_or_body_and_removes_nothing(self):
        for n in range(3):
            self.sqs.send_message(QueueUrl=self.dlq, MessageBody=notice(f"ses{n}"))
        code, out, err = run(["--queue-url", self.dlq], self.sqs)
        self.assertEqual((code, err), (0, ""))
        self.assertIn("about 3 message(s)", out)
        for n in range(3):
            self.assertIn(f"SES ses{n}", out)
        self.assertNotIn("example.org", out)
        self.assertNotIn("someone", out)
        self.assertEqual(self.count(self.dlq), 3)
        visible = self.sqs.get_queue_attributes(QueueUrl=self.dlq, AttributeNames=["ApproximateNumberOfMessages"])["Attributes"]
        self.assertEqual(visible["ApproximateNumberOfMessages"], "3")           # still visible: looking hid nothing

    def test_an_empty_queue_says_so(self):
        code, out, _ = run(["--queue-url", self.dlq], self.sqs)
        self.assertEqual((code, out.strip().endswith("about 0 message(s)")), (0, True))

    def test_purge_needs_yes(self):
        self.sqs.send_message(QueueUrl=self.dlq, MessageBody=notice("a"))
        code, _, err = run(["--queue-url", self.dlq, "--purge"], self.sqs)
        self.assertEqual(code, 2)
        self.assertIn("--yes", err)
        self.assertEqual(self.count(self.dlq), 1)

    def test_purge_empties_a_dead_letter_queue(self):
        self.sqs.send_message(QueueUrl=self.dlq, MessageBody=notice("a"))
        code, out, _ = run(["--queue-url", self.dlq, "--purge", "--yes"], self.sqs)
        self.assertEqual((code, out.strip().endswith("purged"), self.count(self.dlq)), (0, True, 0))

    def test_the_main_queue_cannot_be_purged(self):
        self.sqs.send_message(QueueUrl=self.main_q, MessageBody=notice("a"))
        code, _, err = run(["--queue-url", self.main_q, "--purge", "--yes"], self.sqs)
        self.assertEqual((code, self.count(self.main_q)), (2, 1))
        self.assertIn("DeadLetter", err)

    def test_the_main_queue_can_still_be_looked_at(self):
        self.sqs.send_message(QueueUrl=self.main_q, MessageBody=notice("a"))
        self.assertEqual(run(["--queue-url", self.main_q], self.sqs)[0], 0)
        self.assertEqual(self.count(self.main_q), 1)


class Arguments(unittest.TestCase):
    def test_a_url_that_is_not_a_queue_is_refused(self):
        with self.assertRaises(SystemExit) as caught, contextlib.redirect_stderr(io.StringIO()):
            dl.main(["--queue-url", "http://x"], client=object())
        self.assertEqual(caught.exception.code, 2)


if __name__ == "__main__":
    unittest.main()
