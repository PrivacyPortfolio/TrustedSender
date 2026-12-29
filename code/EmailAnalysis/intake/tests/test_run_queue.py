"""run_queue.py against mocked SQS, S3 and DynamoDB: what it deletes, what it leaves, and a real archive run."""
import contextlib
import io
import json
import os
import re
import sys
import tempfile
import unittest
import unittest.mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, os.path.join(HERE, "..", "..", "tests"))

try:
    import boto3
    from moto import mock_aws
    import run_queue as rq
    import sent_archive as sa                 # puts the service code on the path
    import dynamodb_store as ds
    import idmint
    import trusted_sender_service as tss
    import test_sent_archive as tsa
    import test_trust_classifier as ttc
    ttc._key()
except (ImportError, OSError):  # pragma: no cover
    boto3 = None


@unittest.skipIf(boto3 is None, "boto3, moto, dkimpy or cryptography is not available")
class Runner(unittest.TestCase):
    def setUp(self):
        self.mock = mock_aws(); self.mock.start()
        self.sqs = boto3.client("sqs", region_name="us-east-1")
        self.url = self.sqs.create_queue(QueueName="capture-test", Attributes={"VisibilityTimeout": "0"})["QueueUrl"]
        self.lines = []

    def tearDown(self):
        self.mock.stop()

    def put(self, *bodies):
        for b in bodies:
            self.sqs.send_message(QueueUrl=self.url, MessageBody=b)

    def count(self, which):
        return int(self.sqs.get_queue_attributes(QueueUrl=self.url, AttributeNames=[which])["Attributes"][which])

    def left(self):
        """Messages still in the queue, visible or held back."""
        return self.count("ApproximateNumberOfMessages") + self.count("ApproximateNumberOfMessagesNotVisible")

    @staticmethod
    def refuse(marker):
        """A handler that refuses every message whose body contains marker."""
        def handler(event):
            return {"batchItemFailures": [{"itemIdentifier": r["messageId"]} for r in event["Records"] if marker in r["body"]]}
        return handler

    def test_accepted_messages_are_deleted_and_refused_ones_stay(self):
        self.put("good-1", "BAD-1", "good-2")
        out = rq.poll_once(self.sqs, self.url, self.refuse("BAD"), wait_seconds=0, log=self.lines.append)
        self.assertEqual(out, {"received": 3, "deleted": 2, "failed": 1})
        self.assertEqual((self.left(), self.count("ApproximateNumberOfMessagesNotVisible")), (1, 1))   # held back, not gone

    def test_a_handler_that_raises_deletes_nothing(self):
        self.put("a", "b")

        def boom(event):
            raise RuntimeError("secret-body-text")
        out = rq.poll_once(self.sqs, self.url, boom, wait_seconds=0, log=self.lines.append)
        self.assertEqual(out, {"received": 2, "deleted": 0, "failed": 2})
        self.assertEqual(self.left(), 2)
        self.assertEqual(self.lines, ["batch of 2 not accepted: RuntimeError"])         # the type, never the message

    def test_a_refused_message_is_not_received_again_in_the_same_run(self):
        self.put("BAD-1")
        calls = []
        out = rq.run(self.sqs, self.url, lambda e: calls.append(1) or self.refuse("BAD")(e), wait_seconds=0, log=self.lines.append)
        self.assertEqual((out, len(calls)), ({"received": 1, "deleted": 0, "failed": 1}, 1))   # the queue's own delay is 0 here

    def test_an_empty_queue_is_zero_and_stops(self):
        self.assertEqual(rq.run(self.sqs, self.url, self.refuse("x"), wait_seconds=0, log=self.lines.append),
                         {"received": 0, "deleted": 0, "failed": 0})

    def test_it_stops_after_max_messages(self):
        self.put(*[f"m{n}" for n in range(25)])
        out = rq.run(self.sqs, self.url, lambda e: {"batchItemFailures": []}, max_messages=12, wait_seconds=0, log=self.lines.append)
        self.assertEqual((out["received"], out["deleted"]), (12, 12))
        self.assertEqual(self.left(), 13)

    def test_it_drains_a_queue_smaller_than_the_limit(self):
        self.put(*[f"m{n}" for n in range(14)])
        out = rq.run(self.sqs, self.url, lambda e: {"batchItemFailures": []}, max_messages=100, wait_seconds=0, log=self.lines.append)
        self.assertEqual((out["received"], out["deleted"], self.left()), (14, 14, 0))

    def test_what_it_prints_never_holds_a_message_body(self):
        self.put("SECRET-BODY-1", "SECRET-BODY-2")
        rq.run(self.sqs, self.url, self.refuse("SECRET"), max_messages=2, wait_seconds=0, log=self.lines.append)
        self.assertTrue(self.lines)
        self.assertNotIn("SECRET", " ".join(self.lines))

    def test_the_lambda_event_has_the_fields_a_handler_reads(self):
        self.put("hello")
        seen = []
        rq.poll_once(self.sqs, self.url, lambda e: seen.append(e) or {"batchItemFailures": []}, wait_seconds=0)
        (rec,) = seen[0]["Records"]
        self.assertEqual((rec["body"], rec["eventSource"]), ("hello", "aws:sqs"))
        self.assertTrue(rec["messageId"] and rec["receiptHandle"])

    def test_the_command_line_checks_what_it_is_given(self):
        q = "https://sqs.us-east-1.amazonaws.com/1/q"
        for argv in ([], ["--handler", "sent_archive"], ["--handler", "sent_archive", "--queue-url", "http://x"],
                     ["--handler", "sent_archive", "--queue-url", q, "--max-messages", "0"]):
            with self.assertRaises(SystemExit) as caught, contextlib.redirect_stderr(io.StringIO()):
                rq.main(argv)
            self.assertEqual(caught.exception.code, 2, argv)

    def test_a_missing_variable_is_named(self):
        err = io.StringIO()
        with unittest.mock.patch.dict(os.environ, {"AWS_DEFAULT_REGION": "us-east-1"}, clear=True), contextlib.redirect_stderr(err):
            code = rq.main(["--handler", "sent_archive", "--queue-url", "https://sqs.us-east-1.amazonaws.com/1/q"])
        self.assertEqual(code, 2)
        self.assertIn("TABLE_NAME", err.getvalue())

    def test_no_region_is_a_message_not_a_traceback(self):
        err = io.StringIO()
        nowhere = os.path.join(tempfile.gettempdir(), "no-such-aws-file")      # a region in the tester's own AWS config must not count
        env = {"AWS_CONFIG_FILE": nowhere, "AWS_SHARED_CREDENTIALS_FILE": nowhere}
        with unittest.mock.patch.dict(os.environ, env, clear=True), unittest.mock.patch.object(boto3, "DEFAULT_SESSION", None), \
                contextlib.redirect_stderr(err):         # boto3 keeps one session for the process; an earlier test's region must not leak in
            code = rq.main(["--handler", "sent_archive", "--queue-url", "https://sqs.us-east-1.amazonaws.com/1/q"])
        self.assertEqual((code, err.getvalue().strip()), (2, "error: set AWS_DEFAULT_REGION"))

    def test_a_new_entity_id_is_a_valid_one(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(rq.main(["--new-entity"]), 0)
        self.assertRegex(out.getvalue().strip(), tss.FORMATS["entity-id"])


@unittest.skipIf(boto3 is None, "boto3, moto, dkimpy or cryptography is not available")
class LoggingStarts(unittest.TestCase):
    """The point of the runner: a captured copy goes in, events come out of a real DynamoDB table."""

    def test_a_captured_message_becomes_events_in_the_table(self):
        with mock_aws():
            region = {"region_name": "us-east-1"}
            s3, ddb, sqs = (boto3.client(n, **region) for n in ("s3", "dynamodb", "sqs"))
            s3.create_bucket(Bucket=tsa.BUCKET)
            s3.put_bucket_versioning(Bucket=tsa.BUCKET, VersioningConfiguration={"Status": "Enabled"})
            ds.create_table(ddb, "events")
            with open(os.path.join(HERE, "..", "..", "..", "data-dictionary", "dictionary.source.json"), encoding="utf-8") as f:
                dictionary = json.load(f)
            store, entity = ds.DynamoDBStore(ddb, "events"), idmint.mint_entity_id()
            archive = sa.Archive(tss.TrustedSenderService(dictionary, store, None), s3, tsa.BUCKET, tsa.PREFIX, ["host.example"],
                                 entity, log=lambda line: None, dnsfunc=ttc.dns)
            url = sqs.create_queue(QueueName="q", Attributes={"VisibilityTimeout": "0"})["QueueUrl"]
            s3.put_object(Bucket=tsa.BUCKET, Key=tsa.PREFIX + "obj1", Body=tsa.message())
            sqs.send_message(QueueUrl=url, MessageBody=tsa.notification(tsa.PREFIX + "obj1"))
            sqs.send_message(QueueUrl=url, MessageBody=tsa.notification(tsa.PREFIX + "missing"))   # a notice for nothing
            out = rq.run(sqs, url, archive.handler, wait_seconds=0, log=lambda line: None)
            self.assertEqual(out, {"received": 2, "deleted": 1, "failed": 1})
            types = sorted(i["type"]["S"] for i in ddb.scan(TableName="events")["Items"] if "type" in i)
            self.assertEqual(types, ["EmailSent", "SentEmailArchived"])


if __name__ == "__main__":
    unittest.main()
