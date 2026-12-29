"""Tests for sent_archive.py. S3 and DynamoDB are mocked with moto; messages are really DKIM-signed with a throwaway key.
Needs boto3, moto, dkimpy and cryptography; the tests skip if one is missing."""
import hashlib
import json
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, os.path.join(HERE, "..", "..", "tests"))  # signing helpers from the classifier tests

try:
    import boto3
    from moto import mock_aws
    import dkim
    import sent_archive as sa  # adds TrustedSenderService to sys.path
    import dynamodb_store as ds
    import idmint
    import sent_log
    import test_trust_classifier as ttc
    import trusted_sender_service as tss
    ttc._key()  # needs cryptography
except (ImportError, OSError):  # pragma: no cover
    boto3 = None

BUCKET, PREFIX, MID = "trustedsender-test-bucket", "raw/sent/", "<m1@mail.example.org>"


def message(sender="me@host.example", signer="host.example", extra="", mid=MID, body="hello"):
    head = f"Message-ID: {mid}\r\n" if mid else ""
    raw = (f"From: {sender}\r\nTo: someone@unknown.test\r\nSubject: Records\r\n{head}{extra}\r\n{body}\r\n").encode()
    if not signer:
        return raw
    return dkim.sign(raw, b"sel", signer.encode(), ttc._key()[0], include_headers=[b"from", b"to", b"subject"]) + raw


def notification(key, bucket=BUCKET):
    n = {"notificationType": "Received", "mail": {"messageId": "x"},
         "receipt": {"action": {"type": "S3", "bucketName": bucket, "objectKey": key}}}
    return json.dumps({"Type": "Notification", "Message": json.dumps(n)})


@unittest.skipIf(boto3 is None, "boto3, moto, dkimpy or cryptography is not available")
class Archiving(unittest.TestCase):
    def setUp(self):
        self.mock = mock_aws(); self.mock.start()
        self.s3 = boto3.client("s3", region_name="us-east-1")
        self.s3.create_bucket(Bucket=BUCKET)
        self.s3.put_bucket_versioning(Bucket=BUCKET, VersioningConfiguration={"Status": "Enabled"})
        db = boto3.client("dynamodb", region_name="us-east-1")
        ds.create_table(db, "events")
        with open(os.path.join(HERE, "..", "..", "..", "data-dictionary", "dictionary.source.json"), encoding="utf-8") as f:
            dictionary = json.load(f)
        self.store, self.lines, self.entity = ds.DynamoDBStore(db, "events"), [], idmint.mint_entity_id()
        self.service = tss.TrustedSenderService(dictionary, self.store, None)
        self.principal = tss.Principal(self.entity, "system")
        self.archive = sa.Archive(self.service, self.s3, BUCKET, PREFIX, ["host.example"], self.entity,
                                  log=self.lines.append, dnsfunc=ttc.dns)

    def tearDown(self):
        self.mock.stop()

    def put(self, raw, key=PREFIX + "obj1"):
        self.s3.put_object(Bucket=BUCKET, Key=key, Body=raw)
        return notification(key)

    def sent(self):
        return self.service.find_logged(sent_log.sent_key(MID), principal=self.principal)

    def refused(self, body, code):
        with self.assertRaises(sa.Refused) as caught:
            self.archive.process_body(body)
        self.assertEqual(str(caught.exception), code)
        self.assertIsNone(self.sent())

    def test_a_hand_sent_copy_is_logged_as_sent_and_archived(self):
        raw = message()
        receipt = self.archive.process_body(self.put(raw))
        record = self.store.get(receipt["event_id"])
        self.assertEqual(record["type"], "SentEmailArchived")
        self.assertEqual(record["evidence"]["sha256"], hashlib.sha256(raw).hexdigest())
        self.assertTrue(record["evidence"]["s3VersionId"])
        self.assertEqual(self.sent()["evidence"], {"rfcMessageId": MID})
        for secret in ("someone@", "me@host.example", "Records", "hello"):
            self.assertNotIn(secret, json.dumps([record["evidence"], self.lines]))

    def test_a_redelivered_notification_adds_nothing(self):
        body = self.put(message())
        first, second = self.archive.process_body(body), self.archive.process_body(body)
        self.assertEqual((second["status"], second["event_id"]), ("duplicate", first["event_id"]))

    def test_an_orphan_is_refused_until_its_send_is_logged(self):
        body = self.put(message(extra="X-Task-Id: t\r\n"))
        self.refused(body, "no_email_sent")
        message_id = "01890a5d-ac96-774b-bcce-b302099a8057"
        self.service.process_event(sent_log.sent_event(MID, self.entity, message_id), principal=self.principal)
        record = self.store.get(self.archive.process_body(body)["event_id"])
        self.assertEqual(record["message"], message_id)

    def test_copies_that_are_not_authenticated_as_ours_are_refused(self):
        for raw in (message(signer=None), message(signer="other.test"), message("x@other.test", "other.test"),
                    message().replace(b"hello", b"altered")):
            self.refused(self.put(raw), "not_authenticated_own_domain")

    def test_no_message_id_and_wrong_store_are_refused(self):
        self.refused(self.put(message(mid=None)), "no_single_message_id")
        self.refused(notification("raw/inbound/obj1"), "not_the_capture_store")
        self.refused(notification(PREFIX + "obj1", bucket="other"), "not_the_capture_store")

    def test_the_handler_leaves_only_failures_in_the_queue(self):
        good, bad = self.put(message()), self.put(message(signer=None), PREFIX + "obj2")
        out = self.archive.handler({"Records": [{"messageId": "a", "body": good}, {"messageId": "b", "body": bad}]})
        self.assertEqual(out, {"batchItemFailures": [{"itemIdentifier": "b"}]})


if __name__ == "__main__":
    unittest.main()
