"""Tests for sns_intake.py. S3 is mocked with moto; the events go through the REAL TrustedSenderService (validated
against the dictionary, authorized as the system, written to an in-memory store). The notification shape follows
the Mail Manager "Publish to SNS" documentation; the Received header formats are typical, not captured from
Mail Manager, so the canary still has to confirm them. Needs boto3 and moto."""
import hashlib
import json
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))  # the code under test

try:
    import boto3
    from moto import mock_aws
    import sns_intake as si
    import idmint
    import trusted_sender_service as tss
except ImportError:  # pragma: no cover
    boto3 = None

BUCKET, PREFIX = "trustedsender-test-bucket", "raw/inbound-test/"
MSG_ID = "4rn3m4e5l6v7q8r9s0t1u2v3w4x5y6z7"
RAW = b"From: Sender <sender@example.org>\r\nTo: test@inbound-test.host.example\r\nSubject: Quarterly records\r\nMessage-ID: <abc@example.org>\r\n\r\nhello\r\n"
SECRETS = ("sender@example.org", "test@inbound-test.host.example", "Quarterly records", "hello")


def notification(message_id=MSG_ID, recipients=("test@inbound-test.host.example",), received=None, truncated=False, extra_headers=()):
    received = received if received is not None else "from mail.example.org by mm.amazonaws.com with ESMTPS (version=TLSv1.3 cipher=TLS_AES_256_GCM_SHA384)"
    headers = [{"name": "Received", "value": received}, {"name": "Received", "value": "from laptop by mail.example.org with ESMTP"},
               {"name": "From", "value": "Sender <sender@example.org>"}, {"name": "To", "value": "test@inbound-test.host.example"},
               {"name": "Subject", "value": "Quarterly records"}, {"name": "Message-ID", "value": "<abc@example.org>"},
               {"name": "In-Reply-To", "value": "<orig@host.example>"}, {"name": "References", "value": "<orig@host.example> <mid@example.org>"},
               {"name": "X-Task-Id", "value": "3f2c9a60-1111-4222-8333-444455556666"}, *extra_headers]
    return {"notificationType": "Received",
            "mail": {"timestamp": "2026-11-30T10:00:00.000Z", "source": "sender@example.org", "messageId": message_id,
                     "destination": ["test@inbound-test.host.example"], "headersTruncated": truncated, "headers": headers},
            "receipt": {"timestamp": "2026-11-30T10:00:01.000Z", "recipients": list(recipients), "type": "SNS",
                        "spamVerdict": {"status": "PASS"}, "virusVerdict": {"status": "PASS"}, "spfVerdict": {"status": "FAIL"},
                        "dkimVerdict": {"status": "PASS"}, "dmarcVerdict": {"status": "PASS"}}}


def envelope(n):
    return json.dumps({"Type": "Notification", "MessageId": "sns-1", "Message": json.dumps(n)})


@unittest.skipIf(boto3 is None, "boto3 and moto are not installed")
class IntakeBase(unittest.TestCase):
    def setUp(self):
        self.mock = mock_aws(); self.mock.start()
        self.s3 = boto3.client("s3", region_name="us-east-1")
        self.s3.create_bucket(Bucket=BUCKET)
        self.s3.put_bucket_versioning(Bucket=BUCKET, VersioningConfiguration={"Status": "Enabled"})
        self.s3.put_object(Bucket=BUCKET, Key=PREFIX + MSG_ID, Body=RAW)
        with open(os.path.join(HERE, "..", "..", "..", "data-dictionary", "dictionary.source.json"), encoding="utf-8") as f:
            self.dictionary = json.load(f)
        self.store, self.lines = tss.MemoryStore(), []
        self.entity = idmint.mint_entity_id()
        self.service = tss.TrustedSenderService(self.dictionary, self.store, None)
        self.intake = si.Intake(self.service, self.s3, BUCKET, PREFIX, self.entity, log=self.lines.append)

    def tearDown(self):
        self.mock.stop()

    def logged(self, receipt):
        return self.store.get(receipt["event_id"])


class ParsingTests(unittest.TestCase):
    @unittest.skipIf(boto3 is None, "boto3 and moto are not installed")
    def test_tls_version_from_typical_received_headers(self):
        cases = {"by x with ESMTPS (version=TLS1_3 cipher=TLS_AES_128_GCM_SHA256 bits=128/128)": "TLSv1.3",
                 "by x (Postfix) with ESMTPS (using TLSv1.2 with cipher ECDHE-RSA)": "TLSv1.2",
                 "by x with ESMTPS (version=TLSv1.2 cipher=ECDHE)": "TLSv1.2", "by x with ESMTP": None}
        for header, expected in cases.items():
            with self.subTest(header):
                self.assertEqual(si.tls_version([header]), expected)

    @unittest.skipIf(boto3 is None, "boto3 and moto are not installed")
    def test_the_topmost_received_header_that_states_a_version_wins(self):
        self.assertEqual(si.tls_version(["by a with ESMTP", "by b (version=TLSv1.2 cipher=x)", "by c (version=TLSv1.3 cipher=y)"]), "TLSv1.2")

    @unittest.skipIf(boto3 is None, "boto3 and moto are not installed")
    def test_unwrap_accepts_envelopes_raw_notifications_and_ignores_control_messages(self):
        n = notification()
        self.assertEqual(si.unwrap(envelope(n)), n); self.assertEqual(si.unwrap(json.dumps(n)), n)
        self.assertIsNone(si.unwrap(json.dumps({"Type": "SubscriptionConfirmation", "Message": "x"})))

    @unittest.skipIf(boto3 is None, "boto3 and moto are not installed")
    def test_parse_extracts_alias_candidates_verdicts_and_flags(self):
        p = si.parse(notification(truncated=True))
        self.assertEqual((p["rfc_message_id"], p["in_reply_to"]), ("<abc@example.org>", "<orig@host.example>"))
        self.assertEqual(p["references"], ["<orig@host.example>", "<mid@example.org>"])
        self.assertEqual(p["x_task_id"], "3f2c9a60-1111-4222-8333-444455556666")
        self.assertEqual(p["verdicts"]["spfVerdict"], "FAIL"); self.assertTrue(p["headers_truncated"])
        self.assertIsNone(si.parse({"notificationType": "Bounce"}))


class IntakeTests(IntakeBase):
    def test_a_received_notification_becomes_an_email_received_event(self):
        r = self.intake.process_body(envelope(notification()))
        self.assertEqual(r["status"], "logged")
        rec = self.logged(r); ev = rec["evidence"]
        self.assertEqual((rec["type"], rec["actor_type"], rec["actor"], rec["acted_for"]), ("EmailReceived", "system", self.entity, self.entity))
        self.assertEqual(rec["authorization"], {"by": "system"})
        self.assertEqual((ev["pointerStatus"], ev["s3Bucket"], ev["s3Key"], ev["s3ObjectCount"]), ("ok", BUCKET, PREFIX + MSG_ID, 1))
        self.assertEqual(ev["sha256"], hashlib.sha256(RAW).hexdigest()); self.assertEqual(ev["sizeBytes"], len(RAW))
        self.assertTrue(ev.get("s3VersionId"))
        self.assertEqual((ev["tlsVersion"], ev["dkimVerdict"], ev["spfVerdict"], ev["dmarcVerdict"]), ("TLSv1.3", "PASS", "FAIL", "PASS"))
        self.assertEqual((ev["providerMessageId"], ev["rfcMessageId"], ev["recipientCount"], ev["source"]), (MSG_ID, "<abc@example.org>", 1, "mail-manager"))
        self.assertEqual(ev["xTaskId"], "3f2c9a60-1111-4222-8333-444455556666")

    def test_no_address_or_subject_is_recorded_or_logged(self):
        r = self.intake.process_body(envelope(notification()))
        text = json.dumps(self.logged(r)) + json.dumps(self.lines)
        for secret in SECRETS:
            self.assertNotIn(secret, text, secret)

    def test_a_redelivered_notification_returns_the_first_event(self):
        body = envelope(notification())
        a, b = self.intake.process_body(body), self.intake.process_body(body)
        self.assertEqual((a["event_id"], b["status"]), (b["event_id"], "duplicate")); self.assertEqual(len(self.store._events), 1)

    def test_a_second_recipient_group_of_the_same_message_is_its_own_event(self):
        a = self.intake.process_body(envelope(notification()))
        b = self.intake.process_body(envelope(notification(recipients=("other@inbound-test.host.example",))))
        self.assertNotEqual(a["event_id"], b["event_id"])

    def test_a_missing_object_is_logged_as_missing_with_an_error_line(self):
        r = self.intake.process_body(envelope(notification(message_id="nosuchobject00000000000000000000")))
        ev = self.logged(r)["evidence"]
        self.assertEqual((ev["pointerStatus"], ev["s3ObjectCount"]), ("missing", 0)); self.assertNotIn("s3Key", ev)
        self.assertTrue(any(l["msg"] == "s3_object_missing" for l in self.lines))

    def test_variants_of_the_same_message_are_counted(self):
        self.s3.put_object(Bucket=BUCKET, Key=PREFIX + MSG_ID + "_7f54cdb2", Body=RAW)
        ev = self.logged(self.intake.process_body(envelope(notification())))["evidence"]
        self.assertEqual((ev["s3ObjectCount"], ev["s3Key"]), (2, PREFIX + MSG_ID))

    def test_oversized_objects_are_not_hashed_but_are_still_pointed_at(self):
        old, si.MAX_HASH_BYTES = si.MAX_HASH_BYTES, 10
        try:
            ev = self.logged(self.intake.process_body(envelope(notification())))["evidence"]
        finally:
            si.MAX_HASH_BYTES = old
        self.assertNotIn("sha256", ev); self.assertEqual(ev["sizeBytes"], len(RAW)); self.assertEqual(ev["pointerStatus"], "ok")

    def test_truncated_headers_are_flagged(self):
        self.assertTrue(self.logged(self.intake.process_body(envelope(notification(truncated=True))))["evidence"]["headersTruncated"])

    def test_other_notifications_and_control_messages_are_ignored(self):
        self.assertIsNone(self.intake.process_body(envelope({"notificationType": "Bounce", "mail": {}})))
        self.assertIsNone(self.intake.process_body(json.dumps({"Type": "SubscriptionConfirmation", "Message": "x"})))
        self.assertEqual(self.store._events, {})

    def test_a_missing_tls_version_just_omits_the_field(self):
        ev = self.logged(self.intake.process_body(envelope(notification(received="by mm with ESMTP"))))["evidence"]
        self.assertNotIn("tlsVersion", ev)


class BatchTests(IntakeBase):
    def test_a_bad_record_fails_alone_and_the_rest_are_logged(self):
        batch = {"Records": [{"messageId": "m1", "body": envelope(notification())},
                             {"messageId": "m2", "body": "{not json"},
                             {"messageId": "m3", "body": envelope(notification(recipients=("b@inbound-test.host.example",)))}]}
        self.assertEqual(self.intake.handler(batch), {"batchItemFailures": [{"itemIdentifier": "m2"}]})
        self.assertEqual(len(self.store._events), 2)
        self.assertTrue(any(l["msg"] == "intake_failed" for l in self.lines))

    def test_an_s3_failure_is_retried_not_dropped(self):
        class Broken:
            def list_objects_v2(self, **kw):
                raise ConnectionError("S3 unavailable")
        intake = si.Intake(self.service, Broken(), BUCKET, PREFIX, self.entity, log=self.lines.append)
        self.assertEqual(intake.handler({"Records": [{"messageId": "m1", "body": envelope(notification())}]}),
                         {"batchItemFailures": [{"itemIdentifier": "m1"}]})
        self.assertEqual(self.store._events, {})

    def test_the_dictionary_accepts_every_evidence_field_the_intake_produces(self):
        allowed = set(self.dictionary["events"]["EmailReceived"]["evidence"])
        ev = self.logged(self.intake.process_body(envelope(notification(truncated=True))))["evidence"]
        self.assertFalse(set(ev) - allowed)


if __name__ == "__main__":
    unittest.main()
