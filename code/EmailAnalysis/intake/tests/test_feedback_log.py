"""Tests for feedback_log.py: notices in SES's documented shape, with DynamoDB and SQS mocked by moto.
Needs boto3 and moto; the tests skip if one is missing."""
import contextlib
import io
import json
import os
import sys
import unittest
import unittest.mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

try:
    import boto3
    from moto import mock_aws
    import feedback_log as fl  # adds TrustedSenderService to sys.path
    import dynamodb_send_store as dss
    import dynamodb_store as ds
    import idmint
    import run_queue as rq
    import trusted_sender_service as tss
except ImportError:  # pragma: no cover
    boto3 = None

SES_ID, CAPTURE, PERSON = "0100abc-000000", "capture@inbound.own.test", "person@elsewhere.test"
RFC_ID = "<0100abc-000000@email.amazonses.com>"
TASK, MESSAGE = "3f2c9a60-1111-4222-8333-444455556666", "01890a5d-ac96-774b-bcce-b302099a8057"
WHEN = "2026-01-05T00:41:02.669Z"


def wrap(notice):
    return json.dumps({"Type": "Notification", "Message": notice if isinstance(notice, str) else json.dumps(notice)})


def mail(ses_id):
    return {"messageId": ses_id, "source": "me@own.test", "destination": [PERSON, CAPTURE], "tags": {"task_id": [TASK]},
            "commonHeaders": {"subject": "Private subject"}}


def bounce(*to, ses_id=SES_ID, feedback="fb-1", kind="Permanent", sub="General"):
    return wrap({"eventType": "Bounce", "mail": mail(ses_id), "bounce": {
        "bounceType": kind, "bounceSubType": sub, "feedbackId": feedback, "timestamp": WHEN,
        "bouncedRecipients": [{"emailAddress": a, "status": "5.1.1", "diagnosticCode": "smtp; 550 private text"}
                              for a in to or (PERSON,)]}})


def complaint(*to, ses_id=SES_ID, feedback="fc-1", sub=None):
    return wrap({"eventType": "Complaint", "mail": mail(ses_id), "complaint": {
        "complainedRecipients": [{"emailAddress": a} for a in to or (PERSON,)], "feedbackId": feedback, "timestamp": WHEN,
        "complaintSubType": sub, "complaintFeedbackType": "abuse"}})


@unittest.skipIf(boto3 is None, "boto3 or moto is not available")
class FeedbackLog(unittest.TestCase):
    def setUp(self):
        self.mock = mock_aws()
        self.mock.start()
        self.addCleanup(self.mock.stop)
        self.db = boto3.client("dynamodb", region_name="us-east-1")
        ds.create_table(self.db, "events")
        self.db.create_table(TableName="sends", BillingMode="PAY_PER_REQUEST",
                             AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
                             KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}])
        with open(os.path.join(HERE, "..", "..", "..", "data-dictionary", "dictionary.source.json"), encoding="utf-8") as f:
            dictionary = json.load(f)
        self.sends = dss.DynamoMappingStore(self.db, "sends")
        self.sends.reserve("k", TASK, MESSAGE)
        self.sends.complete("k", SES_ID)
        self.lines, self.entity = [], idmint.mint_entity_id()
        self.service = tss.TrustedSenderService(dictionary, ds.DynamoDBStore(self.db, "events"), None)
        self.feedback = fl.Feedback(self.service, self.sends, CAPTURE, self.entity, "us-east-1", log=self.lines.append)

    def events(self):
        return [ds.DynamoDBStore(self.db, "events").get(i["pk"]["S"].removeprefix("EVENT#"))
                for i in self.db.scan(TableName="events")["Items"] if i["pk"]["S"].startswith("EVENT#")]

    def refused(self, body, code):
        with self.assertRaises(fl.Refused) as caught:
            self.feedback.process_body(body)
        self.assertEqual(str(caught.exception), code)
        self.assertEqual(self.events(), [])

    def test_a_bounce_is_logged_with_the_message_it_is_about(self):
        self.feedback.process_body(bounce())
        (event,) = self.events()
        self.assertEqual((event["type"], event["message"], event["evidence"]),
                         ("BounceReceived", MESSAGE, {"rfcMessageId": RFC_ID, "reason": "Permanent/General"}))
        self.assertEqual(event["occurred_at"], WHEN)                # when it happened, not when the queue was read

    def test_a_complaint_is_logged_with_the_message_it_is_about(self):
        self.feedback.process_body(complaint())
        (event,) = self.events()
        self.assertEqual((event["type"], event["message"], event["evidence"]),
                         ("ComplaintReceived", MESSAGE, {"rfcMessageId": RFC_ID}))

    def test_nothing_personal_reaches_an_event_or_a_log_line(self):
        records = [{"messageId": str(n), "body": b} for n, b in enumerate(
            [bounce(), complaint(), bounce(PERSON, CAPTURE, feedback="fb-2"), bounce(CAPTURE), bounce(ses_id="other")])]
        self.feedback.handler({"Records": records})
        self.assertEqual(len(self.events()), 3)
        seen = json.dumps([self.events(), self.lines], default=str)
        for secret in ("person@", "capture@", "me@own", "Private subject", "private text"):
            self.assertNotIn(secret, seen)

    def test_the_same_notice_twice_is_one_event(self):
        first, second = self.feedback.process_body(bounce()), self.feedback.process_body(bounce())
        self.assertEqual((second["status"], second["event_id"]), ("duplicate", first["event_id"]))
        self.assertEqual(len(self.events()), 1)

    def test_two_bounces_of_one_send_are_two_events(self):
        self.feedback.process_body(bounce(feedback="fb-1"))
        self.feedback.process_body(bounce(feedback="fb-2"))
        self.assertEqual(len(self.events()), 2)

    def test_a_send_the_store_does_not_hold_is_refused_even_when_the_notice_names_a_task(self):
        self.refused(bounce(ses_id="not-ours"), "unknown_send")
        self.refused(complaint(ses_id="not-ours"), "unknown_send")

    def test_a_notice_about_the_capture_copy_alone_is_not_the_recipients(self):
        self.refused(bounce(CAPTURE), "capture_copy_only")
        self.refused(bounce(f"Capture <{CAPTURE.upper()}>"), "capture_copy_only")
        self.refused(complaint(CAPTURE), "capture_copy_only")

    def test_a_notice_about_both_is_logged_and_the_capture_copy_is_mentioned(self):
        self.feedback.process_body(bounce(PERSON, CAPTURE))
        self.assertEqual(len(self.events()), 1)
        self.assertIn("capture_copy_in_the_same_notice", [ln["msg"] for ln in self.lines])

    def test_a_notice_that_names_nobody_is_refused(self):
        self.refused(bounce(""), "no_recipient_named")

    def test_a_complaint_ses_made_from_a_suppression_list_is_not_a_recipients_complaint(self):
        self.refused(complaint(sub="OnAccountSuppressionList"), "complaint_from_a_suppression_list")

    def test_a_reason_is_only_ever_a_type_and_a_subtype(self):
        for kind, sub in ((None, "General"), ("Permanent", "550 user person@elsewhere.test unknown"), ("", "")):
            self.refused(bounce(kind=kind, sub=sub), "no_bounce_type")

    def test_other_notices_and_the_setup_notice_are_accepted_and_not_logged(self):
        for body in (wrap({"eventType": "Delivery", "mail": mail(SES_ID)}), wrap(fl.SETUP_NOTICE + " event publishing."),
                     json.dumps({"Type": "SubscriptionConfirmation", "Message": "x"})):
            self.assertIsNone(self.feedback.process_body(body))
        self.assertEqual(self.events(), [])

    def test_a_body_that_is_not_a_notice_stays_in_the_queue(self):
        out = self.feedback.handler({"Records": [{"messageId": "1", "body": wrap("something else")}, {"messageId": "2", "body": bounce()}]})
        self.assertEqual(out, {"batchItemFailures": [{"itemIdentifier": "1"}]})
        self.assertEqual(len(self.events()), 1)

    def test_the_runner_logs_what_it_can_and_leaves_the_rest_in_the_queue(self):
        sqs = boto3.client("sqs", region_name="us-east-1")
        url = sqs.create_queue(QueueName="feedback")["QueueUrl"]
        for body in (bounce(), complaint(), bounce(ses_id="not-ours")):
            sqs.send_message(QueueUrl=url, MessageBody=body)
        env = {"AWS_DEFAULT_REGION": "us-east-1", "AWS_ACCESS_KEY_ID": "x", "AWS_SECRET_ACCESS_KEY": "x", "TABLE_NAME": "events",
               "SEND_STORE_TABLE": "sends", "CAPTURE_BCC": CAPTURE, "SYSTEM_ENTITY_ID": self.entity}
        out = io.StringIO()
        with unittest.mock.patch.dict(os.environ, env), unittest.mock.patch.object(boto3, "DEFAULT_SESSION", None), \
                contextlib.redirect_stdout(out):
            code = rq.main(["--handler", "feedback_log", "--queue-url", url.replace("http://", "https://"), "--max-messages", "3"])
        self.assertEqual(code, 1, out.getvalue())
        self.assertIn("accepted 2, left in the queue 1", out.getvalue())
        self.assertEqual(sorted(e["type"] for e in self.events()), ["BounceReceived", "ComplaintReceived"])


if __name__ == "__main__":
    unittest.main()
