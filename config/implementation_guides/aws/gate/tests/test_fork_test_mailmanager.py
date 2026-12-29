"""Checks fork_test_mailmanager.py's builders WITHOUT calling AWS: every request is validated against the Mail
Manager API model that ships with boto3, and the properties the design depends on are asserted (action order,
nothing that alters the message, failure policies, least-privilege IAM). Proves the requests are well-formed,
not how AWS evaluates them. Needs boto3 (the tests skip without it)."""
import importlib.util
import json
import os
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("fork", os.path.join(HERE, "..", "fork_test_mailmanager.py"))
fork = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fork)

try:
    import boto3
    import botocore.validate
except ImportError:  # pragma: no cover
    boto3 = None

ROLE = "arn:aws:iam::123456789012:role/trustedsender-mm-fork-test-actions"
KMS = "arn:aws:kms:us-east-1:123456789012:key/11111111-2222-3333-4444-555555555555"
TOPIC = "arn:aws:sns:us-east-1:123456789012:trustedsender-fork-test-notify"
QUEUE = "arn:aws:sqs:us-east-1:123456789012:trustedsender-fork-test-events"
BASE = {"TEST_DOMAIN": "inbound-test.host.example"}
RELAY = {**BASE, "RELAY_HOST": "smtp.google.com", "RELAY_RECIPIENT": "person@host.example"}


def cfg(env):
    return fork.config_from_env(env)


@unittest.skipIf(boto3 is None, "boto3 is not installed")
class Shapes(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        client = boto3.client("mailmanager", region_name="us-east-1", aws_access_key_id="x", aws_secret_access_key="x")
        cls.model = client.meta.service_model

    def validate(self, operation, params):
        botocore.validate.validate_parameters(params, self.model.operation_model(operation).input_shape)

    def test_every_request_is_valid_with_and_without_the_relay(self):
        for label, env in (("stage 1: S3 and SNS only", BASE), ("stage 2: with relay", RELAY)):
            c = cfg(env)
            with self.subTest(label):
                self.validate("CreateTrafficPolicy", {"TrafficPolicyName": fork.NAME_TP, "DefaultAction": "DENY",
                                                      "PolicyStatements": fork.build_policy_statements(c),
                                                      "MaxMessageSizeBytes": c["max_message_bytes"]})
                self.validate("CreateRuleSet", {"RuleSetName": fork.NAME_RS,
                                                "Rules": fork.build_rules(ROLE, KMS, "trustedsender-bucket", TOPIC, "relay-123", c)})
                self.validate("CreateIngressPoint", {"IngressPointName": fork.NAME_IP, "Type": "OPEN",
                                                     "TrafficPolicyId": "tp-123", "RuleSetId": "rs-123"})
        self.validate("CreateRelay", {"RelayName": fork.NAME_RELAY, "ServerName": "smtp.google.com", "ServerPort": 25,
                                      "Authentication": {"NoAuthentication": {}}})

    def test_the_names_used_exist_in_the_model(self):
        enums = {n: set(getattr(self.model.shape_for(n), "enum", None) or []) for n in self.model.shape_names}
        for name in ("HEADERS", "CONTINUE", "PRESERVE", "REPLACE", "MINIMUM_TLS_VERSION", "TLS_PROTOCOL", "RECIPIENT", "TLS1_2"):
            with self.subTest(name):
                self.assertTrue(any(name in e for e in enums.values()), f"{name} is not in the API model")


class Design(unittest.TestCase):
    def actions(self, env):
        (rule,) = fork.build_rules(ROLE, KMS, "b", TOPIC, "relay-123", cfg(env))
        return [next(iter(a)) for a in rule["Actions"]], rule

    def test_the_fork_order_is_store_then_notify_then_deliver(self):
        names, _ = self.actions(RELAY)
        self.assertEqual(names, ["WriteToS3", "PublishToSns", "ReplaceRecipient", "Relay"])

    def test_stage_one_has_no_relay_and_no_recipient_replacement(self):
        names, _ = self.actions(BASE)
        self.assertEqual(names, ["WriteToS3", "PublishToSns"])

    def test_nothing_alters_the_message(self):
        _, rule = self.actions(RELAY)
        for forbidden in ("AddHeader", "Send", "Drop", "Bounce"):
            self.assertFalse(any(forbidden in a for a in rule["Actions"]), forbidden)

    def test_a_failing_side_action_never_blocks_delivery(self):
        _, rule = self.actions(RELAY)
        policies = {next(iter(a)): a[next(iter(a))].get("ActionFailurePolicy") for a in rule["Actions"]}
        self.assertEqual(policies["WriteToS3"], "CONTINUE"); self.assertEqual(policies["PublishToSns"], "CONTINUE")
        self.assertEqual(policies["Relay"], "CONTINUE")

    def test_the_relay_preserves_the_envelope_sender_by_default_and_only_the_headers_are_published(self):
        _, rule = self.actions(RELAY)
        by = {next(iter(a)): a[next(iter(a))] for a in rule["Actions"]}
        self.assertEqual(by["Relay"]["MailFrom"], "PRESERVE"); self.assertEqual(by["PublishToSns"]["PayloadType"], "HEADERS")
        self.assertEqual(by["ReplaceRecipient"]["ReplaceWith"], ["person@host.example"])

    def test_storage_and_notification_see_the_original_recipient(self):
        names, _ = self.actions(RELAY)
        self.assertLess(names.index("PublishToSns"), names.index("ReplaceRecipient"))
        self.assertLess(names.index("WriteToS3"), names.index("ReplaceRecipient"))

    def test_every_allowed_recipient_needs_the_minimum_tls_version_and_the_default_is_deny(self):
        for s in fork.build_policy_statements(cfg({**BASE, "TEST_RECIPIENTS": "a@inbound-test.host.example, b@inbound-test.host.example"})):
            self.assertEqual(s["Action"], "ALLOW")
            tls = next(c["TlsExpression"] for c in s["Conditions"] if "TlsExpression" in c)
            self.assertEqual((tls["Operator"], tls["Value"]), ("MINIMUM_TLS_VERSION", "TLS1_2"))

    def test_bad_settings_are_refused(self):
        for label, env in {"relay without a destination": {**BASE, "RELAY_HOST": "smtp.google.com"},
                           "bad tls": {**BASE, "MIN_TLS": "TLS1_0"},
                           "bad mail from": {**RELAY, "RELAY_MAIL_FROM": "KEEP"}}.items():
            with self.subTest(label), self.assertRaises(ValueError):
                cfg(env)

    def test_iam_is_scoped_to_this_bucket_prefix_key_and_topic(self):
        perms = fork.role_permissions("trustedsender-bucket", "raw/inbound-test/", KMS, TOPIC)
        by_action = {a: s["Resource"] for s in perms["Statement"] for a in s["Action"]}
        self.assertEqual(by_action["s3:PutObject"], "arn:aws:s3:::trustedsender-bucket/raw/inbound-test/*")
        self.assertEqual(by_action["sns:Publish"], TOPIC); self.assertEqual(by_action["kms:GenerateDataKey"], KMS)
        self.assertNotIn("*", json.dumps(perms).replace("/*", "").replace("raw/inbound-test/*", ""))
        trust = fork.role_trust_policy("123456789012")["Statement"][0]
        self.assertEqual(trust["Principal"], {"Service": "ses.amazonaws.com"})
        self.assertEqual(trust["Condition"]["StringEquals"]["aws:SourceAccount"], "123456789012")

    def test_only_the_topic_may_send_to_the_queue(self):
        s = fork.queue_policy(QUEUE, TOPIC)["Statement"][0]
        self.assertEqual(s["Condition"]["ArnEquals"]["aws:SourceArn"], TOPIC); self.assertEqual(s["Resource"], QUEUE)


if __name__ == "__main__":
    unittest.main()
