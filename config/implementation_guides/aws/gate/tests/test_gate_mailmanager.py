"""Checks gate_mailmanager.py's configuration builders WITHOUT calling AWS.

Every request the script would send is validated against the Mail Manager API model that ships with boto3, and the
attribute, operator and TLS names it relies on are looked up in that same model. This proves the requests are
well-formed. It does NOT prove how AWS evaluates them: see README.md for what still needs a live test.
Needs boto3 (the tests skip without it).
"""
import importlib.util
import os
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("gate", os.path.join(HERE, "..", "gate_mailmanager.py"))
gate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate)

try:
    import boto3
    import botocore.validate
except ImportError:  # pragma: no cover
    boto3 = None

ROLE = "arn:aws:iam::123456789012:role/trustedsender-mm-role"
KMS = "arn:aws:kms:us-east-1:123456789012:key/11111111-2222-3333-4444-555555555555"
VARIANTS = {
    "default": dict(gate.GATE),
    "blocked cidr and capture on": {**gate.GATE, "blocked_cidrs": ["203.0.113.0/24"],
                                    "capture": {**gate.GATE["capture"], "enabled": True}},
}


@unittest.skipIf(boto3 is None, "boto3 is not installed")
class GateShapes(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        client = boto3.client("mailmanager", region_name="us-east-1", aws_access_key_id="x", aws_secret_access_key="x")
        cls.model = client.meta.service_model

    def validate(self, operation, params):
        botocore.validate.validate_parameters(params, self.model.operation_model(operation).input_shape)

    def test_every_request_is_valid_for_every_variant(self):
        for label, g in VARIANTS.items():
            policy = gate.build_policy_statements(g)
            rules = gate.build_rules(ROLE, KMS, "trustedsender-bucket", g)
            size = g["max_message_bytes"]
            with self.subTest(label):
                self.validate("CreateTrafficPolicy", {"TrafficPolicyName": gate.NAME_TP, "DefaultAction": "DENY",
                                                      "PolicyStatements": policy, "MaxMessageSizeBytes": size})
                self.validate("UpdateTrafficPolicy", {"TrafficPolicyId": "tp-123", "DefaultAction": "DENY",
                                                      "PolicyStatements": policy, "MaxMessageSizeBytes": size})
                self.validate("CreateRuleSet", {"RuleSetName": gate.NAME_RS, "Rules": rules})
                self.validate("UpdateRuleSet", {"RuleSetId": "rs-123", "Rules": rules})
                self.validate("CreateIngressPoint", {"IngressPointName": gate.NAME_IP, "Type": "OPEN",
                                                     "TrafficPolicyId": "tp-123", "RuleSetId": "rs-123"})

    def test_the_names_the_script_relies_on_exist_in_the_model(self):
        enums = {n: set(getattr(self.model.shape_for(n), "enum", None) or []) for n in self.model.shape_names}
        used = {"SENDER_IP", "TLS_PROTOCOL", "RECIPIENT", "CIDR_MATCHES", "MINIMUM_TLS_VERSION", "EQUALS", gate.GATE["min_tls"]}
        for name in used:
            with self.subTest(name):
                self.assertTrue(any(name in e for e in enums.values()), f"{name} is not a value in the API model")

    def test_message_size_is_within_the_models_minimum(self):
        meta = self.model.operation_model("CreateTrafficPolicy").input_shape.members["MaxMessageSizeBytes"].metadata
        self.assertGreaterEqual(gate.GATE["max_message_bytes"], meta.get("min", 1))


class GateLogic(unittest.TestCase):
    def test_deny_statements_come_before_allow_statements(self):
        actions = [s["Action"] for s in gate.build_policy_statements(VARIANTS["blocked cidr and capture on"])]
        self.assertEqual(actions, ["DENY", "ALLOW", "ALLOW"])

    def test_each_allowed_recipient_requires_the_minimum_tls_version(self):
        for s in gate.build_policy_statements(VARIANTS["default"]):
            kinds = {next(iter(c)): c for c in s["Conditions"]}
            self.assertEqual(kinds["TlsExpression"]["TlsExpression"]["Value"], gate.GATE["min_tls"])
            self.assertEqual(kinds["TlsExpression"]["TlsExpression"]["Operator"], "MINIMUM_TLS_VERSION")

    def test_capture_off_means_one_store_rule_and_capture_on_means_two(self):
        self.assertEqual([r["Name"] for r in gate.build_rules(ROLE, KMS, "b", VARIANTS["default"])], ["inbound-store"])
        self.assertEqual([r["Name"] for r in gate.build_rules(ROLE, KMS, "b", VARIANTS["blocked cidr and capture on"])],
                         ["journal-copy", "inbound-store"])

    def test_nothing_is_rejected_by_content_only_by_connection_and_recipient(self):
        for s in gate.build_policy_statements(VARIANTS["blocked cidr and capture on"]):
            for c in s["Conditions"]:
                self.assertIn(next(iter(c)), {"StringExpression", "TlsExpression", "IpExpression"})


try:
    from moto import mock_aws
except ImportError:  # pragma: no cover
    mock_aws = None


@unittest.skipIf(mock_aws is None, "needs boto3 and moto")
class Storage(unittest.TestCase):
    def test_creates_what_the_rules_need_and_can_run_again(self):
        with mock_aws(), tempfile.TemporaryDirectory() as tmp, \
                mock.patch.object(gate, "STATE_FILE", os.path.join(tmp, "state.json")), \
                mock.patch.object(gate, "REGION", "us-east-1"), mock.patch.object(gate.time, "sleep"):
            gate.storage()
            first = gate.load_state()
            gate.storage()
            self.assertEqual(gate.load_state(), first)
            self.assertEqual(sorted(first), ["bucket", "kms_arn", "role_arn"])
            s3 = boto3.client("s3", region_name="us-east-1")
            self.assertEqual(s3.get_bucket_versioning(Bucket=first["bucket"])["Status"], "Enabled")
            rule = s3.get_bucket_encryption(Bucket=first["bucket"])["ServerSideEncryptionConfiguration"]["Rules"][0]
            self.assertEqual(rule["ApplyServerSideEncryptionByDefault"]["KMSMasterKeyID"], first["kms_arn"])


if __name__ == "__main__":
    unittest.main()
