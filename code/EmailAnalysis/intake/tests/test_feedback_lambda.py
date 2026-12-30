"""The feedback step as it is deployed: the folder package_lambda.py --feedback builds, feedback-lambda-template.yaml and the
program that fills in its parameters. Nothing here has run against AWS."""
import ast
import contextlib
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest

import test_feedback_log as tfl
from test_archive_lambda import HERE, SAM, pl, read

sys.path.insert(0, SAM)

# Runs in a fresh interpreter whose only repo code is the packaged folder.
RUN = """
import json, os, sys
sys.path.insert(0, os.getcwd())
import boto3
from moto import mock_aws
import feedback_log, dynamodb_send_store, dynamodb_store, registry
with mock_aws():
    db = boto3.client("dynamodb")
    dynamodb_store.create_table(db, os.environ["TABLE_NAME"])
    db.create_table(TableName=os.environ["SEND_STORE_TABLE"], BillingMode="PAY_PER_REQUEST",
                    AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}], KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}])
    registry.DynamoItems.create_table(db, "registry")
    boto3.client("secretsmanager").create_secret(Name="key", SecretString="k" * 64)
    sends = dynamodb_send_store.DynamoMappingStore(db, os.environ["SEND_STORE_TABLE"])
    ids = json.load(open("ids.json"))
    sends.reserve("k", ids["task"], ids["message"])
    sends.complete("k", ids["ses"])
    out = feedback_log.handler({"Records": [{"messageId": str(n), "body": b} for n, b in enumerate(json.load(open("notices.json")))]})
    items = db.scan(TableName=os.environ["TABLE_NAME"])["Items"]
    types = sorted(i["type"]["S"] for i in items if i.get("kind", {}).get("S") == "event")
    home = os.path.realpath(os.getcwd())
    strays = [m for m in ("sns_intake", "transport_adapter", "sent_log", "trusted_sender_service", "idmint", "dynamodb_store")
              if os.path.realpath(os.path.dirname(sys.modules[m].__file__)) != home]
print("RESULT " + json.dumps([out, types, strays]))
"""


class Package(unittest.TestCase):
    def test_it_needs_no_library_the_runtime_does_not_have(self):
        ours = {n for names in pl.FEEDBACK_MODULES.values() for n in names}
        found = set()
        for folder, names in pl.FEEDBACK_MODULES.items():
            for name in names:
                with open(os.path.join(folder, name + ".py"), encoding="utf-8") as f:
                    for node in ast.walk(ast.parse(f.read())):
                        if isinstance(node, ast.Import):
                            found |= {a.name.split(".")[0] for a in node.names}
                        elif isinstance(node, ast.ImportFrom):
                            found.add(node.module.split(".")[0])
        self.assertEqual(found - ours - set(sys.stdlib_module_names) - {"boto3", "botocore"}, set())

    @unittest.skipIf(tfl.boto3 is None, "boto3 or moto is not available")
    def test_the_packaged_folder_runs_on_its_own(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = os.path.join(tmp, "package")
            with contextlib.redirect_stdout(io.StringIO()):
                pl.main(["--feedback", "--out", out])
            for name, data in (("ids.json", {"task": tfl.TASK, "message": tfl.MESSAGE, "ses": tfl.SES_ID}),
                               ("notices.json", [tfl.bounce(), tfl.complaint(), tfl.delivery(), tfl.delay(), tfl.delivery(tfl.CAPTURE),
                                                 tfl.delivery(ses_id="not-ours")])):
                with open(os.path.join(out, name), "w", encoding="utf-8") as f:
                    json.dump(data, f)
            env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
            env.update(TABLE_NAME="events", SEND_STORE_TABLE="sends", SYSTEM_ENTITY_ID=tfl.idmint.mint_entity_id(),
                       CAPTURE_BCC=tfl.CAPTURE, REGISTRY_TABLE="registry", HASH_KEY_SECRET="key", AWS_DEFAULT_REGION="us-east-1", AWS_ACCESS_KEY_ID="x", AWS_SECRET_ACCESS_KEY="x",
                       DICTIONARY_PATH=os.path.join(out, "dictionary.source.json"))
            p = subprocess.run([sys.executable, "-c", RUN], cwd=out, env=env, capture_output=True, text=True)
        lines = [line for line in p.stdout.splitlines() if line.startswith("RESULT ")]
        self.assertTrue(lines, p.stderr[-1500:])
        result, types, strays = json.loads(lines[0][7:])
        self.assertEqual(result, {"batchItemFailures": [{"itemIdentifier": "5"}]})
        self.assertEqual(types, ["BounceReceived", "ComplaintReceived", "MessageDelivered", "MessageDelivered", "SuppressionChanged"])
        self.assertEqual(strays, [])


class Template(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.text = read("feedback-lambda-template.yaml")
        cls.code = re.sub(r"(^|\s)#.*", "", cls.text)

    def test_it_sets_exactly_the_variables_the_step_reads(self):
        with open(os.path.join(HERE, "..", "feedback_log.py"), encoding="utf-8") as f:
            wanted = set(re.findall(r'os\.environ(?:\[|\.get\()"(\w+)"', f.read())) | {"DICTIONARY_PATH"}
        block = self.code.split("Variables:")[1].split("FeedbackQueueMapping:")[0]
        self.assertEqual(set(re.findall(r"^\s+([A-Z_]+):", block, re.M)), wanted)

    def test_the_role_can_do_only_what_the_step_does(self):
        actions = set(re.findall(r"\b((?:sqs|s3|kms|dynamodb|logs|iam|ses|sns|lambda):\w+|\w+:\*)", self.code))
        self.assertEqual(actions, {"sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes", "dynamodb:PutItem",
                                   "dynamodb:GetItem", "logs:CreateLogStream", "logs:PutLogEvents"})
        self.assertIn("secretsmanager:GetSecretValue", self.code)
        self.assertNotRegex(self.code, r'Resource:\s*"?\*')
        send_store = self.code.split("Sid: FindTheSend")[1].split("- Sid:")[0]
        self.assertIn("SendStoreTableName", send_store)
        self.assertNotIn("PutItem", send_store)                                       # it looks sends up and never changes one

    def test_a_refused_notice_goes_back_to_the_queue_and_the_step_finishes_first(self):
        self.assertIn("FunctionResponseTypes: [ReportBatchItemFailures]", self.code)
        timeout = int(re.search(r"^\s+Timeout: (\d+)", self.code, re.M).group(1))
        self.assertLess(timeout, int(re.search(r"VisibilityTimeout: (\d+)", read("feedback-template.yaml")).group(1)))

    def test_no_address_account_or_domain_is_written_in(self):
        self.assertNotRegex(self.text, r"\b\d{12}\b|[\w.]+@[\w-]+\.\w+")


class FakeCloudFormation:
    class exceptions:
        class ClientError(Exception):
            pass

    def __init__(self, stacks):
        self.stacks = stacks

    def describe_stacks(self, StackName):
        if StackName not in self.stacks:
            raise self.exceptions.ClientError("Stack does not exist")
        params, outputs = self.stacks[StackName]
        return {"Stacks": [{"StackStatus": "UPDATE_COMPLETE", "Parameters": [{"ParameterKey": k, "ParameterValue": v} for k, v in params.items()],
                            "Outputs": [{"OutputKey": k, "OutputValue": v} for k, v in outputs.items()]}]}


@unittest.skipIf(tfl.boto3 is None, "boto3 is not available")
class Parameters(unittest.TestCase):
    ARGS = ["--feedback-stack", "f", "--send-store-stack", "s", "--capture-stack", "c", "--events-stack", "e", "--archive-stack", "a"]

    def setUp(self):
        import feedback_parameters
        self.fp = feedback_parameters
        self.stacks = {"f": ({}, {"FeedbackQueueArn": "arn:q"}), "s": ({}, {"SendStoreTableName": "sends"}),
                       "c": ({"CaptureAddress": tfl.CAPTURE}, {}), "e": ({}, {"EventsTableName": "events"}), "a": ({"SystemEntityId": "ent_1"}, {})}
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.out, self.screen = os.path.join(tmp.name, "build", "p.json"), io.StringIO()

    def run_it(self):
        with contextlib.redirect_stdout(self.screen):
            self.fp.main([*self.ARGS, "--out", self.out], cfn=FakeCloudFormation(self.stacks))
        with open(self.out, encoding="utf-8") as f:
            return dict(line.split("=", 1) for line in json.load(f))

    def test_it_fills_in_every_parameter_without_a_default_and_does_not_show_the_address(self):
        block = read("feedback-lambda-template.yaml").split("\nConditions:")[0].split("\nParameters:\n")[1]
        needed = {p.split(":")[0] for p in re.split(r"(?m)^  (?=\w)", block) if p.strip() and "Default:" not in p}
        self.assertEqual(set(self.run_it()), needed)
        self.assertNotIn(tfl.CAPTURE, self.screen.getvalue())

    def test_the_stop_list_needs_both_stacks_or_neither(self):
        self.stacks.update(p=({}, {"RegistryTableName": "registry"}), r=({}, {"AddressHashKeyArn": "arn:key"}))
        with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()), contextlib.redirect_stdout(io.StringIO()):
            self.fp.main([*self.ARGS, "--api-stack", "p", "--out", self.out], cfn=FakeCloudFormation(self.stacks))
        self.ARGS = [*self.ARGS, "--api-stack", "p", "--registration-stack", "r"]
        got = self.run_it()
        self.assertEqual((got["RegistryTableName"], got["AddressHashKeyArn"]), ("registry", "arn:key"))

    def test_each_name_exists_in_the_stack_it_is_read_from(self):
        for parameter, (_, where, there, template) in {**self.fp.SOURCES, **self.fp.TO_STOP}.items():
            part = read(template).split("\nOutputs:")[where].split("\nResources:")[0]
            self.assertRegex(part, rf"(?m)^  {there}:", parameter)

    def test_a_stack_that_is_missing_or_too_old_is_named(self):
        self.stacks["f"] = ({}, {"FeedbackQueueUrl": "x"})
        with self.assertRaisesRegex(SystemExit, "stack f has no FeedbackQueueArn"):
            self.run_it()
        del self.stacks["f"]
        with self.assertRaisesRegex(SystemExit, "stack f "):
            self.run_it()
        self.assertFalse(os.path.exists(self.out))


if __name__ == "__main__":
    unittest.main()
