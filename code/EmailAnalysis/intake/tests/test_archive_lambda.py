"""The sent-mail archive step as it is deployed: the folder package_lambda.py --sent-archive builds, and
sent-archive-template.yaml. The template is read as text, like the other templates' tests. The run of the packaged code
needs boto3, moto, dkimpy and the `openssl` command, and is skipped without them. Nothing here has run against AWS."""
import ast
import importlib.util
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest

import test_sent_archive as tsa

HERE = os.path.dirname(os.path.abspath(__file__))
SAM = os.path.join(HERE, "..", "..", "..", "..", "config", "implementation_guides", "aws", "sam")
_spec = importlib.util.spec_from_file_location("package_lambda", os.path.join(SAM, "package_lambda.py"))
pl = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(pl)

# Runs in a fresh interpreter whose only repo code is the packaged folder.
RUN = '''
import json, os, sys
sys.path.insert(0, os.getcwd())
import boto3
from moto import mock_aws
import sent_archive, dynamodb_store
with mock_aws():
    s3 = boto3.client("s3")
    s3.create_bucket(Bucket=os.environ["SENT_BUCKET"])
    s3.put_object(Bucket=os.environ["SENT_BUCKET"], Key="raw/sent/obj1", Body=open("message.eml", "rb").read())
    db = boto3.client("dynamodb")
    dynamodb_store.create_table(db, os.environ["TABLE_NAME"])
    sent_archive._archive = sent_archive.build_from_env()
    key = open("key.txt", "rb").read()
    sent_archive._archive._dns = lambda name, timeout=5: key
    body = open("notice.json").read()
    out = sent_archive.handler({"Records": [{"messageId": "good", "body": body},
                                            {"messageId": "bad", "body": body.replace("raw/sent/obj1", "raw/sent/none")}]})
    items = db.scan(TableName=os.environ["TABLE_NAME"])["Items"]
    types = sorted(i["type"]["S"] for i in items if i.get("kind", {}).get("S") == "event")
    home = os.path.realpath(os.getcwd())
    strays = [m for m in ("sns_intake", "trust_classifier", "sent_log", "trusted_sender_service", "idmint", "dynamodb_store")
              if os.path.realpath(os.path.dirname(sys.modules[m].__file__)) != home]
print("RESULT " + json.dumps([out, types, strays]))
'''


def read(name):
    with open(os.path.join(SAM, name), encoding="utf-8") as f:
        return f.read()


class Package(unittest.TestCase):
    def test_every_library_the_modules_import_is_packaged(self):
        """boto3 and botocore come with the Lambda runtime; dns is what dkimpy needs to look up keys."""
        ours = {n for names in pl.ARCHIVE_MODULES.values() for n in names}
        found = set()
        for folder, names in pl.ARCHIVE_MODULES.items():
            for name in names:
                with open(os.path.join(folder, name + ".py"), encoding="utf-8") as f:
                    for node in ast.walk(ast.parse(f.read())):
                        if isinstance(node, ast.Import):
                            found |= {a.name.split(".")[0] for a in node.names}
                        elif isinstance(node, ast.ImportFrom):
                            found.add(node.module.split(".")[0])
        self.assertEqual(found - ours - set(sys.stdlib_module_names) - {"boto3", "botocore"}, {"dkim"})
        self.assertEqual(set(pl.ARCHIVE_REQUIREMENTS), {"dkimpy", "dnspython"})

    @unittest.skipIf(tsa.boto3 is None, "boto3, moto, dkimpy or openssl is not available")
    def test_the_packaged_folder_runs_on_its_own(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = os.path.join(tmp, "package")
            pl.copy_modules(pl.ARCHIVE_MODULES, out)
            for name, data in (("message.eml", tsa.message()), ("key.txt", tsa.ttc.dns(b"sel._domainkey.yo-ai.ai.")),
                               ("notice.json", tsa.notification("raw/sent/obj1").encode())):
                with open(os.path.join(out, name), "wb") as f:
                    f.write(data)
            env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
            env.update(TABLE_NAME="events", SYSTEM_ENTITY_ID=tsa.idmint.mint_entity_id(), SENT_BUCKET=tsa.BUCKET,
                       SENT_PREFIX="raw/sent/", OWN_DOMAINS="yo-ai.ai", AWS_DEFAULT_REGION="us-east-1",
                       AWS_ACCESS_KEY_ID="x", AWS_SECRET_ACCESS_KEY="x",
                       DICTIONARY_PATH=os.path.join(out, "dictionary.source.json"))
            p = subprocess.run([sys.executable, "-c", RUN], cwd=out, env=env, capture_output=True, text=True)
        lines = [l for l in p.stdout.splitlines() if l.startswith("RESULT ")]
        self.assertTrue(lines, p.stderr[-1500:])
        result, types, strays = json.loads(lines[0][7:])
        self.assertEqual(result, {"batchItemFailures": [{"itemIdentifier": "bad"}]})
        self.assertEqual(types, ["EmailSent", "SentEmailArchived"])
        self.assertEqual(strays, [])


class Template(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.text = read("sent-archive-template.yaml")
        cls.code = re.sub(r"(^|\s)#.*", "", cls.text)

    def test_it_sets_exactly_the_variables_the_step_reads(self):
        with open(os.path.join(HERE, "..", "sent_archive.py"), encoding="utf-8") as f:
            wanted = set(re.findall(r'os\.environ\["(\w+)"\]', f.read())) | {"DICTIONARY_PATH"}
        block = self.code.split("Variables:")[1].split("ArchiveQueueMapping:")[0]
        self.assertEqual(set(re.findall(r"^\s+([A-Z_]+):", block, re.M)), wanted)

    def test_the_role_can_do_only_what_the_step_does(self):
        actions = set(re.findall(r"\b((?:sqs|s3|kms|dynamodb|logs|iam|ses|sns|lambda):\w+|\w+:\*)", self.code))
        self.assertEqual(actions, {"sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes", "s3:GetObject",
                                   "kms:Decrypt", "dynamodb:PutItem", "dynamodb:GetItem", "logs:CreateLogStream",
                                   "logs:PutLogEvents"})
        self.assertNotRegex(self.code, r'Resource:\s*"?\*')

    def test_a_refused_message_goes_back_to_the_queue(self):
        self.assertIn("FunctionResponseTypes: [ReportBatchItemFailures]", self.code)

    def test_the_step_finishes_before_the_queue_offers_the_message_again(self):
        timeout = int(re.search(r"^\s+Timeout: (\d+)", self.code, re.M).group(1))
        visibility = int(re.search(r"VisibilityTimeout: (\d+)", read("capture-template.yaml")).group(1))
        self.assertLess(timeout, visibility)
        self.assertIn("BatchSize: 1\n", re.sub(r"[ \t]+\n", "\n", self.code))

    def test_its_parameters_are_outputs_of_the_stacks_it_reads(self):
        outputs = read("capture-template.yaml").split("Outputs:")[1] + read("events-table-template.yaml").split("Outputs:")[1]
        for name in ("CaptureQueueArn", "CaptureBucketName", "CaptureKeyArn", "ObjectKeyPrefix", "EventsTableName"):
            self.assertRegex(self.code, rf"(?m)^  {name}:$")
            self.assertRegex(outputs, rf"(?m)^  {name}: ")

    def test_no_address_account_or_domain_is_written_in(self):
        self.assertNotRegex(self.text, r"\b\d{12}\b|[\w.]+@[\w-]+\.\w+|yo-ai|privacyportfolio")


if __name__ == "__main__":
    unittest.main()
