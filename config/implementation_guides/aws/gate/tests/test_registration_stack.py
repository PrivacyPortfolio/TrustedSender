"""Registration as it is deployed: registration-template.yaml, the folder package_lambda.py --registration builds, and
registration_setup.py. Every name and address is made up. Nothing here has run against AWS."""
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
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
SAM = os.path.realpath(os.path.join(HERE, "..", "..", "sam"))
sys.path.insert(0, SAM)
import package_lambda as pl  # noqa: E402
import registration_setup as rs  # noqa: E402

CAPTURE = "capture@inbound.host.example"
HOST = {"CP_org_name": "Example Host", "CP_domain": "host.example", "CP_contact_email": "trustedsender@host.example"}
SITE = "https://www.host.example/trustedsender"


def read(*parts):
    with open(os.path.join(*parts), encoding="utf-8") as f:
        return f.read()


def code_of(text):
    return re.sub(r"(?m)(^|[ \t]+)#.*$", "", text)


class Template(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.text = read(SAM, "registration-template.yaml")
        cls.code = code_of(cls.text)

    def part(self, name):
        start = self.code.index(f"\n  {name}:\n") + 1
        return self.code[start:].split("\n\n")[0]

    def variables(self, name):
        return set(re.findall(r"^          ([A-Z_]+):", self.part(name).split("Variables:")[1], re.M))

    def test_each_function_gets_exactly_the_variables_it_reads(self):
        service = pl.SERVICE
        for name, file in (("RegisterFunction", "registration_handler"), ("ConfirmFunction", "confirm_handler"), ("NoticeFunction", "notice_handler")):
            source = read(service, file + ".py")
            wanted = set(re.findall(r'env(?:iron)?(?:\.get\(|\[)"([A-Z_]+)"', source)) - {"HASH_KEY"} | {"HASH_KEY_SECRET"}
            self.assertEqual(self.variables(name), wanted, name)

    def test_the_confirm_function_cannot_send_and_neither_can_delete_events(self):
        actions = {n: set(re.findall(r"\b((?:sqs|s3|kms|dynamodb|logs|iam|ses|sns|lambda|secretsmanager):\w+|\w+:\*)", self.part(n))) for n in ("RegisterRole", "ConfirmRole")}
        self.assertEqual(actions["ConfirmRole"], {"dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:Query", "secretsmanager:GetSecretValue",
                                                  "logs:CreateLogStream", "logs:PutLogEvents"})
        self.assertLess(actions["ConfirmRole"], actions["RegisterRole"])
        self.assertEqual(actions["RegisterRole"] - actions["ConfirmRole"], {"dynamodb:UpdateItem", "dynamodb:DeleteItem", "ses:SendEmail", "kms:Encrypt",
                                                                           "ses:FromAddress", "dynamodb:LeadingKeys", "kms:EncryptionContext"})   # the last three are conditions
        for name in ("RegisterRole", "ConfirmRole"):
            events = self.part(name).split("Sid: EventLogAddAndReadBack")[1].split("- Sid:")[0]
            self.assertIn("Action: [dynamodb:PutItem, dynamodb:GetItem]", events)
            self.assertIn("${EventsTableName}", events)
        self.assertIn('Condition: {StringEquals: {"ses:FromAddress": !Ref Sender}}', self.part("RegisterRole"))

    def test_the_notice_function_runs_by_the_clock_alone_and_changes_only_its_own_notes(self):
        role = self.part("NoticeRole")
        keys = re.findall(r'LeadingKeys": (\[.+?\])', role)
        self.assertEqual((len(keys), keys[1]), (2, '["NOTICED#*"]'))
        self.assertIn("Action: [dynamodb:GetItem, dynamodb:Query]", role.split("Sid: Registry")[1].split("- Sid:")[0])
        self.assertIn('Condition: {StringEquals: {"ses:FromAddress": !Ref Sender}}', role)
        self.assertIn("ScheduleExpression: rate(1 hour)", self.part("NoticeSchedule"))
        self.assertIn("ReservedConcurrentExecutions: 1", self.part("NoticeFunction"))
        self.assertEqual(self.code.count("!Ref NoticeFunction"), 2)              # its schedule may call it, and the alarm watches it

    def test_the_hash_key_is_made_by_aws_and_outlives_the_stack(self):
        key = read(SAM, "template.yaml").split("\n  AddressHashKey:")[1].split("\n\n")[0]                # in the API stack: every part needs it
        for fact in ("GenerateSecretString", "PasswordLength: 64", "DeletionPolicy: Retain", "UpdateReplacePolicy: Retain"):
            self.assertIn(fact, key)
        self.assertNotIn("SecretString:", key.replace("GenerateSecretString:", ""))

    def test_registration_can_only_encrypt_an_address_and_the_api_only_decrypt_and_nobody_else_has_the_key(self):
        api = code_of(read(SAM, "template.yaml"))
        uses = re.findall(r"Action: (\S+)\n +Resource: !GetAtt AddressCopyKey.Arn\n +Condition: (.+)", api)
        self.assertEqual(uses, [("kms:Decrypt", '{"Null": {"kms:EncryptionContext:trusted-sender": "false"}}')])
        self.assertEqual(api.count("AddressCopyKey.Arn"), 3)                 # the setting, that permission, the output
        self.assertEqual(re.findall(r"Action: (\S+)\n +Resource: !Ref AddressCopyKeyArn", self.code), ["kms:Encrypt"])
        key = api.split("\n  AddressCopyKey:")[1].split("\n\n")[0]
        self.assertIn("DeletionPolicy: Retain", key)
        for name in ("feedback-lambda-template.yaml", "capture-template.yaml", "sent-archive-template.yaml"):
            self.assertNotIn("AddressCopyKey", read(SAM, name))

    def test_only_three_posts_are_public_and_only_the_hosts_site_may_read_the_answer(self):
        self.assertEqual(re.findall(r"RouteKey: (.+)", self.code), ["POST /registrations", "POST /registrations/sign-in-link", "POST /registrations/confirm"])
        self.assertEqual(set(re.findall(r"RouteKey: POST (.+)", self.code)), set(re.findall(r"/\*/POST(/\S+)\"", self.code)))      # each may call its function
        self.assertIn("AllowOrigins: [!Ref SiteOrigin]", self.code)
        self.assertRegex(self.code, r"ThrottlingRateLimit: \d+, ThrottlingBurstLimit: \d+")

    def test_a_function_that_was_not_called_does_not_silence_the_other_ones_errors(self):
        self.assertIn("Expression: FILL(register, 0) + FILL(confirm, 0) + FILL(notice, 0)", self.code)

    def test_the_alarm_listens_for_what_the_handler_logs(self):
        [word] = re.findall(r'\$\.msg = "(\w+)"', self.code)
        self.assertIn(f'"msg": "{word}"', read(pl.SERVICE, "registration_handler.py"))

    def test_no_address_account_or_domain_is_written_in(self):
        self.assertNotRegex(self.text, r"\b\d{12}\b|[\w.]+@[\w-]+\.\w+")


# Runs in a fresh interpreter whose only repo code is the packaged folder.
RUN = """
import json, os, sys
sys.path.insert(0, os.getcwd())
import boto3
from moto import mock_aws
import confirm_handler, dynamodb_store, registration_handler, registry
with mock_aws():
    db = boto3.client("dynamodb")
    dynamodb_store.create_table(db, "events"); registry.DynamoItems.create_table(db, "registry"); registry.DynamoItems.create_table(db, "requests")
    for name in ("sends", "limits"):
        db.create_table(TableName=name, BillingMode="PAY_PER_REQUEST", AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
                        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}])
    boto3.client("secretsmanager").create_secret(Name="key", SecretString="k" * 64)
    os.environ["ADDRESS_COPY_KEY"] = boto3.client("kms").create_key()["KeyMetadata"]["Arn"]
    boto3.client("sesv2").create_email_identity(EmailIdentity="host.example")
    mailed = []
    import verification
    real = verification.Verification.request
    def request(self, tsid):
        send = self.send
        self.send = lambda m: (mailed.append(m), send(m))
        try: return real(self, tsid)
        finally: self.send = send
    verification.Verification.request = request
    post = lambda body: {"requestContext": {"http": {"method": "POST", "sourceIp": "192.0.2.1"}}, "body": json.dumps(body)}
    one = registration_handler.lambda_handler(post(json.load(open("submission.json"))), None)["statusCode"]
    assert [i for i in db.scan(TableName="registry")["Items"] if i["sk"]["S"].startswith("ADDR#") and "sealed" in i], "no copy was kept"
    token = mailed[0]["text"].split("#token=")[1].split()[0]
    two = [confirm_handler.lambda_handler(post({"token": t}), None)["statusCode"] for t in ("wrong", token, token)]
    ask = {**post({"email": json.load(open("submission.json"))["contactEmail"]}), "rawPath": "/registrations/sign-in-link"}
    assert registration_handler.lambda_handler(ask, None)["statusCode"] == 200
    kinds = sorted(i["type"]["S"] for i in db.scan(TableName="events")["Items"] if "type" in i)
    home = os.path.realpath(os.getcwd())
    strays = [n for n, m in list(sys.modules.items()) if n in os.environ["OURS"].split(",") and os.path.dirname(os.path.realpath(m.__file__)) != home]
print("RESULT " + json.dumps([one, two, kinds, strays, mailed[0]["to"]]))
"""


class Package(unittest.TestCase):
    def test_it_needs_no_library_the_runtime_does_not_have(self):
        ours, found = {n for names in pl.REGISTRATION_MODULES.values() for n in names}, set()
        for folder, names in pl.REGISTRATION_MODULES.items():
            for name in names:
                for node in ast.parse(read(folder, name + ".py")).body:                     # what is imported at the start
                    if isinstance(node, ast.Import):
                        found |= {a.name.split(".")[0] for a in node.names}
                    elif isinstance(node, ast.ImportFrom):
                        found.add(node.module.split(".")[0])
        self.assertEqual(found - ours - set(sys.stdlib_module_names) - {"boto3", "botocore"}, set())

    def test_the_packaged_folder_takes_a_registration_and_accepts_it(self):
        payload = json.loads(read(pl.SERVICE, "tests", "fixtures", "registrations", "legal.json"))
        with tempfile.TemporaryDirectory() as tmp:
            out = os.path.join(tmp, "package")
            with contextlib.redirect_stdout(io.StringIO()):
                pl.main(["--registration", "--out", out])
            with open(os.path.join(out, "submission.json"), "w", encoding="utf-8") as f:
                json.dump(payload, f)
            env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
            env.update(AWS_DEFAULT_REGION="us-east-1", AWS_ACCESS_KEY_ID="x", AWS_SECRET_ACCESS_KEY="x", DICTIONARY_PATH="dictionary.source.json",
                       MANIFESTS_PATH=os.path.join("code", "data-dictionary", "manifests"), REGISTRY_TABLE="registry", REQUESTS_TABLE="requests", EVENTS_TABLE="events", SEND_STORE_TABLE="sends",
                       LIMITS_TABLE="limits", SYSTEM_ENTITY_ID="ent_" + "0" * 26, HASH_KEY_SECRET="key", ALLOWED_ORIGIN="https://www.host.example", CONFIRM_URL=SITE + "/registration-confirm.html",
                       HOST_VALUES=json.dumps(HOST), KNOWN_ARTIFACTS="", SENDER=HOST["CP_contact_email"], SIGN_IN_URL=SITE + "/sign-in.html", CAPTURE_BCC=CAPTURE, CONFIG_SET="tls", VISITOR_HOURLY="5", TOTAL_DAILY="9",
                       OURS=",".join(n for names in pl.REGISTRATION_MODULES.values() for n in names))
            p = subprocess.run([sys.executable, "-c", RUN], cwd=out, env=env, capture_output=True, text=True)
        lines = [line for line in p.stdout.splitlines() if line.startswith("RESULT ")]
        self.assertTrue(lines, p.stderr[-2500:])
        one, two, kinds, strays, to = json.loads(lines[0][7:])
        self.assertEqual((one, two, strays, to), (200, [400, 200, 400], [], payload["contactEmail"]))
        self.assertEqual(kinds, ["EmailSent", "EmailSent", "FormSubmitted", "FormSubmitted", "RegistrationStatusChanged", "RegistrationStatusChanged", "VerificationConfirmed", "VerificationSent"])


class FakeAws:
    class exceptions:
        class ClientError(Exception):
            pass

    def __init__(self):
        self.production, self.identities = True, [{"IdentityName": "host.example", "SendingEnabled": True}]
        self.stacks = {"ts-api": ({"OwnerEntityId": "ent_2"}, {"RegistryTableName": "registry", "RequestsTableName": "requests", "AddressHashKeyArn": "arn:key", "AddressCopyKeyArn": "arn:copy"}), "ts-events": ({}, {"EventsTableName": "events"}), "ts-send-store": ({}, {"SendStoreTableName": "sends"}),
                       "ts-sent-archive": ({"SystemEntityId": "ent_1"}, {}), "ts-capture": ({"CaptureAddress": CAPTURE}, {}),
                       "ts-feedback": ({"ConfigurationSetName": "tls", "AlarmTopicArn": "arn:topic"}, {})}

    def client(self, name):
        return self

    def describe_stacks(self, StackName):
        if StackName not in self.stacks:
            raise self.exceptions.ClientError("Stack does not exist")
        params, outputs = self.stacks[StackName]
        return {"Stacks": [{"StackStatus": "CREATE_COMPLETE", "Parameters": [{"ParameterKey": k, "ParameterValue": v} for k, v in params.items()],
                            "Outputs": [{"OutputKey": k, "OutputValue": v} for k, v in outputs.items()]}]}

    def get_account(self):
        return {"ProductionAccessEnabled": self.production}

    def list_email_identities(self, NextToken=None):
        return {"EmailIdentities": self.identities} if NextToken else {"EmailIdentities": [], "NextToken": "more"}


class Setup(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder, self.out = os.path.join(tmp.name, "private"), os.path.join(tmp.name, "build", "p.json")
        os.makedirs(self.folder)
        patch = mock.patch.object(rs.check_private, "private_folder", lambda: self.folder)
        patch.start()
        self.addCleanup(patch.stop)
        self.aws, self.screen, self.asked = FakeAws(), io.StringIO(), []

    def ask(self, question):
        self.asked.append(question)
        return HOST[[k for k, q in rs.QUESTIONS.items() if q == question][0]]

    def run_it(self, *args):
        with contextlib.redirect_stdout(self.screen):
            return rs.main([*args, "--out", self.out], session=self.aws, ask=self.ask)

    def parameters(self, site=SITE):
        self.run_it("parameters", "--site", site)
        with open(self.out, encoding="utf-8") as f:
            return dict(line.split("=", 1) for line in json.load(f))

    def test_every_parameter_without_a_default_is_filled_in_and_no_address_is_shown(self):
        got = self.parameters()
        block = read(SAM, "registration-template.yaml").split("\nResources:")[0].split("\nParameters:\n")[1].split("\nConditions:")[0]
        needed = {p.split(":")[0] for p in re.split(r"(?m)^  (?=\w)", block) if p.strip() and "Default:" not in p}
        self.assertEqual(set(got) - needed, {"KnownArtifacts", "AlarmTopicArn", "SignInUrl"})
        self.assertLessEqual(needed, set(got))
        self.assertEqual((got["SiteOrigin"], got["ConfirmUrl"]), ("https://www.host.example", SITE + "/registration-confirm.html"))
        self.assertEqual(json.loads(got["HostValues"]), HOST)
        page = read(rs.REPO, "artifacts", "pages", "registration.html")
        self.assertIn(f'name="x-artifact" content="{got["KnownArtifacts"]}"', page)
        for address in (CAPTURE, HOST["CP_contact_email"]):
            self.assertNotIn(address, self.screen.getvalue())

    def test_the_questions_are_asked_once(self):
        self.parameters()
        self.parameters(SITE + "/")
        self.assertEqual(len(self.asked), 3)

    def test_each_name_exists_in_the_stack_it_is_read_from(self):
        templates = {"api": "template.yaml", "events": "events-table-template.yaml", "send_store": "send-store-template.yaml", "archive": "sent-archive-template.yaml",
                     "capture": "capture-template.yaml", "feedback": "feedback-template.yaml"}
        for parameter, (name, where, there) in rs.SOURCES.items():
            part = read(SAM, templates[name]).split("\nOutputs:")[where].split("\nResources:")[0]
            self.assertRegex(part, rf"(?m)^  {there}:", parameter)

    def test_what_would_stop_ses_is_said_before_the_deploy(self):
        self.parameters()
        self.assertNotIn("NOTE", self.screen.getvalue())
        self.aws.production, self.aws.identities = False, [{"IdentityName": "host.example", "SendingEnabled": False}, {"IdentityName": "other.example", "SendingEnabled": True}]
        self.parameters()
        self.assertEqual(self.screen.getvalue().count("NOTE: SES"), 2)

    def test_mistakes_are_named_and_nothing_is_written(self):
        for site in ("http://www.host.example", "www.host.example", SITE + "/registration.html", SITE + "?a=1"):
            with self.assertRaisesRegex(SystemExit, "--site"):
                self.parameters(site)
        self.assertEqual(self.asked, [])
        del self.aws.stacks["ts-capture"]
        with self.assertRaisesRegex(SystemExit, "stack ts-capture has no CaptureAddress"):
            self.parameters()
        with self.assertRaisesRegex(SystemExit, "deploy registration-template.yaml first"):
            self.run_it("pages")
        with mock.patch.dict(HOST, {"CP_contact_email": "nobody"}), self.assertRaisesRegex(SystemExit, "Correct it|Start again"):
            os.remove(os.path.join(self.folder, "templates", "host-values.json"))
            self.parameters()
        self.assertFalse(os.path.exists(self.out))
        self.folder = os.path.join(self.folder, "missing")
        with self.assertRaisesRegex(SystemExit, "private folder first"):
            self.parameters()

    def test_the_pages_are_made_from_the_deployed_stack(self):
        got = self.parameters()
        self.aws.stacks["ts-registration"] = (got, {"RegistrationEndpoint": "https://api.example/registrations", "ConfirmEndpoint": "https://api.example/registrations/confirm",
                                                     "SignInLinkEndpoint": "https://api.example/registrations/sign-in-link"})
        self.run_it("pages")
        self.run_it("pages")                                             # again after a change: the pages are replaced
        made = os.path.join(self.folder, "templates", "registration")
        self.assertEqual(sorted(os.listdir(made)), ["generic_form_submission_handler.js", "passkey_sign_in.js", "registration-confirm.html", "registration.html"])
        self.assertIn('data-sign-in=""', read(made, "registration-confirm.html"))
        self.assertIn('data-endpoint="https://api.example/registrations"', read(made, "registration.html"))
        self.assertIn('data-endpoint="https://api.example/registrations/confirm"', read(made, "registration-confirm.html"))
        self.assertNotIn("{{", read(made, "registration.html") + read(made, "registration-confirm.html"))
        self.assertIn(SITE + "/", self.screen.getvalue())
        self.aws.stacks["ts-api"][1]["ApiEndpoint"] = "https://signin.example"
        self.run_it("pages")                                             # an API that no site may call yet
        self.assertIn('data-sign-in=""', read(made, "registration-confirm.html"))
        self.aws.stacks["ts-api"][0]["SiteOrigin"] = "https://www.host.example"
        self.run_it("pages")
        for name in ("registration-confirm.html", "sign-in.html"):
            self.assertIn('data-sign-in="https://signin.example"', read(made, name))
            self.assertNotIn("{{", read(made, name))
        self.assertIn('data-ask-link="https://api.example/registrations/sign-in-link"', read(made, "sign-in.html"))
        self.assertEqual((got["SignInUrl"], self.parameters()["SignInUrl"]), ("", SITE + "/sign-in.html"))


if __name__ == "__main__":
    unittest.main()
