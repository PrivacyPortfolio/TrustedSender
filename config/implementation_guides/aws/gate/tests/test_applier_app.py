"""applier_app.py on mocked AWS: a policy change made through the real API router, carried by a stream-shaped event into the
real applier, stores and adapter, with a fake Mail Manager that checks every request against boto3's API model.
Proves the wiring and that the pieces agree with each other (what the API writes, the applier reads), not how AWS behaves:
the stream event is built by hand from the stored item. Skips without boto3 and moto."""
import importlib.util
import json
import os
import re
import subprocess
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..", "..", "..", "..", "..")
for path in (os.path.join(HERE, ".."), os.path.join(ROOT, "code", "TrustedSenderService"),
             os.path.join(ROOT, "code", "TrustedSenderPreferences"),
             os.path.join(ROOT, "code", "TrustedSenderPreferences", "tests")):
    if path not in sys.path:
        sys.path.insert(0, path)

try:
    import boto3
    from moto import mock_aws
except ImportError:  # pragma: no cover
    boto3 = None

if boto3 is not None:
    import app as api
    import applier_app
    import dynamodb_store
    import oauth_clients
    import policy_adapter as pa
    import representation_store as rs
    import sign_in
    import support as s
    from test_mailmanager_policy_adapter import CFG, FakeMM, client_error

ENV = {"GATE_TRAFFIC_POLICY_ID": "tp-1", "GATE_RULE_SET_ID": "rs-1", "GATE_ROLE_ARN": "arn:aws:iam::123456789012:role/gate",
       "GATE_KMS_ARN": "arn:aws:kms:us-east-1:123456789012:key/k", "MAIL_BUCKET": "mail", "NOTIFICATION_TOPIC_ARN": "arn:aws:sns:us-east-1:123456789012:t"}


@unittest.skipIf(boto3 is None, "needs boto3 and moto")
class ConfigTests(unittest.TestCase):
    def test_all_required_names_are_reported_together(self):
        with self.assertRaises(RuntimeError) as cm:
            applier_app.config_from_env({"MAIL_BUCKET": "m"})
        for name in ("GATE_TRAFFIC_POLICY_ID", "GATE_RULE_SET_ID", "GATE_ROLE_ARN", "GATE_KMS_ARN", "NOTIFICATION_TOPIC_ARN"):
            self.assertIn(name, str(cm.exception))
        self.assertNotIn("MAIL_BUCKET", str(cm.exception))

    def test_blank_optional_values_keep_the_adapters_defaults(self):
        cfg = applier_app.config_from_env({**ENV, "INBOUND_PREFIX": "", "BLOCK_LIST_NAME": "", "BOUNCE_SENDER": ""})
        self.assertEqual((cfg.inbound_prefix, cfg.block_list_name, cfg.bounce_sender, cfg.traffic_policy_id, cfg.bucket),
                         ("raw/inbound/", "ts-block", None, "tp-1", "mail"))

    def test_optional_values_are_used(self):
        cfg = applier_app.config_from_env({**ENV, "BLOCK_LIST_NAME": "mine", "INBOUND_PREFIX": "in/"})
        self.assertEqual((cfg.block_list_name, cfg.inbound_prefix), ("mine", "in/"))


class AppliedWorld:
    """Mocked AWS with the real API, applier and stores wired as the template wires them; other test files reuse it."""

    def setUp(self):
        self.mock = mock_aws()
        self.mock.start()
        self.ddb = boto3.client("dynamodb", region_name="us-east-1")
        self.s3 = boto3.client("s3", region_name="us-east-1")
        dynamodb_store.create_table(self.ddb, "events")
        oauth_clients.create_table(self.ddb, "state")
        self.s3.create_bucket(Bucket="specs")
        self.clock, self.logs = s.Clock(), []
        s.rg.DynamoItems.create_table(self.ddb, "registry")
        self.deps = api.build_deps(registry=s.rg.Registry(s.rg.DynamoItems(self.ddb, "registry"), b"k"), ddb=self.ddb, s3=self.s3, events_table="events", state_table="state", bucket="specs",
                                   dictionary=s.DICTIONARY, clock=self.clock, log=self.logs.append)
        self.org, self.owner, self.system = (s.idmint.mint_entity_id() for _ in range(3))
        self.deps.owner = self.org
        self.router = api.build_router(self.deps)
        rs.DynamoRepresentations(self.ddb, "state").add(self.owner, self.org, "owner", s.NOW - 1)
        self.fake, self.applier_logs, self.seq = FakeMM(existing_lists=[CFG.block_list_name], members=["old@x.example"]), [], 0      # from an earlier version
        self.applier, self.store = applier_app.build_applier(
            ddb=self.ddb, s3=self.s3, mailmanager=self.fake, events_table="events", state_table="state", policy_bucket="specs",
            dictionary=s.DICTIONARY, config=CFG, system_entity_id=self.system, owner=self.org, clock=self.clock, log=self.applier_logs.append)

    def tearDown(self):
        self.mock.stop()

    def put(self, block, key, **headers):
        self.clock.ms += 10
        out = api.handler(s.api_event("PUT", "/trusted-sender/policy/addresses", entity=self.owner, actor_type="human",
                                      headers={"Idempotency-Key": key, **headers}, body={"acted_for": self.org, "policy": {"block": block}}),
                          router=self.router)
        self.assertEqual(out["statusCode"], 202, out["body"])
        return json.loads(out["body"])

    def stream_event(self, event_id, *, type_=None):
        """What the events table's stream delivers for an insert: the stored item, as DynamoDB writes it."""
        image = self.ddb.get_item(TableName="events", Key={"pk": {"S": f"EVENT#{event_id}"}}, ConsistentRead=True)["Item"]
        if type_:
            image["type"] = {"S": type_}
        self.seq += 1
        return {"Records": [{"eventName": "INSERT", "dynamodb": {"NewImage": image, "SequenceNumber": str(100 + self.seq)}}]}

    def applied_events(self):
        items = self.ddb.scan(TableName="events")["Items"]
        return [self.store.get(i["event_id"]["S"]) for i in items if i.get("type", {}).get("S") == pa.APPLIED]

    def applier_handler(self, event):
        self.clock.ms += 10
        return applier_app.handler(event, applier=self.applier, store=self.store)


@unittest.skipIf(boto3 is None, "needs boto3 and moto")
class StreamToGatewayTests(AppliedWorld, unittest.TestCase):
    def test_a_decided_change_reaches_the_gateway_and_is_logged_once(self):
        body = self.put(["a@x.example"], "k1", **{"If-None-Match": "*"})
        event = self.stream_event(body["event_id"])
        self.assertEqual(self.applier_handler(event), {"batchItemFailures": []})
        self.assertEqual(self.fake.members, [])                    # the gate drops nobody by address
        (applied,) = self.applied_events()
        self.assertEqual((applied["actor_type"], applied["actor"], applied["evidence"]["outcome"], applied["evidence"]["appliedSha256"]),
                         ("system", self.system, "applied", body["etag"]))
        self.assertEqual(applier_app.DynamoAppliedStore(self.ddb, "state").last("aws-ses-mailmanager", "addresses")["sha256"], body["etag"])
        # the stream delivers at least once: the same record again changes nothing and logs nothing new
        calls = len(self.fake.calls)
        self.assertEqual(self.applier_handler(event), {"batchItemFailures": []})
        self.assertEqual((len(self.applied_events()), self.fake.members), (1, []))
        self.assertTrue(set(self.fake.calls[calls:]) <= {"list_address_lists", "list_members_of_address_list", "get_address_list"})

    def test_an_older_change_arriving_late_is_superseded_not_applied(self):
        first = self.put(["a@x.example"], "k1", **{"If-None-Match": "*"})
        second = self.put(["b@x.example"], "k2", **{"If-Match": f'"{first["etag"]}"'})
        self.applier_handler(self.stream_event(second["event_id"]))
        self.applier_handler(self.stream_event(first["event_id"]))
        self.assertEqual(self.fake.members, [])
        self.assertEqual(sorted(e["evidence"]["outcome"] for e in self.applied_events()), ["applied", "superseded"])

    def test_other_events_are_ignored(self):
        body = self.put(["a@x.example"], "k1", **{"If-None-Match": "*"})
        self.assertEqual(self.applier_handler(self.stream_event(body["event_id"], type_="EmailReceived")), {"batchItemFailures": []})
        self.assertEqual((self.fake.calls, self.applied_events()), ([], []))

    def test_a_missing_spec_is_a_logged_failure_not_a_retry(self):
        body = self.put(["a@x.example"], "k1", **{"If-None-Match": "*"})
        self.s3.delete_object(Bucket="specs", Key=f"policies/addresses/{body['etag']}.json")
        self.assertEqual(self.applier_handler(self.stream_event(body["event_id"])), {"batchItemFailures": []})
        (applied,) = self.applied_events()
        self.assertEqual((applied["evidence"]["outcome"], applied["evidence"]["reasonCode"]), ("failed", "spec_not_found"))
        self.assertEqual(self.fake.members, ["old@x.example"])

    def test_a_throttled_gateway_asks_the_stream_to_retry_from_that_record(self):
        body = self.put(["a@x.example"], "k1", **{"If-None-Match": "*"})
        event = self.stream_event(body["event_id"])
        self.fake.fail = client_error("ThrottlingException")
        out = self.applier_handler(event)
        self.assertEqual(out, {"batchItemFailures": [{"itemIdentifier": event["Records"][0]["dynamodb"]["SequenceNumber"]}]})
        self.assertEqual(self.applied_events(), [])                 # nothing logged, nothing remembered: the retry starts clean
        self.fake.fail = None
        self.assertEqual(self.applier_handler(event), {"batchItemFailures": []})
        self.assertEqual((len(self.applied_events()), self.fake.members), (1, []))

    def test_no_address_reaches_the_applier_logs(self):
        body = self.put(["secret.person@example.com"], "k1", **{"If-None-Match": "*"})
        self.applier_handler(self.stream_event(body["event_id"]))
        self.assertTrue(self.applier_logs)
        self.assertNotIn("secret.person", json.dumps(self.applier_logs))

    def test_info_lines_are_not_hidden_by_the_runtimes_default_log_level(self):
        import logging
        self.assertTrue(logging.getLogger("applier").isEnabledFor(logging.INFO))


SAM = os.path.join(HERE, "..", "..", "sam")


def _load_packager():
    spec = importlib.util.spec_from_file_location("package_lambda", os.path.join(SAM, "package_lambda.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@unittest.skipIf(boto3 is None, "needs boto3 and moto")
class TemplateAgreesWithCodeTests(unittest.TestCase):
    """The template is YAML with CloudFormation tags, so these read it as text: enough to catch a renamed variable or event."""

    @classmethod
    def setUpClass(cls):
        with open(os.path.join(SAM, "template.yaml"), encoding="utf-8") as f:
            cls.text = f.read()

    def _function(self, name):
        start = self.text.index(f"  {name}:\n    Type: AWS::Serverless::Function")
        return self.text[start:self.text.index("\n\n", start)]

    def test_there_is_only_one_event_table(self):
        """events-table-template.yaml makes it. A second one here would split the log in two."""
        with open(os.path.join(SAM, "events-table-template.yaml"), encoding="utf-8") as f:
            alone = f.read()
        self.assertNotIn("  EventsTable:\n", self.text)
        self.assertIn('  EventsTableName:\n    Type: String\n    AllowedPattern', self.text)      # no default: it must be given
        self.assertEqual(self.text.count("EVENTS_TABLE: !Ref EventsTableName\n"), 3)
        for output, use in (("EventsTableName", "EventsTableName"), ("EventsStreamArn", "EventsTableStreamArn")):
            self.assertIn(f"  {output}: ", alone)
            self.assertIn(f"  {use}:\n    Type: String", self.text)
        for fact in ("PAY_PER_REQUEST", "DeletionProtectionEnabled: true", "PointInTimeRecoveryEnabled: true", "unpublished-index",
                     "NEW_IMAGE", "AttributeName: expires_at"):
            self.assertIn(fact, alone)
        self.assertNotIn("\nTransform:", alone)
        self.assertNotIn("AWS::IAM", alone)

    def test_the_package_command_can_find_every_functions_code(self):
        """`aws cloudformation package` uploads the CodeUri of a function, and leaves one in Globals alone."""
        self.assertNotIn("CodeUri", self.text[self.text.index("\nGlobals:"):self.text.index("\nConditions:")])
        for name in ("ApiFunction", "TokenFunction", "SignInFunction", "AuthorizerFunction", "ApplierFunction"):
            self.assertIn("\n      CodeUri: build/lambda ", self._function(name), name)

    def test_the_api_function_answers_every_route(self):
        """With a Path, even '/$default', SAM makes a route that matches only that text and everything else is a 404."""
        events = self._function("ApiFunction").split("      Events:\n")[1].split("      Policies:")[0]
        self.assertIn("Type: HttpApi", events)
        self.assertNotIn("Path:", events)
        self.assertNotIn("Method:", events)
        self.assertNotIn("Authorizer: NONE", events)
        self.assertEqual([(m, f) for f in ("TokenFunction", "SignInFunction") for m in re.findall(r"Path: (\S+)\n.*\n +Auth: \{Authorizer: NONE\}", self._function(f))],
                         [("/oauth/token", "TokenFunction"), *((p, "SignInFunction") for p in sign_in.ROUTES), ("/{proxy+}", "SignInFunction")])
        self.assertIn("Path: /{proxy+}\n            Method: OPTIONS\n", self.text)
        self.assertEqual(self.text.count("Authorizer: NONE"), 6)                    # where a sign-in begins, and nothing else

    def test_the_sign_in_function_reaches_no_role_no_address_and_no_policy(self):
        part = self._function("SignInFunction")
        self.assertEqual(re.findall(r'LeadingKeys": (\[.+?\])', part), ['["client#*", "challenge#*"]', '["TS#*", "ENT#*", "SIGNIN#*"]', '["SIGNIN#*"]'])
        self.assertEqual(part.count("Resource: !GetAtt StateTable.Arn") + part.count("Resource: !GetAtt RegistryTable.Arn"), 3)
        for word in ("AddressCopyKey", "AddressHashKey", "PolicyBucket", "RequestsTable", "DeleteItem", "UpdateItem", "Scan", "Query"):
            self.assertNotIn(word, part)
        source = open(sign_in.__file__, encoding="utf-8").read() + open(os.path.join(ROOT, "code", "TrustedSenderService", "oauth_clients.py"), encoding="utf-8").read()
        wanted = set(re.findall(r'env(?:\.get\(|\[)"([A-Z_]+)"', source)) - {"DICTIONARY_PATH"}
        self.assertEqual(set(re.findall(r"^          ([A-Z_]+):", part, re.M)), wanted)
        for route in sign_in.ROUTES:
            self.assertIn(f'"POST {route}": {{ThrottlingRateLimit: !Ref TokenRateLimit', self.text)

    def test_the_api_can_read_the_stored_mail_and_only_that(self):
        api = self._function("ApiFunction")
        part = api.split("Sid: HeldMailForASafeCopy")[1].split("- Sid: PolicySpecs")[0]
        self.assertEqual(re.findall(r"Action: (.+)", part), ["[s3:GetObject, s3:GetObjectVersion]", "kms:Decrypt"])
        self.assertEqual(re.findall(r"Resource: (.+)", part), ['!Sub "arn:${AWS::Partition}:s3:::${MailBucket}/${InboundPrefix}*"', "!Ref GateKmsArn"])
        self.assertEqual(api.count("MailBucket"), 1)

    def test_the_authorizer_is_told_where_registrations_are_and_sees_only_whether_they_stand(self):
        part = self._function("AuthorizerFunction")
        self.assertIn("REGISTRY_TABLE: !Ref RegistryTable", part)
        self.assertEqual(re.findall(r'LeadingKeys": (\[.+?\])', part), ['["TS#*", "ENT#*"]'])
        self.assertEqual(set(re.findall(r"dynamodb:[A-Z]\w+Item|dynamodb:Query", part)), {"dynamodb:GetItem"})

    def test_only_the_hosts_site_may_call_from_a_browser(self):
        cors = self.text.split("CorsConfiguration:")[1].split("AccessLogSettings")[0]
        origins = re.search(r"AllowOrigins: .*\n((?: +- .+\n)+)", cors).group(1)              # items, not one !If or !Ref: SAM would drop the methods and headers
        self.assertEqual(re.findall(r"- !If \[(\w+), !Ref (\w+), \"https://[a-z-]+\.invalid\"\]", origins), [("HasSite", "SiteOrigin"), ("HasOtherSite", "OtherSiteOrigin")])
        self.assertEqual(origins.count("\n"), 2)
        self.assertNotIn("*", cors)

    def test_the_api_function_can_keep_requests_and_cannot_change_or_delete_them(self):
        api = self._function("ApiFunction")
        for line in ("REQUESTS_TABLE: !Ref RequestsTable", "OWNER_ENTITY_ID: !Ref OwnerEntityId", "SYSTEM_ENTITY_ID: !Ref SystemEntityId"):
            self.assertIn(f"          {line}\n", api)
        statement = api[api.index("Sid: RequestsAddAndRead"):].split("- Sid:")[0]
        self.assertIn("Action: [dynamodb:PutItem, dynamodb:GetItem, dynamodb:Query]", statement)
        self.assertIn("Resource: !GetAtt RequestsTable.Arn", statement)
        for word in ("UpdateItem", "DeleteItem", "dynamodb:*", "Scan"):
            self.assertNotIn(word, api)
        table = self.text[self.text.index("  RequestsTable:"):].split("\n\n")[0]
        for fact in ("DeletionPolicy: Retain", "DeletionProtectionEnabled: true", "PointInTimeRecoveryEnabled: true",
                     "{AttributeName: pk, KeyType: HASH}", "{AttributeName: sk, KeyType: RANGE}"):
            self.assertIn(fact, table)

    def test_the_capture_rule_can_join_the_rule_set_that_is_already_active(self):
        """Only one SES rule set is active per region. With ExistingRuleSetName the stack adds its rule to that set, and the
        three policies that name the rule's ARN must then name that set, not the one the stack would have created."""
        with open(os.path.join(SAM, "capture-template.yaml"), encoding="utf-8") as f:
            cap = f.read()
        self.assertIn('ExistingRuleSetName:\n    Type: String\n    Default: ""', cap)      # the old behaviour stays the default
        self.assertIn("  CaptureRuleSet:\n    Type: AWS::SES::ReceiptRuleSet\n    Condition: CreateRuleSet", cap)
        self.assertIn("RuleSetName: !If [CreateRuleSet, !Ref CaptureRuleSet, !Ref ExistingRuleSetName]", cap)
        arns = [ln for ln in cap.splitlines() if "receipt-rule-set/" in ln]
        self.assertEqual(len(arns), 3)                                  # bucket, key and topic policies
        self.assertTrue(all("receipt-rule-set/${Set}:" in ln for ln in arns), arns)
        self.assertEqual(cap.count("Set: !If [CreateRuleSet, !Ref RuleSetName, !Ref ExistingRuleSetName]"), 3)
        self.assertIn("After: !If [HasAfterRule, !Ref AfterRuleName, !Ref \"AWS::NoValue\"]", cap)
        self.assertNotIn("\nTransform:", cap)
        self.assertNotIn("AWS::IAM", cap)

    def test_the_alert_topic_stack_keeps_no_address_and_only_accepts_alarms_from_this_account(self):
        with open(os.path.join(SAM, "alarm-topic-template.yaml"), encoding="utf-8") as f:
            alerts = f.read()
        with open(os.path.join(SAM, "capture-template.yaml"), encoding="utf-8") as f:
            cap = f.read()
        self.assertRegex(alerts, r"AlertEmail:\n    Type: String\n    AllowedPattern")
        self.assertNotRegex(alerts, r"\n    Default:")                              # no address, or any default, is kept
        self.assertEqual([ln.strip() for ln in alerts.splitlines() if "@" in ln and "AllowedPattern" not in ln], [])  # no address anywhere
        self.assertIn("Principal: {Service: cloudwatch.amazonaws.com}", alerts)
        self.assertIn('"aws:SourceAccount": !Ref "AWS::AccountId"', alerts)
        self.assertIn("Protocol: email", alerts)
        self.assertNotIn("KmsMasterKey", alerts)                                   # alarms cannot publish to the AWS-managed key
        self.assertNotIn("\nTransform:", alerts)
        self.assertNotIn("AWS::IAM", alerts)
        self.assertIn("AlarmTopicArn:", cap)                                       # the parameter the output is handed to

    def test_the_send_store_table_matches_what_the_store_writes(self):
        with open(os.path.join(SAM, "send-store-template.yaml"), encoding="utf-8") as f:
            table = f.read()
        with open(os.path.join(ROOT, "code", "TrustedSenderService", "dynamodb_send_store.py"), encoding="utf-8") as f:
            store = f.read()
        for fact in ("PAY_PER_REQUEST", "DeletionPolicy: Retain", "AttributeName: expires_at", "{AttributeName: pk, KeyType: HASH}",
                     "RetentionDays:"):
            self.assertIn(fact, table)
        self.assertIn("expires_at", store)                                           # the attribute DynamoDB's TTL reads
        self.assertIn("DEFAULT_DAYS = 90", store)
        self.assertIn("Default: 90", table)                                          # the same default on both sides
        self.assertNotIn("\nTransform:", table)
        self.assertNotIn("AWS::IAM", table)
        self.assertNotIn("AWS::Lambda", table)

    def test_the_feedback_stack_joins_an_existing_configuration_set_and_only_hears_from_it(self):
        with open(os.path.join(SAM, "feedback-template.yaml"), encoding="utf-8") as f:
            fb = f.read()
        self.assertNotIn("Type: AWS::SES::ConfigurationSet\n", fb)                    # it must not create or replace the set
        self.assertIn("MatchingEventTypes: [bounce, complaint, delivery, deliveryDelay]", fb)
        self.assertIn('"AWS:SourceAccount": !Ref AWS::AccountId', fb)
        self.assertIn(":configuration-set/${ConfigurationSetName}\"", fb)
        self.assertIn('Condition: {ArnEquals: {"aws:SourceArn": !Ref FeedbackTopic}}', fb)
        self.assertIn("DependsOn: [FeedbackTopicPolicy, FeedbackSubscription]", fb)   # SES may publish only once the queue listens
        self.assertEqual(fb.count("SqsManagedSseEnabled: true"), 2)                  # the notices hold addresses
        self.assertIn("  FeedbackDeadLetterQueue:", fb)                              # dead_letters.py needs DeadLetter in the name
        self.assertEqual([ln for ln in fb.splitlines() if "@" in ln], [])            # no address
        self.assertNotIn("\nTransform:", fb)
        self.assertNotIn("AWS::IAM", fb)
        self.assertNotIn("AWS::Lambda", fb)

    def test_every_variable_the_applier_reads_is_set_by_the_template(self):
        block = self.text[self.text.index("  ApplierFunction:"):self.text.index("  ApplierStreamMapping:")]
        names = ["EVENTS_TABLE", "STATE_TABLE", "POLICY_BUCKET", "POLICY_KMS_KEY_ARN", "SYSTEM_ENTITY_ID",
                 *applier_app.REQUIRED.values(), *applier_app.OPTIONAL.values()]
        self.assertEqual([n for n in names if f"          {n}:" not in block], [])

    def test_the_stream_filter_matches_the_event_the_api_logs(self):
        self.assertIn(f'"type":{{"S":["{pa.CHANGED}"]}}', self.text)
        self.assertIn('"eventName":["INSERT"]', self.text)

    def test_the_package_holds_every_module_the_handlers_import(self):
        packager = _load_packager()
        listed = {name for names in packager.MODULES.values() for name in names}
        code = ("import sys, os; sys.path[:0] = sys.argv[1:]\n"
                "import app, authorizer, oauth_tokens, sign_in, applier_app\n"
                "import json; print(json.dumps(sorted(m for m, v in sys.modules.items() if getattr(v, '__file__', None)"
                " and os.path.dirname(os.path.abspath(v.__file__)) in [os.path.abspath(a) for a in sys.argv[1:]])))")
        out = subprocess.run([sys.executable, "-c", code, *packager.MODULES], capture_output=True, text=True, check=False)
        self.assertEqual(out.returncode, 0, out.stderr)
        needed = set(json.loads(out.stdout.strip().splitlines()[-1]))
        self.assertEqual(sorted(needed - listed), [], "imported by a handler but not packaged")
        self.assertEqual(sorted(listed - needed), [], "packaged but no handler imports it")


if __name__ == "__main__":
    unittest.main()
