"""Checks mailmanager_policy_adapter.py WITHOUT calling AWS: every request it builds or sends is validated against the
Mail Manager API model that ships with boto3, and the properties the design depends on are asserted (copy first, Drop
last, failure policies, TLS on every ALLOW, only the difference sent to the address list). Proves the requests are
well-formed, not how AWS evaluates them. Needs boto3 (the tests skip without it).

The end-to-end test at the bottom logs real events, so it needs the dictionary proposal
code/data-dictionary/patches/mail-policy.patch.json applied, and skips otherwise."""
import importlib.util
import json
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("mm_adapter", os.path.join(HERE, "..", "mailmanager_policy_adapter.py"))
mm_adapter = importlib.util.module_from_spec(spec)
sys.modules["mm_adapter"] = mm_adapter   # dataclasses looks its module up here
spec.loader.exec_module(mm_adapter)
import policy_adapter as pa  # noqa: E402  (the adapter module put the service directory on sys.path)

try:
    import boto3
    import botocore.exceptions
    from botocore.validate import validate_parameters
except ImportError:  # pragma: no cover
    boto3 = None

ROLE = "arn:aws:iam::123456789012:role/gate-actions"
KMS = "arn:aws:kms:us-east-1:123456789012:key/11111111-2222-3333-4444-555555555555"
TOPIC = "arn:aws:sns:us-east-1:123456789012:gate-notify"
CFG = mm_adapter.AwsConfig(traffic_policy_id="tp-1", rule_set_id="rs-1", role_arn=ROLE, kms_arn=KMS, bucket="mail-bucket",
                           topic_arn=TOPIC)
LIST_ARN = "arn:aws:ses:us-east-1:123456789012:mailmanager-address-list/al-1"
CONN = pa.ConnectionPolicy(recipients=["ops@example.com", "@example.org"], deny_ips=["203.0.113.0/24", "2001:db8::/32"])
DICT_PATH = os.path.join(HERE, "..", "..", "..", "..", "..", "code", "data-dictionary", "dictionary.source.json")


def _client():
    return boto3.client("mailmanager", region_name="us-east-1", aws_access_key_id="x", aws_secret_access_key="x")


def valid(operation, **params):
    """Raise if params are not valid for the real API operation."""
    shape = _client().meta.service_model.operation_model(operation).input_shape
    validate_parameters(params, shape)


class FakeMM:
    """The few Mail Manager calls the adapter uses. Every call is validated against the real model first."""

    def __init__(self, existing_lists=(), members=(), page_size=2):
        self.calls, self.page = [], page_size
        self.tp = self.rs = None
        self.lists = {name: {"AddressListId": f"id-{name}", "AddressListArn": LIST_ARN, "AddressListName": name}
                      for name in existing_lists}
        self.members = list(members)
        self.fail = None

    def _call(self, operation, name, **kw):
        valid(operation, **kw)
        self.calls.append(name)
        if self.fail:
            raise self.fail

    def get_traffic_policy(self, **kw):
        self._call("GetTrafficPolicy", "get_traffic_policy", **kw)
        return dict(self.tp or {})

    def update_traffic_policy(self, **kw):
        self._call("UpdateTrafficPolicy", "update_traffic_policy", **kw)
        self.tp = {k: v for k, v in kw.items() if k != "TrafficPolicyId"}
        return {}

    def get_rule_set(self, **kw):
        self._call("GetRuleSet", "get_rule_set", **kw)
        return {"Rules": self.rs} if self.rs else {}

    def update_rule_set(self, **kw):
        self._call("UpdateRuleSet", "update_rule_set", **kw)
        self.rs = kw["Rules"]
        return {}

    def list_address_lists(self, **kw):
        self._call("ListAddressLists", "list_address_lists", **kw)
        items = list(self.lists.values())
        start = int(kw.get("NextToken", 0))
        out = {"AddressLists": items[start:start + self.page]}
        if start + self.page < len(items):
            out["NextToken"] = str(start + self.page)
        return out

    def create_address_list(self, **kw):
        self._call("CreateAddressList", "create_address_list", **kw)
        name = kw["AddressListName"]
        self.lists[name] = {"AddressListId": f"id-{name}", "AddressListArn": LIST_ARN, "AddressListName": name}
        return {"AddressListId": f"id-{name}"}

    def get_address_list(self, **kw):
        self._call("GetAddressList", "get_address_list", **kw)
        return next(v for v in self.lists.values() if v["AddressListId"] == kw["AddressListId"])

    def list_members_of_address_list(self, **kw):
        self._call("ListMembersOfAddressList", "list_members_of_address_list", **kw)
        start = int(kw.get("NextToken", 0))
        out = {"Addresses": [{"Address": a} for a in self.members[start:start + self.page]]}
        if start + self.page < len(self.members):
            out["NextToken"] = str(start + self.page)
        return out

    def register_member_to_address_list(self, **kw):
        self._call("RegisterMemberToAddressList", "register_member_to_address_list", **kw)
        self.members.append(kw["Address"])
        return {}

    def deregister_member_from_address_list(self, **kw):
        self._call("DeregisterMemberFromAddressList", "deregister_member_from_address_list", **kw)
        self.members.remove(kw["Address"])
        return {}


def client_error(code):
    return botocore.exceptions.ClientError({"Error": {"Code": code, "Message": "x"}}, "Op")


@unittest.skipIf(boto3 is None, "needs boto3")
class BuilderTests(unittest.TestCase):
    def test_traffic_policy_is_valid_and_deny_by_default(self):
        req = mm_adapter.build_traffic_policy(CONN)
        valid("UpdateTrafficPolicy", TrafficPolicyId="tp-1", **req)
        self.assertEqual(req["DefaultAction"], "DENY")
        self.assertEqual(req["MaxMessageSizeBytes"], CONN.max_message_bytes)

    def test_every_allow_requires_the_minimum_tls_and_deny_ranges_come_first(self):
        for min_tls, value in (("1.2", "TLS1_2"), ("1.3", "TLS1_3")):
            req = mm_adapter.build_traffic_policy(pa.ConnectionPolicy(recipients=["a@b.example"], min_tls=min_tls, deny_ips=["203.0.113.0/24"]))
            actions = [s["Action"] for s in req["PolicyStatements"]]
            self.assertEqual(actions, ["DENY", "ALLOW"])
            tls = [c["TlsExpression"] for c in req["PolicyStatements"][1]["Conditions"] if "TlsExpression" in c]
            self.assertEqual([t["Value"] for t in tls], [value])
        allows = [s for s in mm_adapter.build_traffic_policy(CONN)["PolicyStatements"] if s["Action"] == "ALLOW"]
        self.assertEqual(len(allows), 2)
        for s in allows:
            self.assertTrue(any("TlsExpression" in c for c in s["Conditions"]), "an ALLOW without a TLS floor")

    def test_addresses_and_domains_match_differently_and_v4_v6_are_split(self):
        statements = mm_adapter.build_traffic_policy(CONN)["PolicyStatements"]
        ops = {c["StringExpression"]["Values"][0]: c["StringExpression"]["Operator"]
               for s in statements for c in s["Conditions"] if "StringExpression" in c}
        self.assertEqual(ops, {"ops@example.com": "EQUALS", "@example.org": "ENDS_WITH"})
        kinds = [next(iter(s["Conditions"][0])) for s in statements if s["Action"] == "DENY"]
        self.assertEqual(kinds, ["IpExpression", "Ipv6Expression"])

    def rules(self, on_block="discard", **cfg):
        config = mm_adapter.AwsConfig(**{**CFG.__dict__, **cfg})
        return mm_adapter.build_rules(pa.HandlingPolicy(on_block), LIST_ARN, config)

    def test_rules_are_valid(self):
        for on_block, extra in (("discard", {}), ("reject", {"bounce_sender": "postmaster@example.com"})):
            valid("UpdateRuleSet", RuleSetId="rs-1", Rules=self.rules(on_block, **extra))

    def test_copy_comes_first_and_cannot_lose_the_message(self):
        rules = self.rules()
        self.assertEqual(rules[0]["Name"], "ts-copy")
        self.assertNotIn("Conditions", rules[0])                                  # every message, no conditions
        copy_actions = rules[0]["Actions"]
        self.assertEqual([next(iter(a)) for a in copy_actions], ["WriteToS3", "PublishToSns"])
        for a in copy_actions:
            self.assertEqual(next(iter(a.values()))["ActionFailurePolicy"], "CONTINUE")   # a failed copy must not drop the mail

    def test_blocked_senders_are_dropped_only_after_the_copy(self):
        rules = self.rules()
        self.assertEqual([r["Name"] for r in rules], ["ts-copy", "ts-block-envelope", "ts-block-header"])
        attributes = [r["Conditions"][0]["BooleanExpression"]["Evaluate"]["IsInAddressList"]["Attribute"] for r in rules[1:]]
        self.assertEqual(attributes, ["MAIL_FROM", "FROM"])
        for r in rules[1:]:
            self.assertEqual(r["Actions"], [{"Drop": {}}])
            self.assertEqual(r["Conditions"][0]["BooleanExpression"]["Evaluate"]["IsInAddressList"]["AddressLists"], [LIST_ARN])

    def test_reject_bounces_then_ends_evaluation(self):
        rules = self.rules("reject", bounce_sender="postmaster@example.com")
        actions = rules[1]["Actions"]
        self.assertEqual([next(iter(a)) for a in actions], ["Bounce", "Drop"])
        self.assertEqual(actions[0]["Bounce"]["ActionFailurePolicy"], "DROP")
        with self.assertRaises(pa.PermanentError) as cm:
            self.rules("reject")
        self.assertEqual(cm.exception.reason_code, "bounce_sender_not_configured")

    def test_nothing_alters_the_message(self):
        used = {next(iter(a)) for r in self.rules("reject", bounce_sender="p@example.com") for a in r["Actions"]}
        self.assertTrue(used <= {"WriteToS3", "PublishToSns", "Drop", "Bounce"}, used)

    def test_config_from_gate_state(self):
        cfg = mm_adapter.AwsConfig.from_gate_state({"gate_tp_id": "t", "gate_rs_id": "r", "role_arn": ROLE, "kms_arn": KMS, "bucket": "b"},
                                                   topic_arn=TOPIC, bounce_sender="p@example.com")
        self.assertEqual((cfg.traffic_policy_id, cfg.rule_set_id, cfg.bucket, cfg.bounce_sender), ("t", "r", "b", "p@example.com"))


@unittest.skipIf(boto3 is None, "needs boto3")
class AdapterTests(unittest.TestCase):
    def adapter(self, fake):
        return mm_adapter.AwsMailManagerAdapter(fake, CFG)

    def test_connection_applies_then_is_unchanged(self):
        fake = FakeMM()
        a = self.adapter(fake)
        self.assertEqual(a.apply(CONN).outcome, "applied")
        self.assertEqual(a.apply(CONN).outcome, "unchanged")
        self.assertEqual(fake.calls.count("update_traffic_policy"), 1)

    def test_handling_creates_the_list_once_then_updates_the_rules(self):
        fake = FakeMM()
        a = self.adapter(fake)
        self.assertEqual(a.apply(pa.HandlingPolicy()).outcome, "applied")
        self.assertEqual(a.apply(pa.HandlingPolicy()).outcome, "unchanged")
        self.assertEqual(fake.calls.count("create_address_list"), 1)
        self.assertEqual(fake.rs[1]["Conditions"][0]["BooleanExpression"]["Evaluate"]["IsInAddressList"]["AddressLists"], [LIST_ARN])

    def test_an_existing_list_is_found_across_pages(self):
        fake = FakeMM(existing_lists=["a", "b", "c", CFG.block_list_name, "z"])
        self.adapter(fake).apply(pa.HandlingPolicy())
        self.assertNotIn("create_address_list", fake.calls)
        self.assertEqual(fake.calls.count("list_address_lists"), 2)

    def test_only_the_difference_is_sent_to_the_address_list(self):
        fake = FakeMM(existing_lists=[CFG.block_list_name], members=["keep@x.example", "old1@x.example", "old2@x.example"])
        a = self.adapter(fake)
        result = a.apply(pa.AddressPolicy(block=["keep@x.example", "new@x.example"]))
        self.assertEqual(result.outcome, "applied")
        self.assertEqual(sorted(fake.members), ["keep@x.example", "new@x.example"])
        self.assertEqual((fake.calls.count("register_member_to_address_list"), fake.calls.count("deregister_member_from_address_list")), (1, 2))
        fake.calls.clear()
        self.assertEqual(a.apply(pa.AddressPolicy(block=["keep@x.example", "new@x.example"])).outcome, "unchanged")
        self.assertFalse([c for c in fake.calls if c.startswith(("register", "deregister"))])

    def test_allow_and_hold_are_reported_as_not_applicable(self):
        fake = FakeMM(existing_lists=[CFG.block_list_name])
        result = self.adapter(fake).apply(pa.AddressPolicy(allow=["a@x.example"], hold=["h@x.example"], block=["b@x.example"]))
        self.assertEqual(fake.members, ["b@x.example"])
        self.assertEqual(len(result.notes), 1)
        self.assertIn("no edge effect", result.notes[0])

    def test_too_many_changes_is_refused_not_attempted(self):
        fake = FakeMM(existing_lists=[CFG.block_list_name])
        block = [f"u{i}@x.example" for i in range(mm_adapter.MAX_MEMBER_CHANGES + 1)]
        with self.assertRaises(pa.PermanentError) as cm:
            self.adapter(fake).apply(pa.AddressPolicy(block=block))
        self.assertEqual(cm.exception.reason_code, "too_many_changes")
        self.assertEqual(fake.members, [])

    def test_aws_errors_are_classified(self):
        for code, expected in (("ThrottlingException", pa.TransientError), ("InternalServerException", pa.TransientError),
                               ("ValidationException", pa.PermanentError), ("AccessDeniedException", pa.PermanentError),
                               ("ResourceNotFoundException", pa.PermanentError)):
            fake = FakeMM()
            fake.fail = client_error(code)
            with self.assertRaises(expected, msg=code) as cm:
                self.adapter(fake).apply(CONN)
            if expected is pa.PermanentError:
                self.assertEqual(cm.exception.reason_code, code.lower())
        fake = FakeMM()
        fake.fail = botocore.exceptions.EndpointConnectionError(endpoint_url="https://example.invalid")
        with self.assertRaises(pa.TransientError):
            self.adapter(fake).apply(CONN)

    def test_unknown_policy_kind(self):
        with self.assertRaises(pa.PermanentError):
            self.adapter(FakeMM()).apply(object())

    def test_it_is_a_policy_adapter_with_a_label(self):
        self.assertIsInstance(self.adapter(FakeMM()), pa.PolicyAdapter)
        self.assertEqual(mm_adapter.AwsMailManagerAdapter.implementation, "aws-ses-mailmanager")


@unittest.skipIf(boto3 is None, "needs boto3")
class EndToEndTests(unittest.TestCase):
    """MailPolicyChanged -> applier -> this adapter -> MailPolicyApplied, with a fake gateway."""

    @classmethod
    def setUpClass(cls):
        import trusted_sender_service as tss
        with open(DICT_PATH, encoding="utf-8") as f:
            cls.D = json.load(f)
        cls.tss = tss
        cls.has_events = pa.CHANGED in cls.D["events"] and pa.APPLIED in cls.D["events"]

    def test_policy_change_reaches_the_gateway_and_is_logged(self):
        if not self.has_events:
            self.skipTest("needs code/data-dictionary/patches/mail-policy.patch.json applied")
        tss, idmint = self.tss, __import__("idmint")
        now, owner, org, system = 1_796_000_000_000, idmint.mint_entity_id(), idmint.mint_entity_id(), idmint.mint_entity_id()
        reps, store = tss.MemoryRepresentations(), tss.MemoryStore()
        reps.add(owner, org, "owner", now - 1)
        svc = tss.TrustedSenderService(self.D, store, None, reps, clock=lambda: now + 10)
        specs, fake = pa.MemorySpecStore(), FakeMM(existing_lists=[CFG.block_list_name])
        applier = pa.PolicyApplier(svc, mm_adapter.AwsMailManagerAdapter(fake, CFG), specs, pa.MemoryAppliedStore(), system)
        policy = pa.AddressPolicy(block=["spam@x.example"])
        sha = specs.put(policy)
        receipt = svc.process_event({"type": pa.CHANGED, "idempotency_key": "k1", "actor_type": "human", "actor": owner, "acted_for": org,
                                     "evidence": pa.changed_evidence(policy, previous_sha256=None, spec_uri=f"mem://{sha}")},
                                    principal=tss.Principal(owner, "human"))
        applier.handle(store.get(receipt["event_id"]))
        self.assertEqual(fake.members, ["spam@x.example"])
        applied = [e for e in store._events.values() if e["type"] == pa.APPLIED][0]["evidence"]
        self.assertEqual((applied["outcome"], applied["implementation"], applied["appliedSha256"]), ("applied", "aws-ses-mailmanager", sha))
        self.assertNotIn("id-ts-block", json.dumps(applied))               # no vendor resource ids in the log


if __name__ == "__main__":
    unittest.main()
