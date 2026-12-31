"""The intake that also classifies, end to end: a notification in; EmailReceived and MessageClassified out, through the
real service; the lists from a real addresses policy; the rules kept in a mocked bucket. Needs boto3, moto, dkimpy and
cryptography; the tests skip if one is missing."""
import hashlib
import json
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, os.path.join(HERE, "..", "..", "tests"))

try:
    import classify_chain as chain
    import idmint
    import policy_adapter as pa
    import policy_stores as ps
    import registry as reg
    import test_classify_step as tcs
    import test_sns_intake as tsi
    import test_trust_classifier as ttc
    boto3 = tcs.boto3
except (ImportError, OSError, FileNotFoundError):  # pragma: no cover
    boto3 = None

RULES = "trustedsender-rules-test"
ALLOWED, UNKNOWN = "a@example.org", "z@unknown.test"


@unittest.skipIf(boto3 is None, "boto3, moto, dkimpy or cryptography is not available")
class Chain(tcs.StepBase):
    def setUp(self):
        super().setUp()
        self.s3.create_bucket(Bucket=RULES)
        self.owner, self.heads, self.specs, self.n_policy = idmint.mint_entity_id(), ps.MemoryPolicyHeads(), pa.MemorySpecStore(), 0
        env = {"OWN_DOMAINS": "host.example", "OWNER_ENTITY_ID": self.owner, "SYSTEM_ENTITY_ID": self.entity,
               "RAW_BUCKET": tcs.BUCKET, "RAW_PREFIX": tcs.PREFIX, "RULES_BUCKET": RULES}
        self.chain = chain.build(self.service, self.store, self.s3, self.registry, self.heads, self.specs, env,
                                 log=self.lines.append, dnsfunc=ttc.dns, stop_words=lambda: self.stop)

    def policy(self, **kw):
        p = pa.AddressPolicy(**kw)
        self.n_policy += 1
        self.heads.advance(self.owner, "addresses", f"e{self.n_policy:04d}", self.specs.put(p))
        return p

    def send(self, raw):
        """Put a message in the raw bucket and deliver its notification. Returns (queue answer, notification body)."""
        self.n += 1
        message_id = f"msg{self.n:04d}" + "a" * 24
        self.s3.put_object(Bucket=tcs.BUCKET, Key=tcs.PREFIX + message_id, Body=raw)
        body = tsi.envelope(tsi.notification(message_id=message_id))
        return self.chain.handler({"Records": [{"messageId": f"q{self.n}", "body": body}]}), body

    def events(self, kind):
        return [r for r in self.store._events.values() if r["type"] == kind]

    def decision(self):
        (rec,) = self.events("MessageClassified")
        return rec["evidence"]

    def test_a_signed_message_from_an_allowed_address_is_allowed(self):
        self.policy(allow=(ALLOWED,))
        out, _ = self.send(ttc.signed(f"A <{ALLOWED}>", "example.org"))
        self.assertEqual(out, {"batchItemFailures": []})
        self.assertEqual(len(self.events("EmailReceived")), 1)
        self.assertEqual((self.decision()["action"], self.decision()["reasonCode"]), ("allow", "allowed"))

    def test_the_rules_the_event_names_are_in_the_archive(self):
        self.policy(allow=(ALLOWED,), entries=[{"action": "block", "value": "@blocked.test", "reason": "spam"}])
        self.send(ttc.signed(f"A <{ALLOWED}>", "example.org"))
        sha = self.decision()["rulesSha256"]
        body = self.s3.get_object(Bucket=RULES, Key=f"rules/{sha}.json")["Body"].read()
        self.assertEqual(hashlib.sha256(body).hexdigest(), sha)
        self.assertIn(self.registry.list_value("@blocked.test")[1:], body.decode())     # the archive holds the entries, and no address that can be read
        for private in ("blocked.test", ALLOWED):
            self.assertNotIn(private, body.decode() + json.dumps(self.decision()))

    def test_the_message_and_the_list_meet(self):
        self.policy(allow=(ALLOWED,))
        self.send(ttc.signed(f"A <{ALLOWED}>", "example.org", body="the biopsy"))
        self.assertEqual((self.decision()["action"], self.decision()["ownerOnly"]), ("restrict", True))

    def test_no_policy_holds_everything_it_cannot_block(self):
        self.send(ttc.signed(f"A <{ALLOWED}>", "example.org"))
        self.assertEqual((self.decision()["action"], self.decision()["reasonCode"]), ("hold", "not-on-allow-list"))

    def test_a_block_entry_blocks_without_authentication(self):
        self.policy(entries=[{"action": "block", "value": "@blocked.test", "includeSubdomains": True, "reason": "spam"}])
        self.send(ttc.msg("x@mail.blocked.test"))
        self.assertEqual((self.decision()["action"], self.decision()["reasonCode"]), ("block", "blocked"))

    def test_an_expired_entry_no_longer_counts(self):
        self.policy(entries=[{"action": "allow", "value": ALLOWED, "expiresAt": "2020-01-01T00:00:00Z", "reason": "trial"}])
        self.send(ttc.signed(f"A <{ALLOWED}>", "example.org"))
        self.assertEqual(self.decision()["action"], "hold")

    def test_an_allowed_address_that_is_not_authenticated_is_not_allowed(self):
        self.policy(allow=(ALLOWED,))
        self.send(ttc.msg(ALLOWED))
        self.assertEqual((self.decision()["action"], self.decision()["reasonCode"]), ("hold", "allowed-sender-unauthenticated"))

    def test_a_redelivered_notification_adds_nothing(self):
        self.policy(allow=(ALLOWED,))
        _, body = self.send(ttc.signed(f"A <{ALLOWED}>", "example.org"))
        again = self.chain.handler({"Records": [{"messageId": "again", "body": body}]})
        self.assertEqual(again, {"batchItemFailures": []})
        self.assertEqual(len(self.events("MessageClassified")), 1)
        self.assertEqual(len(self.events("EmailReceived")), 1)

    def test_changing_the_policy_gives_a_new_decision_with_new_rules(self):
        self.policy(allow=(ALLOWED,))
        _, body = self.send(ttc.signed(f"A <{ALLOWED}>", "example.org"))
        first = self.decision()["rulesSha256"]
        self.policy(allow=(ALLOWED, "b@example.org"))
        self.chain.handler({"Records": [{"messageId": "again", "body": body}]})
        shas = {r["evidence"]["rulesSha256"] for r in self.events("MessageClassified")}
        self.assertEqual(len(shas), 2)
        self.assertIn(first, shas)

    def test_an_unreadable_policy_leaves_the_message_in_the_queue_and_logs_no_decision(self):
        p = self.policy(allow=(ALLOWED,))
        del self.specs._specs[("addresses", pa.digest(p))]
        out, _ = self.send(ttc.signed(f"A <{ALLOWED}>", "example.org"))
        self.assertEqual(out, {"batchItemFailures": [{"itemIdentifier": f"q{self.n}"}]})
        self.assertEqual(len(self.events("EmailReceived")), 1)            # what arrived is still recorded
        self.assertEqual(self.events("MessageClassified"), [])
        self.assertTrue(any(l.get("msg") == "intake_failed" for l in self.lines))

    def test_a_failed_classification_is_made_when_the_notification_is_retried(self):
        p = self.policy(allow=(ALLOWED,))
        text = self.specs._specs.pop(("addresses", pa.digest(p)))
        out, body = self.send(ttc.signed(f"A <{ALLOWED}>", "example.org"))
        self.assertEqual(len(out["batchItemFailures"]), 1)
        self.specs._specs[("addresses", pa.digest(p))] = text               # the policy store recovers
        self.assertEqual(self.chain.handler({"Records": [{"messageId": "retry", "body": body}]}), {"batchItemFailures": []})
        self.assertEqual(self.decision()["action"], "allow")
        self.assertEqual(len(self.events("EmailReceived")), 1)

    def test_the_version_that_arrived_is_classified_not_a_replacement(self):
        self.policy(allow=(ALLOWED,))
        step = self.chain._then
        self.chain._then = None                                              # log the arrival only
        self.n += 1
        message_id = f"msg{self.n:04d}" + "a" * 24
        key = tcs.PREFIX + message_id
        self.s3.put_object(Bucket=tcs.BUCKET, Key=key, Body=ttc.signed(f"A <{ALLOWED}>", "example.org"))
        receipt = self.chain.process_body(tsi.envelope(tsi.notification(message_id=message_id)))
        self.s3.put_object(Bucket=tcs.BUCKET, Key=key, Body=ttc.msg("x@blocked.test"))     # same key, new bytes
        step(receipt["event_id"])
        self.assertEqual(self.decision()["action"], "allow")


    # -- requests to classify again (POST /trusted-sender/classify/{event_id})
    def request(self, event_id, entity=None, **extra):
        data = {"type": "reclassify", "emailReceivedEventId": event_id, "actedFor": entity or self.owner, **extra}
        return self.chain.handler({"Records": [{"messageId": "r1", "body": json.dumps(data)}]})

    def received_id(self):
        (rec,) = self.events("EmailReceived")
        return rec["event_id"]

    def test_a_request_with_unchanged_lists_finds_the_decision_already_made(self):
        self.policy(allow=(ALLOWED,))
        self.send(ttc.signed(f"A <{ALLOWED}>", "example.org"))
        self.assertEqual(self.request(self.received_id()), {"batchItemFailures": []})
        self.assertEqual(len(self.events("MessageClassified")), 1)

    def test_a_request_after_the_lists_changed_makes_a_new_decision(self):
        self.policy(allow=(ALLOWED,))
        self.send(ttc.signed(f"A <{ALLOWED}>", "example.org"))
        self.assertEqual(self.decision()["action"], "allow")
        self.policy(entries=[{"action": "block", "value": ALLOWED, "reason": "changed my mind"}])
        self.assertEqual(self.request(self.received_id()), {"batchItemFailures": []})
        self.assertEqual(sorted(r["evidence"]["action"] for r in self.events("MessageClassified")), ["allow", "block"])

    def test_a_request_for_another_owner_is_refused(self):
        self.policy(allow=(ALLOWED,))
        self.send(ttc.signed(f"A <{ALLOWED}>", "example.org"))
        before = len(self.events("MessageClassified"))
        out = self.request(self.received_id(), entity=idmint.mint_entity_id())
        self.assertEqual(out, {"batchItemFailures": [{"itemIdentifier": "r1"}]})
        self.assertEqual(len(self.events("MessageClassified")), before)

    def test_a_request_for_an_event_that_does_not_exist_or_is_not_a_receipt_fails(self):
        self.policy(allow=(ALLOWED,))
        self.send(ttc.signed(f"A <{ALLOWED}>", "example.org"))
        (classified,) = self.events("MessageClassified")
        for event_id in (idmint.mint_event_id()[0], classified["event_id"]):
            self.assertEqual(len(self.request(event_id)["batchItemFailures"]), 1, event_id)

    def test_a_badly_formed_request_fails_and_a_notice_is_not_mistaken_for_one(self):
        self.policy(allow=(ALLOWED,))
        self.send(ttc.signed(f"A <{ALLOWED}>", "example.org"))
        eid = self.received_id()                         # a real event, so only the shape can be at fault
        good = {"type": "reclassify", "emailReceivedEventId": eid, "actedFor": self.owner}
        self.assertEqual(self.chain.handler({"Records": [{"messageId": "ok", "body": json.dumps(good)}]}), {"batchItemFailures": []})
        for body in ({"type": "reclassify"}, {**good, "emailReceivedEventId": "x"}, {**good, "actedFor": "x"}, {**good, "extra": 1}):
            out = self.chain.handler({"Records": [{"messageId": "r1", "body": json.dumps(body)}]})
            self.assertEqual(len(out["batchItemFailures"]), 1, body)
        self.assertIsNone(chain.reclassify_request(tsi.envelope(tsi.notification(message_id="m" * 28))))
        self.assertIsNone(chain.reclassify_request("not json"))

if __name__ == "__main__":
    unittest.main()
