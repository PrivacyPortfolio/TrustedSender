"""Neutral policy model, canonical digest, and the applier.

The applier tests log real MailPolicyChanged / MailPolicyApplied events, so they need dictionary 3.1.0 or later. On an older
dictionary they SKIP (and say so) rather than fail."""
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import idmint
import policy_adapter as pa
import trusted_sender_service as tss

DICT_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "data-dictionary", "dictionary.source.json")
with open(DICT_PATH, encoding="utf-8") as f:
    D = json.load(f)
HAS_EVENTS = pa.CHANGED in D["events"] and pa.APPLIED in D["events"]
NEEDS_PATCH = unittest.skipUnless(HAS_EVENTS, "needs a dictionary with MailPolicyChanged and MailPolicyApplied (3.1.0 or later)")

NOW = 1_796_000_000_000
SYSTEM, OWNER, ORG = idmint.mint_entity_id(), idmint.mint_entity_id(), idmint.mint_entity_id()


class ModelTests(unittest.TestCase):
    def test_normalisation_makes_equal_policies_equal(self):
        a = pa.ConnectionPolicy(recipients=["Ops@Example.COM", "@example.org", "ops@example.com"], deny_ips=["203.0.113.7/24"])
        b = pa.ConnectionPolicy(recipients=["@example.org", "ops@example.com"], deny_ips=["203.0.113.0/24"])
        self.assertEqual(a, b)
        self.assertEqual(pa.digest(a), pa.digest(b))
        self.assertEqual(pa.digest(pa.AddressPolicy(block=["B@x.example", "a@x.example"])),
                         pa.digest(pa.AddressPolicy(block=["a@x.example", "b@x.example", "A@X.example"])))

    def test_golden_digests_pin_the_canonical_form(self):
        """Other implementations must reproduce these. Changing them needs a new SPEC_VERSION."""
        conn = pa.ConnectionPolicy(recipients=["ops@example.com", "@example.org"], deny_ips=["203.0.113.0/24", "2001:db8::/32"])
        self.assertEqual(pa.canonical_json(conn),
                         '{"kind":"connection","policy":{"denyIps":["2001:db8::/32","203.0.113.0/24"],"maxMessageBytes":31457280,'
                         '"minTls":"1.2","recipients":["@example.org","ops@example.com"]},"specVersion":1}')
        self.assertEqual(pa.digest(conn), "fd9ac09c720463191c697725bfc7ea79bc8b435101c23a7121441673c4216b37")
        self.assertEqual(pa.digest(pa.HandlingPolicy()), "669fa44911e79acb1b61b39bd78971a14e20e428898a88a2c97c13edee347bd4")
        self.assertEqual(pa.digest(pa.AddressPolicy(block=["x@y.example"])), "c81ec7fe470b6aa8f82554d7e19b3173fa06186ac6f5e9b1eef91025201f294f")

    def test_kinds_never_collide(self):
        self.assertEqual(len({pa.digest(pa.HandlingPolicy()), pa.digest(pa.AddressPolicy())}), 2)

    def test_roundtrip(self):
        for p in (pa.ConnectionPolicy(recipients=["a@b.example"], min_tls="1.3"), pa.HandlingPolicy("reject"),
                  pa.AddressPolicy(allow=["a@b.example"], hold=["@c.example"], block=["d@e.example"])):
            self.assertEqual(pa.parse_canonical(pa.canonical_json(p)), p)

    def test_invalid_policies(self):
        bad = [lambda: pa.ConnectionPolicy(recipients=[]), lambda: pa.ConnectionPolicy(recipients=["a@b.example"], min_tls="1.1"),
               lambda: pa.ConnectionPolicy(recipients=["a@b.example"], deny_ips=["not-an-ip"]),
               lambda: pa.ConnectionPolicy(recipients=["a@b.example"], max_message_bytes=0),
               lambda: pa.ConnectionPolicy(recipients=["a@b.example"], max_message_bytes=True),
               lambda: pa.ConnectionPolicy(recipients="a@b.example"),
               lambda: pa.ConnectionPolicy(recipients=["no-at-sign"]), lambda: pa.HandlingPolicy("explode"),
               lambda: pa.AddressPolicy(block=["a@b.example"], allow=["a@b.example"])]
        for make in bad:
            with self.assertRaises(pa.PolicyError):
                make()

    def test_parse_rejects_what_it_does_not_know(self):
        good = json.loads(pa.canonical_json(pa.HandlingPolicy()))
        for doc in ({**good, "specVersion": 2}, {**good, "kind": "nope"}, {**good, "policy": {"onBlock": "discard", "extra": 1}},
                    {"kind": "handling"}, []):
            with self.assertRaises(pa.PolicyError):
                pa.parse_canonical(json.dumps(doc))
        with self.assertRaises(pa.PolicyError):
            pa.parse_canonical("not json")

    def test_summary_counts_and_never_lists_addresses(self):
        old = pa.AddressPolicy(block=["a@x.example"])
        new = pa.AddressPolicy(block=["b@x.example", "c@x.example"], hold=["h@x.example"])
        s = pa.summarize(old, new)
        self.assertEqual(s, "addresses: hold +1 -0, block +2 -1")
        self.assertNotIn("@", s)
        self.assertEqual(pa.summarize(None, pa.HandlingPolicy()), "handling: first policy")
        self.assertEqual(pa.summarize(pa.HandlingPolicy(), pa.HandlingPolicy("reject")), "handling: changed onBlock")

    def test_changed_evidence_shape(self):
        p = pa.HandlingPolicy()
        ev = pa.changed_evidence(p, previous_sha256=None, spec_uri="s3://bucket/policies/handling/x.json")
        self.assertEqual(sorted(ev), ["policyKind", "specUri", "summary", "toSha256"])
        self.assertIn("fromSha256", pa.changed_evidence(p, previous_sha256="ab" * 32, spec_uri="u"))


class FakeAdapter(pa.PolicyAdapter):
    implementation = "fake"

    def __init__(self):
        self.applied, self.fail = [], None

    def apply(self, policy):
        if self.fail:
            raise self.fail
        self.applied.append(policy)
        return pa.ApplyResult("applied", ("a note",))


class Clock:
    ms = NOW


@NEEDS_PATCH
class ApplierTests(unittest.TestCase):
    def setUp(self):
        self.store = tss.MemoryStore()
        self.reps = tss.MemoryRepresentations()
        self.reps.add(OWNER, ORG, "owner", NOW - 1)
        self.svc = tss.TrustedSenderService(D, self.store, None, self.reps, clock=lambda: Clock.ms)
        self.specs, self.state, self.adapter = pa.MemorySpecStore(), pa.MemoryAppliedStore(), FakeAdapter()
        self.logs = []
        self.applier = pa.PolicyApplier(self.svc, self.adapter, self.specs, self.state, SYSTEM, ORG, log=self.logs.append)
        self.n = 0

    def test_a_policy_of_anybody_but_the_owner_never_reaches_the_gateway(self):
        """A TrustedSender holds the owner role for its own Entity, so the log takes its decision. It is not one about this gateway."""
        policy, somebody = pa.AddressPolicy(block=["friend@example.net"]), idmint.mint_entity_id()
        sha = self.specs.put(policy)
        receipt = self.svc.process_event({"type": pa.CHANGED, "idempotency_key": "theirs", "actor_type": "human", "actor": somebody, "acted_for": somebody,
                                          "evidence": pa.changed_evidence(policy, previous_sha256=None, spec_uri=f"mem://{sha}")},
                                         principal=tss.Principal(somebody, "human"))
        self.assertIsNone(self.applier.handle(self.store.get(receipt["event_id"])))
        self.assertEqual((self.adapter.applied, self.state.last(self.adapter.implementation, "addresses")), ([], None))
        self.assertEqual([line["msg"] for line in self.logs], ["policy_not_the_owners"])

    def change(self, policy, previous=None, **over):
        """Log a MailPolicyChanged as the owner and return the stored record."""
        sha = self.specs.put(policy)
        self.n += 1
        Clock.ms += 5
        evidence = pa.changed_evidence(policy, previous_sha256=previous, spec_uri=f"mem://{sha}")
        evidence.update(over)
        receipt = self.svc.process_event({"type": pa.CHANGED, "idempotency_key": f"c{self.n}", "actor_type": "human",
                                          "actor": OWNER, "acted_for": ORG, "evidence": evidence},
                                         principal=tss.Principal(OWNER, "human"))
        return self.store.get(receipt["event_id"])

    def applied_events(self):
        return [e for e in self.store._events.values() if e["type"] == pa.APPLIED]

    def test_a_viewer_cannot_change_policy(self):
        viewer = idmint.mint_entity_id()
        self.reps.add(viewer, ORG, "viewer", NOW - 1)
        with self.assertRaises(tss.NotAuthorized):
            self.svc.process_event({"type": pa.CHANGED, "idempotency_key": "v", "actor_type": "human", "actor": viewer,
                                    "acted_for": ORG, "evidence": pa.changed_evidence(pa.HandlingPolicy(), previous_sha256=None, spec_uri="u")},
                                   principal=tss.Principal(viewer, "human"))

    def test_only_the_system_may_log_applied(self):
        with self.assertRaises(tss.NotAuthorized):
            self.svc.process_event({"type": pa.APPLIED, "idempotency_key": "x", "actor_type": "human", "actor": OWNER,
                                    "acted_for": ORG, "evidence": {"policyKind": "handling", "outcome": "applied"}},
                                   principal=tss.Principal(OWNER, "human"))

    def test_applies_and_logs(self):
        policy = pa.AddressPolicy(block=["a@x.example"])
        record = self.change(policy)
        receipt = self.applier.handle(record)
        self.assertEqual(receipt["status"], "logged")
        self.assertEqual(self.adapter.applied, [policy])
        ev = self.applied_events()[0]["evidence"]
        self.assertEqual((ev["outcome"], ev["policyKind"], ev["implementation"], ev["changedEventId"], ev["appliedSha256"], ev["notes"]),
                         ("applied", "addresses", "fake", record["event_id"], pa.digest(policy), ["a note"]))
        self.assertNotIn("reasonCode", ev)

    def test_same_policy_again_is_unchanged_and_not_reapplied(self):
        policy = pa.HandlingPolicy()
        self.applier.handle(self.change(policy))
        self.applier.handle(self.change(policy, previous=pa.digest(policy)))
        self.assertEqual(len(self.adapter.applied), 1)
        self.assertEqual([e["evidence"]["outcome"] for e in sorted(self.applied_events(), key=lambda e: e["event_id"])], ["applied", "unchanged"])

    def test_redelivery_of_the_same_event_is_harmless(self):
        record = self.change(pa.HandlingPolicy())
        self.applier.handle(record)
        again = self.applier.handle(record)                      # outcome would now read 'unchanged': a conflict, read as already logged
        self.assertEqual(again["status"], "duplicate")
        self.assertEqual(len(self.applied_events()), 1)
        self.assertEqual(len(self.adapter.applied), 1)

    def test_an_older_change_is_superseded(self):
        older = self.change(pa.HandlingPolicy("discard"))
        newer = self.change(pa.HandlingPolicy("reject"))
        self.applier.handle(newer)
        self.applier.handle(older)
        self.assertEqual([p.on_block for p in self.adapter.applied], ["reject"])
        outcomes = {e["evidence"]["changedEventId"]: e["evidence"] for e in self.applied_events()}
        self.assertEqual(outcomes[older["event_id"]]["outcome"], "superseded")
        self.assertEqual(outcomes[older["event_id"]]["appliedSha256"], pa.digest(pa.HandlingPolicy("reject")))

    def test_a_missing_or_altered_spec_fails_without_touching_the_gateway(self):
        policy = pa.HandlingPolicy()
        missing = self.change(policy, toSha256="0" * 64)
        self.applier.handle(missing)
        wrong = self.change(policy)
        self.specs._specs[("handling", pa.digest(policy))] = pa.canonical_json(pa.HandlingPolicy("reject"))   # tampered
        self.applier.handle(wrong)
        reasons = sorted(e["evidence"]["reasonCode"] for e in self.applied_events())
        self.assertEqual(reasons, ["spec_hash_mismatch", "spec_not_found"])
        self.assertEqual(self.adapter.applied, [])
        self.assertIsNone(self.state.last("fake", "handling"))

    def test_permanent_failure_is_logged_and_keeps_the_last_good_state(self):
        good = pa.AddressPolicy(block=["a@x.example"])
        self.applier.handle(self.change(good))
        self.adapter.fail = pa.PermanentError("validationexception")
        self.applier.handle(self.change(pa.AddressPolicy(block=["b@x.example"]), previous=pa.digest(good)))
        failed = [e["evidence"] for e in self.applied_events() if e["evidence"]["outcome"] == "failed"][0]
        self.assertEqual((failed["reasonCode"], failed["appliedSha256"]), ("validationexception", pa.digest(good)))
        self.assertEqual(self.state.last("fake", "addresses")["sha256"], pa.digest(good))

    def test_transient_failure_logs_nothing_and_asks_for_a_retry(self):
        self.adapter.fail = pa.TransientError("ThrottlingException")
        with self.assertRaises(pa.TransientError):
            self.applier.handle(self.change(pa.HandlingPolicy()))
        self.assertEqual(self.applied_events(), [])

    def test_other_events_are_ignored(self):
        self.assertIsNone(self.applier.handle({"type": "EmailReceived", "event_id": "x", "evidence": {}}))

    def test_stream_handler(self):
        record = self.change(pa.HandlingPolicy())

        def stream(*items):
            return {"Records": [{"eventName": "INSERT", "dynamodb": {"SequenceNumber": str(i), "NewImage": {
                "kind": {"S": "event"}, "type": {"S": t}, "event_id": {"S": eid}}}} for i, (t, eid) in enumerate(items, 1)]}

        out = self.applier.handle_stream(stream(("EmailReceived", "ignored"), (pa.CHANGED, record["event_id"])), self.store)
        self.assertEqual(out, {"batchItemFailures": []})
        self.assertEqual(len(self.adapter.applied), 1)
        self.adapter.fail = pa.TransientError("x")
        second = self.change(pa.HandlingPolicy("reject"))
        out = self.applier.handle_stream(stream((pa.CHANGED, second["event_id"]), (pa.CHANGED, record["event_id"])), self.store)
        self.assertEqual(out, {"batchItemFailures": [{"itemIdentifier": "1"}]})   # stops at the first failure, keeps order
        out = self.applier.handle_stream(stream((pa.CHANGED, "not-in-the-store")), self.store)
        self.assertEqual(out, {"batchItemFailures": [{"itemIdentifier": "1"}]})   # not readable yet: retry

    def test_public_projection_keeps_only_the_public_evidence(self):
        record = self.change(pa.HandlingPolicy())
        public = tss.public_projection(D, record, tss._relations(D))
        self.assertEqual(set(public["evidence"]), {"policyKind"})
        self.applier.handle(record)
        applied = self.applied_events()[0]
        self.assertEqual(set(tss.public_projection(D, applied, tss._relations(D))["evidence"]), {"policyKind", "outcome"})

    def test_applied_needs_an_implementation_label(self):
        class Nameless(pa.PolicyAdapter):
            def apply(self, policy):
                return pa.ApplyResult()
        with self.assertRaises(ValueError):
            pa.PolicyApplier(self.svc, Nameless(), self.specs, self.state, SYSTEM, ORG)


if __name__ == "__main__":
    unittest.main()
