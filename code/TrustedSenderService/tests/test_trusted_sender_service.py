import json
import os
import re
import sys
import threading
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))  # the code under test
import idmint
import trusted_sender_service as tss

DICT_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "data-dictionary", "dictionary.source.json")
with open(DICT_PATH, encoding="utf-8") as _f:
    D = json.load(_f)
NOW = 1_796_000_000_000  # fixed clock, ms (2026-11-30)

SYS_ENT, ORG, OWNER, MGR, VIEWER, EXPIRED, STRANGER, PERSON, AGENT = (idmint.mint_entity_id() for _ in range(9))
SYS = tss.Principal(SYS_ENT, "system")
ROLE_EVENTS = [n for n, r in D["eventAuthorization"]["events"].items() if r["by"] == "role"]


def representations():
    reps = tss.MemoryRepresentations()
    for who, role in ((OWNER, "owner"), (MGR, "manager"), (VIEWER, "viewer"), (AGENT, "manager")):
        reps.add(who, ORG, role, NOW - 10_000)
    reps.add(EXPIRED, ORG, "manager", NOW - 100_000, NOW - 1_000)
    return reps


def sys_ev(**over):
    e = {"type": "EmailSent", "idempotency_key": "k1", "actor_type": "system", "actor": SYS_ENT, "acted_for": SYS_ENT,
         "from_identifier": "idn_" + "0" * 26, "to_identifier": "idn_" + "1" * 26,
         "message": idmint.mint_event_id(NOW)[0], "workflow": idmint.mint_event_id(NOW)[0],
         "evidence": {"tlsVersion": "TLS1_3"}}
    e.update(over)
    return e


def role_ev(actor, name="SenderDeclared", actor_type="human", acted_for=ORG, **over):
    e = {"type": name, "idempotency_key": f"{name}-{actor}", "actor_type": actor_type, "actor": actor,
         "acted_for": acted_for, "evidence": {}}
    e.update(over)
    return e


def make(name, **over):
    """A valid event of any type with the principal who may log it."""
    if D["eventAuthorization"]["events"][name]["by"] == "system":
        return {"type": name, "idempotency_key": name, "actor_type": "system", "actor": SYS_ENT, "acted_for": SYS_ENT,
                "evidence": {}, **over}, SYS
    return role_ev(OWNER, name, idempotency_key=name, **over), tss.Principal(OWNER, "human")


class Flaky(tss.MemoryStore):
    """Fails the first atomic write, as a throttled or interrupted transaction would."""

    def __init__(self):
        super().__init__(); self.fail_next = True

    def record_event(self, key, fingerprint, record):
        if self.fail_next:
            self.fail_next = False
            raise RuntimeError("write failed")
        return super().record_event(key, fingerprint, record)


class SlowToAppear(tss.MemoryStore):
    """The retry binding is visible before the event is: get() returns None for the first `misses` reads of a duplicate."""

    def __init__(self, misses):
        super().__init__(); self.misses, self.armed = misses, False

    def get(self, event_id):
        if self.armed and self.misses > 0:
            self.misses -= 1
            return None
        return super().get(event_id)


class Base(unittest.TestCase):
    def setUp(self):
        self.store, self.pub = tss.MemoryStore(), tss.ListPublisher()
        self.svc = tss.TrustedSenderService(D, self.store, self.pub, representations(), clock=lambda: NOW)

    def run_as(self, e, principal=SYS):
        return self.svc.process_event(e, principal=principal)

    def human(self, who, actor_type="human"):
        return tss.Principal(who, actor_type)


class ProcessingTests(Base):
    def test_logged_projection_is_public_only(self):
        e = sys_ev(); r = self.run_as(e)
        self.assertEqual(r["status"], "logged"); self.assertTrue(r["published"])
        self.assertEqual(idmint.event_id_time_ms(r["event_id"]), NOW)
        proj = r["event"]
        for private in ("actor", "acted_for", "from_identifier", "to_identifier", "identifier", "subject", "authorization"):
            self.assertNotIn(private, proj)
        text = json.dumps(proj)
        self.assertIsNone(re.search(r"\bent_[0-9A-HJKMNP-TV-Z]{26}", text)); self.assertIsNone(re.search(r"\bidn_[0-9A-HJKMNP-TV-Z]{26}", text))
        self.assertEqual(proj["message"], e["message"]); self.assertEqual(proj["workflow"], e["workflow"])
        rec = self.store.get(r["event_id"])  # the internal record keeps everything, including why it was allowed
        self.assertEqual(rec["actor"], SYS_ENT); self.assertEqual(rec["evidence"], {"tlsVersion": "TLS1_3"})
        self.assertEqual(rec["authorization"], {"by": "system"})
        self.assertEqual(rec["recorded_at_ms"], idmint.event_id_time_ms(r["event_id"]))

    def test_system_actor_and_acted_for_may_be_the_same_entity(self):
        r = self.run_as(sys_ev()); rec = self.store.get(r["event_id"])
        self.assertEqual(rec["actor"], rec["acted_for"])

    def test_agent_under_a_role_is_logged_without_agent_details_in_the_projection(self):
        e = role_ev(AGENT, actor_type="agent", agent_protocol="A2A", agent_id="agent-7", identifier="idn_" + "2" * 26)
        r = self.run_as(e, self.human(AGENT, "agent"))
        for f in ("agent_id", "agent_protocol", "identifier"):
            self.assertNotIn(f, r["event"])
        rec = self.store.get(r["event_id"])
        self.assertEqual(rec["agent_id"], "agent-7")
        self.assertEqual(rec["authorization"], {"by": "role", "role": "manager", "decision": "declare-sender", "policy": "default"})

    def test_retry_returns_same_event_once(self):
        e = sys_ev()
        a, b = self.run_as(e), self.run_as(e)
        self.assertEqual(a["event_id"], b["event_id"]); self.assertEqual(b["status"], "duplicate")
        self.assertEqual(len(self.store._events), 1); self.assertEqual(len(self.pub.sent), 1)

    def test_same_key_different_event_conflicts(self):
        e = sys_ev(); self.run_as(e)
        with self.assertRaises(tss.IdempotencyConflict):
            self.run_as({**e, "evidence": {"tlsVersion": "TLS1_2"}})

    def test_same_key_different_actor_is_independent(self):
        other = idmint.mint_entity_id()
        a = self.run_as(sys_ev()); b = self.run_as(sys_ev(actor=other, acted_for=other), tss.Principal(other, "system"))
        self.assertNotEqual(a["event_id"], b["event_id"])

    def test_a_failed_write_leaves_no_trace_and_the_retry_succeeds(self):
        store = Flaky(); svc = tss.TrustedSenderService(D, store, self.pub, representations(), clock=lambda: NOW)
        e = sys_ev()
        with self.assertRaises(RuntimeError):
            svc.process_event(e, principal=SYS)
        self.assertEqual((store._events, store._idem), ({}, {}))      # neither the event nor the retry binding
        r = svc.process_event(e, principal=SYS)
        self.assertEqual(r["status"], "logged"); self.assertEqual(len(store._events), 1)

    def test_event_id_collision_mints_a_new_id(self):
        first, second = idmint.mint_event_id(NOW)[0], idmint.mint_event_id(NOW)[0]
        ea, eb = sys_ev(idempotency_key="a"), sys_ev(idempotency_key="b")   # built before the patch: sys_ev mints IDs too
        with mock.patch.object(tss.idmint, "mint_event_id", side_effect=[(first, NOW)]):
            a = self.run_as(ea)
        self.assertEqual(a["event_id"], first)
        with mock.patch.object(tss.idmint, "mint_event_id", side_effect=[(first, NOW), (second, NOW)]):
            b = self.run_as(eb)
        self.assertEqual(b["event_id"], second)
        self.assertEqual(len(self.store._events), 2)

    def test_a_key_that_always_collides_gives_up(self):
        first = idmint.mint_event_id(NOW)[0]
        ea, eb = sys_ev(idempotency_key="a"), sys_ev(idempotency_key="b")
        with mock.patch.object(tss.idmint, "mint_event_id", return_value=(first, NOW)):
            self.run_as(ea)
            with self.assertRaises(RuntimeError):
                self.run_as(eb)
        self.assertEqual(len(self.store._events), 1)

    def test_a_retry_waits_briefly_for_an_event_that_is_not_yet_readable(self):
        store = SlowToAppear(misses=2); svc = tss.TrustedSenderService(D, store, self.pub, representations(), clock=lambda: NOW)
        e = sys_ev(); first = svc.process_event(e, principal=SYS)
        store.armed = True
        again = svc.process_event(e, principal=SYS)
        self.assertEqual((again["status"], again["event_id"]), ("duplicate", first["event_id"]))

    def test_an_event_that_never_becomes_readable_raises_a_clear_error(self):
        store = SlowToAppear(misses=99); svc = tss.TrustedSenderService(D, store, self.pub, representations(), clock=lambda: NOW)
        e = sys_ev(); svc.process_event(e, principal=SYS); store.armed = True
        with self.assertRaisesRegex(RuntimeError, "cannot be read back"):
            svc.process_event(e, principal=SYS)

    def test_publish_failure_is_redriven_by_retry(self):
        self.pub.fail = True
        e = sys_ev(); first = self.run_as(e)
        self.assertFalse(first["published"]); self.assertEqual(self.pub.sent, [])
        self.pub.fail = False
        again = self.run_as(e)
        self.assertEqual(again["status"], "duplicate"); self.assertTrue(again["published"]); self.assertEqual(len(self.pub.sent), 1)

    def test_republish_pending(self):
        self.pub.fail = True; self.run_as(sys_ev()); self.pub.fail = False
        self.assertEqual(self.svc.republish_pending(), 1); self.assertEqual(self.svc.republish_pending(), 0)

    def test_concurrent_retries_make_one_event(self):
        e, ids = sys_ev(), []
        def go(): ids.append(self.run_as(e)["event_id"])
        ts = [threading.Thread(target=go) for _ in range(16)]
        [t.start() for t in ts]; [t.join() for t in ts]
        self.assertEqual(len(set(ids)), 1); self.assertEqual(len(self.store._events), 1)

    def test_evidence_is_public_only_when_declared(self):
        e, pr = make("TlsAuditCompleted", evidence={"verdict": "pass", "minimumTls": "1.2", "host": "mx.example.com"})
        r = self.run_as(e, pr)
        self.assertEqual(r["event"]["evidence"], {"verdict": "pass", "minimumTls": "1.2"})
        self.assertEqual(self.store.get(r["event_id"])["evidence"]["host"], "mx.example.com")
        e2, pr2 = make("FormSubmitted", evidence={"reasonText": "private words"})
        r2 = self.run_as(e2, pr2)
        self.assertNotIn("evidence", r2["event"]); self.assertNotIn("private words", json.dumps(r2["event"]))

    def test_validation(self):
        bad = {
            "unknown type": sys_ev(type="Nope"),
            "unknown evidence": sys_ev(evidence={"bogus": 1}),
            "missing actor": {k: v for k, v in sys_ev().items() if k != "actor"},
            "bad id": sys_ev(from_identifier="user@example.com"),
            "extra field": sys_ev(extra=1),
            "agent field on non-agent": sys_ev(agent_id="x"),
            "future time": sys_ev(occurred_at="2099-01-01T00:00:00Z"),
            "naive time": sys_ev(occurred_at="2026-11-28T10:00:00"),
            "no idempotency key": {k: v for k, v in sys_ev().items() if k != "idempotency_key"},
            "idempotency key too long": sys_ev(idempotency_key="k" * 201),
            "bad actor type": sys_ev(actor_type="robot"),
        }
        for label, e in bad.items():
            with self.subTest(label), self.assertRaises(tss.EventValidationError):
                self.run_as(e)
        self.assertEqual(len(self.store._events), 0)

    def test_occurred_at_is_normalised(self):
        r = self.run_as(sys_ev(occurred_at="2026-11-28T10:00:00-08:00"))
        self.assertEqual(r["event"]["occurred_at"], "2026-11-28T18:00:00.000Z")


class AuthorizationTests(Base):
    def denied(self, e, principal):
        with self.assertRaises(tss.NotAuthorized):
            self.run_as(e, principal)
        self.assertEqual(len(self.store._events), 0); self.assertEqual(self.pub.sent, [])

    def test_a_human_cannot_log_a_system_event(self):
        self.denied(sys_ev(actor_type="human", actor=PERSON, acted_for=PERSON), self.human(PERSON))

    def test_the_system_cannot_log_a_role_event(self):
        self.denied(role_ev(SYS_ENT, actor_type="system", acted_for=SYS_ENT), SYS)

    def test_actor_must_match_the_authenticated_principal(self):
        self.denied(sys_ev(), tss.Principal(idmint.mint_entity_id(), "system"))
        self.denied(role_ev(OWNER), self.human(MGR))                      # claims to be the owner
        self.denied(role_ev(OWNER), tss.Principal(OWNER, "agent"))        # wrong actor type

    def test_default_policy_by_role(self):
        allowed = {"owner": ROLE_EVENTS,
                   "manager": ["SenderDeclared", "SenderRemoved", "PreferencesChanged"],
                   "viewer": []}
        who = {"owner": OWNER, "manager": MGR, "viewer": VIEWER}
        for role, ok in allowed.items():
            for name in ROLE_EVENTS:
                e = role_ev(who[role], name, idempotency_key=f"{role}-{name}")
                with self.subTest(role=role, event=name):
                    if name in ok:
                        self.assertEqual(self.run_as(e, self.human(who[role]))["status"], "logged")
                    else:
                        with self.assertRaises(tss.NotAuthorized):
                            self.run_as(e, self.human(who[role]))

    def test_expired_or_missing_representation_is_denied(self):
        self.denied(role_ev(EXPIRED), self.human(EXPIRED))
        self.denied(role_ev(STRANGER), self.human(STRANGER))

    def test_a_person_acting_for_themselves_is_their_own_owner(self):
        r = self.run_as(role_ev(PERSON, "PreferencesChanged", acted_for=PERSON), self.human(PERSON))
        self.assertEqual(self.store.get(r["event_id"])["authorization"]["role"], "owner")

    def test_authorization_reason_is_internal_only(self):
        r = self.run_as(role_ev(MGR), self.human(MGR))
        self.assertIn("authorization", self.store.get(r["event_id"])); self.assertNotIn("authorization", r["event"])

    def test_policy_is_configurable(self):
        policy = {**D["representation"]["roles"], "viewer": ["view-activity", "declare-sender"]}
        svc = tss.TrustedSenderService(D, self.store, self.pub, representations(), policy=policy, clock=lambda: NOW)
        r = svc.process_event(role_ev(VIEWER), principal=self.human(VIEWER))
        self.assertEqual(self.store.get(r["event_id"])["authorization"]["policy"], "custom")
        with self.assertRaises(tss.NotAuthorized):      # the default policy still denies it
            self.run_as(role_ev(VIEWER, idempotency_key="other"), self.human(VIEWER))

    def test_bad_policies_stop_startup(self):
        roles = D["representation"]["roles"]
        for label, policy in {"unknown decision": {**roles, "viewer": ["fly"]},
                              "no self role": {k: v for k, v in roles.items() if k != "owner"}}.items():
            with self.subTest(label), self.assertRaises(ValueError):
                tss.TrustedSenderService(D, self.store, self.pub, policy=policy)

    def test_an_event_without_a_rule_stops_startup(self):
        d = json.loads(json.dumps(D)); del d["eventAuthorization"]["events"]["EmailSent"]
        with self.assertRaises(ValueError):
            tss.TrustedSenderService(d, self.store, self.pub)


class ContractTests(unittest.TestCase):
    def test_every_id_kind_has_a_format_and_minted_ids_match(self):
        kinds = [k for k, v in D["idKinds"].items() if isinstance(v, dict) and "class" in v]
        self.assertFalse([k for k in kinds if k not in tss.FORMATS])
        self.assertRegex(idmint.mint_entity_id(), tss.FORMATS["entity-id"])
        self.assertRegex(idmint.mint_event_id()[0], tss.FORMATS["event-id"])

    def test_missing_format_stops_startup(self):
        d = json.loads(json.dumps(D))
        d["idKinds"]["widget-id"] = {"class": "primary", "visibility": "public"}
        with self.assertRaises(ValueError):
            tss.TrustedSenderService(d, tss.MemoryStore(), tss.ListPublisher())

    def test_schema_has_no_private_ids_and_covers_every_event(self):
        schema = tss.public_schema(D); text = json.dumps(schema)
        self.assertNotIn(tss.FORMATS["entity-id"], text); self.assertNotIn(tss.FORMATS["identifier-id"], text)
        for private in ("actor", "acted_for", "from_identifier", "to_identifier", "identifier", "subject"):
            self.assertFalse(any(private in d["properties"] for d in schema["$defs"].values()), private)
        self.assertEqual(len(schema["oneOf"]), len(D["events"]))

    def test_every_projection_validates_against_the_schema(self):
        try:
            import jsonschema
        except ImportError:
            self.skipTest("jsonschema not installed")
        svc = tss.TrustedSenderService(D, tss.MemoryStore(), tss.ListPublisher(), representations(), clock=lambda: NOW)
        schema = tss.public_schema(D)
        for name in D["events"]:
            e, pr = make(name)
            jsonschema.validate(svc.process_event(e, principal=pr)["event"], schema)
        with self.assertRaises(jsonschema.ValidationError):
            jsonschema.validate({**svc.process_event(*make("EmailSent")[:1], principal=SYS)["event"], "actor": SYS_ENT}, schema)


if __name__ == "__main__":
    unittest.main()
