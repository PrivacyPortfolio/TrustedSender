"""held_decisions() must say what process_event would allow, because the API refuses on it before logging anything."""
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import idmint
import trusted_sender_service as tss

with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "data-dictionary", "dictionary.source.json"), encoding="utf-8") as f:
    D = json.load(f)
NOW = 1_796_000_000_000
ENTITY, WHO = idmint.mint_entity_id(), idmint.mint_entity_id()


class HeldDecisionTests(unittest.TestCase):
    def setUp(self):
        self.reps = tss.MemoryRepresentations()
        self.svc = tss.TrustedSenderService(D, tss.MemoryStore(), None, self.reps, clock=lambda: NOW)

    def held(self, who=WHO, actor_type="human", entity=ENTITY):
        return self.svc.held_decisions(tss.Principal(who, actor_type), entity)

    def test_nothing_without_a_role(self):
        self.assertEqual(self.held(), set())

    def test_a_role_grants_its_decisions_in_its_window(self):
        self.reps.add(WHO, ENTITY, "viewer", NOW - 10, NOW + 10)
        self.assertEqual(self.held(), set(D["representation"]["roles"]["viewer"]))
        self.reps.end(WHO, ENTITY, "viewer", NOW)
        self.assertEqual(self.held(), set())

    def test_acting_for_yourself_holds_the_self_role(self):
        self.assertEqual(self.held(who=ENTITY), set(D["representation"]["roles"][D["representation"]["selfRole"]]))

    def test_the_system_holds_no_decisions(self):
        self.reps.add(WHO, ENTITY, "owner", NOW - 1)
        self.assertEqual(self.held(actor_type="system"), set())

    def test_it_agrees_with_process_event(self):
        """For every role, held_decisions allows an event exactly when process_event does."""
        cases = {"owner": True, "manager": False, "viewer": False}                       # change-mail-policy is the owner's alone
        for role, allowed in cases.items():
            who = idmint.mint_entity_id()
            self.reps.add(who, ENTITY, role, NOW - 1)
            self.assertEqual("change-mail-policy" in self.held(who=who), allowed, role)
            event = {"type": "MailPolicyChanged", "idempotency_key": f"k-{role}", "actor_type": "human", "actor": who,
                     "acted_for": ENTITY, "evidence": {"policyKind": "handling", "toSha256": "a" * 64, "specUri": "u", "summary": "s"}}
            if allowed:
                self.assertEqual(self.svc.process_event(event, principal=tss.Principal(who, "human"))["status"], "logged")
            else:
                with self.assertRaises(tss.NotAuthorized):
                    self.svc.process_event(event, principal=tss.Principal(who, "human"))


if __name__ == "__main__":
    unittest.main()
