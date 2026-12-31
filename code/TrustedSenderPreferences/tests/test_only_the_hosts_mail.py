"""A TrustedSender holds every decision for its own Entity. The Host's mail policy and mail are still the Host's alone."""
import unittest

import app
import classify_routes
import support as s


class OnlyTheHosts(unittest.TestCase):
    def setUp(self):
        self.w = s.World(extra_operations=classify_routes.OPERATIONS)
        self.queued = []
        self.w.deps.reclassify = lambda *a: self.queued.append(a)
        self.them = s.idmint.mint_entity_id()

    def refused(self, r, code="not_your_installation", status=403):
        self.assertEqual((r.status, r.body["code"]), (status, code))
        self.assertEqual((self.w.events("MailPolicyChanged"), self.w.specs._specs, self.queued), ([], {}, []))

    def test_no_kind_of_policy_can_be_saved_or_read_for_anybody_else(self):
        self.assertIn("change-mail-policy", self.w.service.held_decisions(s.tss.Principal(self.them, "human"), self.them))      # the role alone would allow it
        for kind, spec in (("addresses", s.ADDRESSES), ("handling", s.HANDLING), ("connection", s.CONNECTION)):
            self.refused(self.w.put(self.them, kind, spec, acted_for=self.them, actor_type="human"))
            self.refused(self.w.call("GET", f"/trusted-sender/policy/{kind}", client=self.them, query={"acted_for": self.them}))

    def test_nobody_else_has_a_message_classified_again(self):
        self.refused(self.w.call("POST", f"/trusted-sender/classify/{s.idmint.mint_event_id()[0]}", client=self.them, scopes="classify:run", body={"acted_for": self.them}))

    def test_whoever_asks_about_the_hosts_learns_only_that_they_may_not(self):
        self.refused(self.w.put(self.them, "handling", s.HANDLING), "forbidden")

    def test_a_deployment_that_does_not_know_its_owner_changes_nothing(self):
        self.w.deps.owner = None
        self.refused(self.w.put(self.w.client("owner"), "handling", s.HANDLING), "owner_unavailable", 503)

    def test_the_api_is_told_who_the_owner_is(self):
        deps = app.build_deps(ddb=None, s3=None, events_table="-", state_table="-", bucket="-", dictionary=s.DICTIONARY, owner=self.w.org)
        self.assertEqual(deps.owner, self.w.org)


if __name__ == "__main__":
    unittest.main()
