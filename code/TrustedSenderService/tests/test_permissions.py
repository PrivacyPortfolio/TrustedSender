"""The same behaviour is checked in memory and on DynamoDB (mocked with moto; skipped without it)."""
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))  # the code under test
import idmint
import permissions as pm
import registry as rg
from trusted_sender_service import Principal

try:
    import boto3
    from moto import mock_aws
except ImportError:  # pragma: no cover
    boto3 = None

AGENT, OTHER, OWNER, PARTNER, STRANGER = (idmint.mint_entity_id() for _ in range(5))
PERSON = Principal(OWNER, "human")


def ask(action="ReleaseMessage", **k):
    return pm.Ask(**{"agent": AGENT, "owner": OWNER, "action": action, "counterparty": PARTNER, **k})


class DefaultTests(unittest.TestCase):
    def test_free_actions_go_ahead_and_the_rest_are_asked_for(self):
        for action in pm.FREE:
            self.assertEqual(pm.Default().decide(ask(action)).decision, "yes")
        for action in ("AllowAddress", "ReleaseMessage", "ProvisionSender", "SponsorAddress", "RequestAddressChange", "ProposeAgreement",
                       "RequestDeletion", "ConfirmAddress", "SomethingNew"):
            self.assertEqual(pm.Default().decide(ask(action)).decision, "ask-owner", action)

    def test_free_actions_are_the_dictionarys(self):
        path = os.path.join(os.path.dirname(os.path.abspath(pm.__file__)), "..", "data-dictionary", "dictionary.source.json")
        with open(path, encoding="utf-8") as f:
            self.assertLessEqual(pm.FREE, set(json.load(f)["actions"]))


class Contract:
    def setUp(self):
        self.now = 1_000_000
        self.p = pm.Permissions(self.make_items(), lambda who, owner: who == owner, lambda: self.now)
        self.wf = self.p.start_workflow(AGENT, OWNER)

    def says(self, **k):
        return self.p.decide(ask(**{"workflow_id": self.wf, **k})).decision

    def test_starting_a_workflow_permits_nothing(self):
        self.assertEqual(self.says(), "ask-owner")
        self.assertEqual(self.says(action="QuarantineMessage"), "yes")
        for action in ("BlockAddress", "AllowAddress"):
            self.assertEqual(self.says(action=action), "ask-owner")

    def test_once_means_once(self):
        grant = self.p.grant(PERSON, self.wf, "ReleaseMessage", PARTNER)
        self.assertEqual(self.p.decide(ask(workflow_id=self.wf)), pm.Answer("yes", "granted", grant))
        self.assertEqual(self.says(), "ask-owner")

    def test_do_not_ask_again_up_to_a_limit(self):
        self.p.grant(PERSON, self.wf, "ReleaseMessage", PARTNER, max_uses=3)
        self.assertEqual([self.says() for _ in range(4)], ["yes"] * 3 + ["ask-owner"])

    def test_a_grant_covers_nothing_else(self):
        self.p.grant(PERSON, self.wf, "ReleaseMessage", PARTNER, max_uses=9)
        elsewhere = self.p.start_workflow(AGENT, OWNER)
        for why, k in {"action": {"action": "AllowAddress"}, "partner": {"counterparty": STRANGER}, "no partner": {"counterparty": None},
                       "agent": {"agent": OTHER}, "owner": {"owner": STRANGER}, "workflow": {"workflow_id": elsewhere},
                       "no workflow": {"workflow_id": None}, "made-up workflow": {"workflow_id": "mine"}}.items():
            self.assertEqual(self.says(**k), "ask-owner", why)
        self.assertEqual(self.says(), "yes")

    def test_a_grant_without_a_partner_does_not_cover_every_partner(self):
        self.p.grant(PERSON, self.wf, "ReleaseMessage")
        self.assertEqual(self.says(), "ask-owner")
        self.assertEqual(self.says(counterparty=None), "yes")

    def test_it_ends_with_the_workflow_or_the_time_limit_or_when_revoked(self):
        grant = self.p.grant(PERSON, self.wf, "ReleaseMessage", PARTNER, max_uses=9)
        self.assertEqual(self.says(), "yes")
        self.p.revoke(self.wf, grant)
        self.assertEqual(self.says(), "ask-owner")
        self.p.grant(PERSON, self.wf, "ReleaseMessage", PARTNER, max_uses=9)
        self.now += pm.MAX_WORKFLOW_MS - 1
        self.assertEqual(self.says(), "yes")
        self.now += 1
        self.assertEqual(self.says(), "ask-owner")
        self.wf = self.p.start_workflow(AGENT, OWNER)
        self.p.grant(PERSON, self.wf, "ReleaseMessage", PARTNER, max_uses=9)
        self.p.end_workflow(self.wf)
        self.assertEqual(self.says(), "ask-owner")
        with self.assertRaises(pm.NotAllowed):
            self.p.grant(PERSON, self.wf, "ReleaseMessage", PARTNER)

    def test_only_a_person_with_the_owners_authority_grants(self):
        for who in (Principal(AGENT, "agent"), Principal(OWNER, "agent"), Principal(OWNER, "system"), Principal(STRANGER, "human")):
            with self.assertRaises(pm.NotAllowed):
                self.p.grant(who, self.wf, "ReleaseMessage", PARTNER)
        own = self.p.start_workflow(OWNER, OWNER)
        with self.assertRaises(pm.NotAllowed):
            self.p.grant(PERSON, own, "ReleaseMessage", PARTNER)       # nobody approves their own workflow
        for uses in (0, 1001, True, "5"):
            with self.assertRaises(ValueError):
                self.p.grant(PERSON, self.wf, "ReleaseMessage", PARTNER, max_uses=uses)


class InMemory(Contract, unittest.TestCase):
    def make_items(self):
        return rg.MemoryItems()

    def test_two_callers_cannot_both_take_the_last_use(self):
        self.p.grant(PERSON, self.wf, "ReleaseMessage", PARTNER)
        items, real, raced = self.p.items, self.p.items.put, []

        def put(*rows, new=False):
            items.put = real
            raced.append(self.says())                                 # another caller gets in between
            return real(*rows, new=new)
        items.put = put
        self.assertEqual((self.says(), raced), ("ask-owner", ["yes"]))


@unittest.skipIf(boto3 is None, "needs boto3 and moto")
class OnDynamoDB(Contract, unittest.TestCase):
    def make_items(self):
        aws = mock_aws()
        aws.start()
        self.addCleanup(aws.stop)
        client = boto3.client("dynamodb", region_name="us-east-1")
        rg.DynamoItems.create_table(client, "permissions")
        return rg.DynamoItems(client, "permissions")


class ConnectedTests(unittest.TestCase):
    def reply(self, **k):
        return pm.Connected(lambda q: {"ask_id": q["ask_id"], "reason": "ok", **k})

    def test_its_answer_is_final_either_way(self):
        self.assertEqual(self.reply(decision="yes").decide(ask()), pm.Answer("yes", "connected:ok"))
        self.assertEqual(self.reply(decision="no").decide(ask("BlockAddress")).decision, "no")
        self.assertEqual(self.reply(decision="ask-owner").decide(ask("BlockAddress")).decision, "ask-owner")

    def test_it_is_told_the_facts_and_nothing_more(self):
        seen = {}
        pm.Connected(lambda q: seen.update(q) or {}).decide(ask(workflow_id="w"))
        self.assertEqual(set(seen), {"ask_id", "agent", "owner", "action", "counterparty", "workflow_id"})

    def test_an_outage_or_a_bad_answer_gives_the_agent_no_more_and_the_owner_no_less(self):
        def down(q):
            raise TimeoutError
        bad = [pm.Connected(down), pm.Connected(lambda q: None), pm.Connected(lambda q: {"decision": "yes"}),
               self.reply(decision="yes", ask_id="another"), self.reply(decision="YES"), self.reply(decision=True)]
        for c in bad:
            with self.assertLogs("permissions", "WARNING"):
                self.assertEqual(c.decide(ask()).decision, "ask-owner")
            with self.assertLogs("permissions", "WARNING"):
                self.assertEqual(c.decide(ask("QuarantineMessage")).decision, "yes")


if __name__ == "__main__":
    unittest.main()
