"""What the linter does not check in the request, preference and address vocabulary, and who may log what."""
import json
import os
import subprocess
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.join(HERE, "..", "..", "TrustedSenderService"), os.path.join(HERE, "..")]
import dictpatch  # noqa: E402
import idmint  # noqa: E402
import trusted_sender_service as tss  # noqa: E402

with open(os.path.join(HERE, "..", "dictionary.source.json"), encoding="utf-8") as f:
    D = json.load(f)


class Requests(unittest.TestCase):
    def test_every_status_leads_only_to_known_ones_and_is_reachable(self):
        statuses = D["requests"]["statuses"]
        reached, todo = set(), ["open"]
        while todo:
            name = todo.pop()
            if name not in reached:
                reached.add(name)
                todo += statuses[name]["next"]                     # a KeyError here is an unknown status
        self.assertEqual(reached, set(statuses))

    def test_every_request_can_end(self):
        statuses = D["requests"]["statuses"]
        ends = {n for n, s in statuses.items() if not s["next"]}
        self.assertEqual(ends, {"refused", "done", "withdrawn", "expired"})
        for name in set(statuses) - ends:
            self.assertTrue(ends & set(statuses[name]["next"]), name)

    def test_delete_is_only_a_placeholder(self):
        self.assertTrue(D["actions"]["RequestDeletion"]["description"].startswith("PLACEHOLDER"))

    def test_the_actions_are_the_only_list_of_what_can_be_asked(self):
        for name, action in D["requests"]["kinds"].items():
            self.assertIn(action, D["actions"], name)
        for name, a in D["actions"].items():
            self.assertEqual((a["api"]["path"], a["api"]["discriminator"]), ("/trusted-sender/action", {"action": name}))


class Preferences(unittest.TestCase):
    def test_each_has_a_meaning_values_and_a_state_before_it_is_set(self):
        for name, p in D["registration"]["preferences"].items():
            if not name.startswith("$"):
                self.assertEqual(set(p), {"meaning", "values", "untilSet"}, name)
                if isinstance(p["values"], list):
                    self.assertIn(p["untilSet"], [*p["values"], "not set"], name)

    def test_what_exposes_content_is_off_until_chosen(self):
        p = D["registration"]["preferences"]
        self.assertEqual([p[n]["untilSet"] for n in ("agents-read-body", "phi-to-baa-holders", "event-feed")], ["no", "no", "none"])


class SignInCodes(unittest.TestCase):
    def test_the_three_rules_are_there_and_doubt_goes_to_the_owner(self):
        rules = [p for p in D["principles"] if p.startswith("SIGN-IN CODES FOR AGENTS: this replaces the SIGN-IN CODES rule above")]
        self.assertEqual(len(rules), 1)
        for part in ("(1) Expected", "agent's own accounts only", "(2) Unexpected: no agent may read it", "(3) Always the owner's: password resets",
                     "What cannot be matched with certainty is unexpected"):
            self.assertIn(part, rules[0])


class Glossary(unittest.TestCase):
    def test_names_in_data_and_references_exist(self):
        g = D["glossary"]
        used = {*D["requests"]["waitingOn"], *D["representation"]["roles"], "system"}
        for name, actor in g["actors"].items():
            self.assertTrue(actor["meaning"].endswith("."), name)
            self.assertIn(actor.get("inData", "system"), used, name)
        for part in ("sides", "accessRoles"):
            node = D
            for step in g[part]["see"].split("."):
                node = node[step]
            self.assertTrue(node)

    def test_the_word_that_goes_wrong_most_has_its_two_nouns(self):
        self.assertEqual(set(D["glossary"]["names"]), {"TrustedSender", *(f"TrustedSender {n}" for n in ("System", "Program"))})


class NoCampaigns(unittest.TestCase):
    """How one Host reaches out is that Host's business: no form offers it and no vocabulary names it."""

    def test_the_dictionary_has_none_outside_its_history(self):
        self.assertNotIn("campaign", json.dumps({k: v for k, v in D.items() if k != "changelog"}).lower())

    def test_no_form_page_template_or_manifest_has_any(self):
        root = os.path.join(HERE, "..", "..", "..")
        # what is in the repository or could be added to it; a folder that .gitignore leaves out is nobody else's business
        names = subprocess.run(["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard", "--",
                                "artifacts", "code/data-dictionary/manifests"], cwd=root, capture_output=True, check=True).stdout
        names = [n for n in names.decode("utf-8").split("\0") if n.endswith((".json", ".html", ".md", ".js", ".txt"))]
        self.assertGreater(len(names), 20)
        found = []
        for name in names:
            path = os.path.join(root, name)
            if os.path.exists(path):                               # deleted, but not committed yet
                with open(path, encoding="utf-8") as f:
                    if "campaign" in f.read().lower():
                        found.append(name)
        self.assertEqual(found, [])


class Trimmed(unittest.TestCase):
    def test_a_list_that_is_not_a_placeholder_makes_no_key(self):
        """Preferences reads the channels from here, and no page may print them."""
        with open(os.path.join(HERE, "..", "generated-keys.json"), encoding="utf-8") as f:
            keys = json.load(f)["keys"]
        self.assertIn("email", D["placeholderEntities"]["Party"]["attributes"]["channel_preferences"]["values"])
        self.assertEqual([k for k in keys if k.endswith("channel_preferences")], [])

    def test_an_event_that_says_who_may_log_it_exists_and_the_other_way_round(self):
        self.assertEqual(set(D["eventAuthorization"]["events"]), set(D["events"]))


class EventActions(unittest.TestCase):
    ROWS = [(event, row) for event, rows in D["eventActions"].items() if not event.startswith("$") for row in rows]

    def test_every_row_names_what_exists_and_an_action_that_can_say_which_event(self):
        self.assertTrue(self.ROWS)
        for event, row in self.ROWS:
            self.assertIn(event, D["events"])
            self.assertIn("event_id", D["actions"][row["action"]]["params"], row)
            self.assertLessEqual(set(row.get("when", {})), set(D["actions"][row["action"]]["params"]), row)

    def test_every_row_says_which_preference_governs_it_or_that_none_does(self):
        for event, row in self.ROWS:
            self.assertIn("preference", row, event)
            if row["preference"] is not None:
                self.assertIn(row["preference"], D["registration"]["preferences"])


class TakingOut(unittest.TestCase):
    def test_a_path_is_removed_and_reported_as_a_removal(self):
        d = {"a": {"b": 1, "c": 2}, "top": {}}
        changes = dictpatch.merge(d, {"$comment": "x", "$remove": ["a.b", "top"], "a.c": 3})
        self.assertEqual(d, {"a": {"c": 3}})
        self.assertEqual(len([c for c in changes if "REMOVES" in c]), 2)      # what makes --major necessary

    def test_what_is_not_there_cannot_be_removed(self):
        for path in ("nope", "a.nope", "nope.b", "a.b.c"):
            with self.assertRaises(SystemExit, msg=path):
                dictpatch.merge({"a": {"b": 1}}, {"$remove": [path]})


class WhoMayLog(unittest.TestCase):
    def setUp(self):
        self.reps = tss.MemoryRepresentations()
        self.svc = tss.TrustedSenderService(D, tss.MemoryStore(), None, self.reps)
        self.owner, self.who, self.system = (idmint.mint_entity_id() for _ in range(3))

    def log(self, name, actor, kind):
        return self.svc.process_event({"type": name, "idempotency_key": name + kind, "actor_type": kind, "actor": actor,
                                       "acted_for": self.owner, "evidence": {}}, principal=tss.Principal(actor, kind))["status"]

    def test_only_the_owner_of_the_mail_releases_it(self):
        self.assertEqual(self.log("MessageReleased", self.owner, "human"), "logged")
        for role in ("recipient", "viewer", "manager"):
            self.reps.add(self.who, self.owner, role, 0)
        with self.assertRaises(tss.NotAuthorized):
            self.log("MessageReleased", self.who, "human")
        with self.assertRaises(tss.NotAuthorized):
            self.log("MessageReleased", self.system, "system")

    def test_a_recipient_sees_their_own_mail_and_not_the_maintainers_activity(self):
        self.reps.add(self.who, self.owner, "recipient", 0)
        self.assertEqual(self.svc.held_decisions(tss.Principal(self.who, "human"), self.owner), {"view-own-mail"})

    def test_the_platform_alone_logs_the_other_new_events(self):
        for name in ("RequestRecorded", "RequestStatusChanged", "MessageDelivered", "MessageUndecided", "RecordAccessed",
                     "SuppressionChanged", "ClientChanged", "SendWithheld"):
            self.assertEqual(self.log(name, self.system, "system"), "logged")
            with self.assertRaises(tss.NotAuthorized):
                self.log(name, self.owner, "human")

    def test_none_of_the_new_evidence_leaves_the_system(self):
        for name, spec in D["events"].items():
            if name in ("RequestRecorded", "RequestStatusChanged", "MessageReleased", "MessageDelivered", "MessageUndecided",
                        "SuppressionChanged", "SendWithheld"):
                self.assertNotIn("publicEvidence", spec, name)

    def test_who_read_and_who_can_sign_in_is_shown_without_naming_anybody(self):
        for name, private in (("RecordAccessed", {"recordEventId", "purpose"}), ("ClientChanged", {"clientId", "keyId"}), ("RepresentativeChanged", set())):
            spec = D["events"][name]
            self.assertEqual(set(spec["evidence"]) - set(spec["publicEvidence"]), private, name)


if __name__ == "__main__":
    unittest.main()
