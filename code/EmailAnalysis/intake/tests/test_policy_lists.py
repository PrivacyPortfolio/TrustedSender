"""policy_lists.py: the classifier's lists, read from the owner's current addresses policy."""
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

try:
    import policy_lists as pl           # first: it puts the other code folders on the path
    import policy_adapter as pa
    import policy_stores as ps
    import registry as rg
    import trust_classifier as tc
except ImportError:  # pragma: no cover
    tc = None

OWNER, OTHER = "owner-entity", "other-entity"


@unittest.skipIf(tc is None, "the classifier's dependencies are not available")
class Lists(unittest.TestCase):
    def setUp(self):
        self.heads, self.specs, self.lines = ps.MemoryPolicyHeads(), pa.MemorySpecStore(), []
        self.n, self.key = 0, rg.Registry(rg.MemoryItems(), b"k" * 32)

    def name(self, value):
        """How the lists write it, without the @ of a domain: the entry says which kind it is."""
        return self.key.list_value(value).lstrip("@")

    def current(self, policy, entity=OWNER):
        self.n += 1
        sha = self.specs.put(policy)
        self.heads.advance(entity, "addresses", f"e{self.n:04d}", sha)
        return sha

    def lists(self):
        return pl.PolicyLists(self.heads, self.specs, OWNER, self.key.list_value, log=self.lines.append)()

    def test_no_policy_means_empty_lists(self):
        self.assertEqual(self.lists().entries(), [])

    def test_plain_lists_become_entries_attributed_to_the_owner(self):
        self.current(pa.AddressPolicy(allow=("pat@clinic.example", "@partner.example"), block=("spam@bad.example",)))
        got = {(e.action, e.kind, e.value): e for e in self.lists().entries()}
        self.assertEqual(set(got), {("allow", "address", self.name("pat@clinic.example")), ("allow", "domain", self.name("@partner.example")),
                                    ("block", "address", self.name("spam@bad.example"))})
        e = got[("allow", "domain", self.name("@partner.example"))]
        self.assertEqual((e.reason, e.added_by, e.include_subdomains, e.expires_at), ("owner list", OWNER, False, None))

    def test_detailed_entries_keep_their_details(self):
        self.current(pa.AddressPolicy(entries=[
            {"action": "allow", "value": "@vendor.example", "includeSubdomains": True, "expiresAt": "2027-06-30T19:00:00Z",
             "reason": "quarterly vendor", "addedBy": "assistant"},
            {"action": "block", "value": "x@y.example", "reason": "harassment"}]))
        got = {e.value: e for e in self.lists().entries()}
        v, x = got[self.name("@vendor.example")], got[self.name("x@y.example")]
        self.assertEqual((v.include_subdomains, v.expires_at, v.reason, v.added_by), (True, "2027-06-30T19:00:00Z", "quarterly vendor", "assistant"))
        self.assertEqual((x.added_by, x.reason), (OWNER, "harassment"))

    def test_hashed_and_older_lists_find_the_same_mail_and_show_no_address(self):
        plain = pa.AddressPolicy(allow=("pat@clinic.example", "@partner.example"), block=("spam@bad.example",), entries=[
            {"action": "block", "value": "@vendor.example", "includeSubdomains": True, "reason": "r"}])
        for policy in (plain, pa.hashed(plain, self.key.list_value)):
            self.current(policy)
            lists = self.lists()
            found = {a: [e.action for e in lists.matching(a, a.rpartition("@")[2])] for a in
                     ("pat@clinic.example", "other@clinic.example", "x@partner.example", "x@sub.partner.example", "spam@bad.example", "x@a.b.vendor.example",
                      "x@vendor.example", "x@notvendor.example")}
            self.assertEqual([len(v) for v in found.values()], [1, 0, 1, 0, 1, 1, 1, 0])
            self.assertNotIn("example", str(lists.rows()))

    def test_hold_entries_are_skipped_and_counted(self):
        self.current(pa.AddressPolicy(hold=("a@b.example",), entries=[{"action": "hold", "value": "c@d.example", "reason": "review"}]))
        self.assertEqual(self.lists().entries(), [])
        self.assertEqual(self.lines, [{"level": "info", "msg": "hold_entries_not_given_to_the_classifier", "count": 2}])

    def test_the_rules_hash_follows_the_policy(self):
        self.current(pa.AddressPolicy(allow=("a@b.example",)))
        first = self.lists().sha256()
        self.assertEqual(first, self.lists().sha256())
        self.current(pa.AddressPolicy(allow=("a@b.example", "c@d.example")))
        self.assertNotEqual(first, self.lists().sha256())

    def test_another_owners_policy_is_not_used(self):
        self.current(pa.AddressPolicy(allow=("a@b.example",)), entity=OTHER)
        self.assertEqual(self.lists().entries(), [])

    def test_an_unreadable_current_policy_stops_the_step_instead_of_emptying_the_lists(self):
        sha = self.current(pa.AddressPolicy(allow=("a@b.example",)))
        del self.specs._specs[("addresses", sha)]                                   # the text is gone
        with self.assertRaises(pl.PolicyUnreadable):
            self.lists()

    def test_a_stored_policy_that_does_not_match_its_hash_is_refused(self):
        sha = self.current(pa.AddressPolicy(allow=("a@b.example",)))
        self.specs._specs[("addresses", sha)] = pa.canonical_json(pa.AddressPolicy(allow=("evil@x.example",)))
        with self.assertRaises(pl.PolicyUnreadable):
            self.lists()

    def test_a_stored_policy_that_is_not_valid_is_refused(self):
        sha = self.current(pa.AddressPolicy(allow=("a@b.example",)))
        self.specs._specs[("addresses", sha)] = "not json"
        with self.assertRaises(pl.PolicyUnreadable):
            self.lists()


if __name__ == "__main__":
    unittest.main()
