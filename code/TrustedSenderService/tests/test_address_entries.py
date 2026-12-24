"""Detailed entries in the addresses policy: validated, normalized, and invisible to policies that do not use them."""
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

import policy_adapter as pa  # noqa: E402

PLAIN = pa.AddressPolicy(allow=("pat@clinic.example",), block=("spam@bad.example",))


def entry(**kw):
    base = {"action": "allow", "value": "@partner.example", "reason": "quarterly vendor"}
    base.update(kw)
    return base


class Entries(unittest.TestCase):
    def test_a_policy_without_entries_keeps_its_digest(self):
        self.assertEqual(pa.digest(PLAIN), "b5c5cc7773f251c7c9e497709e8967d8ed214187f8cd0653849ba7c94b3a5ebf")
        self.assertNotIn("entries", pa.canonical_json(PLAIN))

    def test_entries_are_normalized_so_equal_policies_have_equal_digests(self):
        a = pa.AddressPolicy(entries=[entry(expiresAt="2027-06-30T12:00:00-07:00"), entry(value="x@y.example", action="block")])
        b = pa.AddressPolicy(entries=[entry(value="X@Y.example", action="block"), entry(expiresAt="2027-06-30T19:00:00Z")])
        self.assertEqual(pa.digest(a), pa.digest(b))
        self.assertIn('"expiresAt":"2027-06-30T19:00:00Z"', pa.canonical_json(a))

    def test_a_policy_with_entries_round_trips(self):
        p = pa.AddressPolicy(allow=("pat@clinic.example",), entries=[entry(includeSubdomains=True, addedBy="me"), entry(value="b@c.example", action="hold", reason="review")])
        again = pa.parse_canonical(pa.canonical_json(p))
        self.assertEqual((again, pa.digest(again)), (p, pa.digest(p)))
        self.assertEqual(pa.policy_from_spec("addresses", p.to_spec()), p)

    def test_bad_entries_are_refused(self):
        bad = {"not an object": "x", "unknown field": entry(color="red"), "bad action": entry(action="maybe"),
               "bad value": entry(value="not an address"), "subdomains on an address": entry(value="a@b.example", includeSubdomains=True),
               "subdomains not a bool": entry(includeSubdomains="yes"), "no reason": {"action": "allow", "value": "@a.example"},
               "blank reason": entry(reason="  "), "long reason": entry(reason="x" * 121), "control character": entry(reason="a\nb"),
               "bad time": entry(expiresAt="next week"), "addedBy not text": entry(addedBy=5)}
        for name, e in bad.items():
            with self.assertRaises(pa.PolicyError, msg=name):
                pa.AddressPolicy(entries=[e])

    def test_a_value_may_appear_only_once(self):
        with self.assertRaises(pa.PolicyError):
            pa.AddressPolicy(allow=("@partner.example",), entries=[entry()])
        with self.assertRaises(pa.PolicyError):
            pa.AddressPolicy(entries=[entry(), entry(action="block")])

    def test_entries_must_be_a_list_and_not_too_many(self):
        for not_a_list in ("allow", {"action": "allow"}):
            with self.assertRaises(pa.PolicyError):
                pa.AddressPolicy(entries=not_a_list)
        with self.assertRaises(pa.PolicyError):
            pa.AddressPolicy(entries=[entry(value=f"a{n}@x.example") for n in range(pa.MAX_ENTRIES + 1)])

    def test_the_api_path_refuses_what_the_constructor_refuses(self):
        with self.assertRaises(pa.PolicyError):
            pa.policy_from_spec("addresses", {"entries": [entry(action="maybe")]})
        with self.assertRaises(pa.PolicyError):
            pa.policy_from_spec("connection", {"entries": []})

    def test_the_change_summary_counts_and_never_lists_values(self):
        new = pa.AddressPolicy(entries=[entry(), entry(value="secret@x.example", action="block")])
        line = pa.summarize(PLAIN, new)
        self.assertIn("entries +2 -0", line)
        self.assertNotIn("secret", line)
        self.assertIn("allow +0 -1", line)


if __name__ == "__main__":
    unittest.main()
