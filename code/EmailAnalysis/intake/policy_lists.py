#!/usr/bin/env python3
"""policy_lists.py -- the classifier's lists, read from the owner's current `addresses` policy.

    PolicyLists(heads, specs, entity_id)()  ->  trust_classifier.TrustLists

heads says which version of the policy is current (policy_stores.PolicyHeads) and specs holds its text by hash
(policy_adapter.SpecStore). Both are the stores the Preferences API writes to.

Rules, because a decision is only as good as the lists it used:
  * No policy has been set: the lists are empty. That is a real answer (nothing is allowed, nothing is blocked).
  * A policy is current but its text cannot be read, or does not hash to what the head says: raise. Classifying with
    empty lists because of a read failure would turn every message into 'hold' and hide the fault.
  * 'allow' and 'block' reach the classifier. 'hold' does not: the classifier's default for a sender that is not
    allowed is already hold, and it has no way to hold a sender that an allow entry covers. The count of skipped hold
    entries is logged, so that case is visible.
  * The lists hold keyed hashes, and a message is looked up by the hashes of its sender's address and domains.
  * Plain list values get the reason 'owner list' and are attributed to the owner; detailed entries keep their own.
"""
from __future__ import annotations

import os
import sys
from typing import Callable

HERE = os.path.dirname(os.path.abspath(__file__))
for sub in ("..", os.path.join("..", "..", "TrustedSenderService")):
    sys.path.insert(0, os.path.join(HERE, sub))

import policy_adapter as pa  # noqa: E402
import trust_classifier as tc  # noqa: E402

PLAIN_REASON = "owner list"


class PolicyUnreadable(Exception):
    """The current addresses policy could not be read or did not match its recorded hash."""


def _kind_and_value(value: str) -> tuple[str, str]:
    return ("domain", value[1:]) if value.startswith("@") else ("address", value)


class PolicyLists:
    def __init__(self, heads, specs, entity_id: str, list_value: Callable[[str], str], log: Callable[[dict], None] | None = None):
        """list_value: registry.Registry.list_value, with the key that the API hashed the lists with."""
        self._value = list_value
        self._heads, self._specs, self._entity, self._log = heads, specs, entity_id, log or (lambda line: None)

    def policy(self):
        head = self._heads.get(self._entity, "addresses")
        if not head:
            return None
        text = self._specs.get("addresses", head["sha256"])
        if text is None:
            raise PolicyUnreadable("the current addresses policy is not in the spec store")
        try:
            policy = pa.parse_canonical(text)
        except pa.PolicyError as exc:
            raise PolicyUnreadable(f"the current addresses policy is not valid ({exc})") from None
        if pa.digest(policy) != head["sha256"]:
            raise PolicyUnreadable("the stored addresses policy does not match the hash recorded as current")
        return pa.hashed(policy, self._value)                       # a list from before the hashes is read as one from after

    def _written(self, kind: str, value: str) -> str:
        return self._value("@" + value)[1:] if kind == "domain" else self._value(value)

    def __call__(self) -> tc.TrustLists:
        lists, policy = tc.TrustLists(self._written), self.policy()
        if policy is None:
            return lists
        skipped = 0
        for action, values in (("allow", policy.allow), ("block", policy.block)):
            for value in values:
                kind, v = _kind_and_value(value)
                lists.add_written(action, kind, v, reason=PLAIN_REASON, added_by=self._entity)
        skipped += len(policy.hold)
        for e in policy.entry_dicts():
            if e["action"] == "hold":
                skipped += 1
                continue
            kind, v = _kind_and_value(e["value"])
            lists.add_written(e["action"], kind, v, reason=e["reason"], added_by=e.get("addedBy", self._entity),
                      include_subdomains=e.get("includeSubdomains", False), expires_at=e.get("expiresAt"))
        if skipped:
            self._log({"level": "info", "msg": "hold_entries_not_given_to_the_classifier", "count": skipped})
        return lists
