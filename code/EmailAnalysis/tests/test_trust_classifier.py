#!/usr/bin/env python3
"""
Offline tests for trust_classifier.py. Needs: pip install dkimpy dnspython cryptography.
Run:  python test_trust_classifier.py      (or: pytest test_trust_classifier.py)

Messages are really DKIM-signed with a throwaway key and verified against a fake DNS function,
so no network is used.
"""
import os
import sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))  # the code under test
import base64
import tempfile
from datetime import datetime, timedelta, timezone

import dkim
from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric import rsa

import trust_classifier as tc

_KEYS = {}


def _key():
    if "k" not in _KEYS:
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        priv = key.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.TraditionalOpenSSL, ser.NoEncryption())
        der = key.public_key().public_bytes(ser.Encoding.DER, ser.PublicFormat.SubjectPublicKeyInfo)
        _KEYS["k"] = (priv, base64.b64encode(der).decode())
    return _KEYS["k"]


def dns(name, timeout=5):
    """Every selector under any domain resolves to our throwaway public key."""
    return ("v=DKIM1; k=rsa; p=" + _key()[1]).encode()


def msg(frm, body="hello", subject="Records"):
    return (f"From: {frm}\r\nTo: person@host.example\r\nSubject: {subject}\r\n"
            f"Date: Mon, 23 Nov 2026 09:15:00 -0800\r\nMessage-ID: <t1@x>\r\n\r\n{body}\r\n").encode()


def signed(frm, signing_domain, **kw):
    raw = msg(frm, **kw)
    sig = dkim.sign(raw, b"sel", signing_domain.encode(), _key()[0], include_headers=[b"from", b"to", b"subject"])
    return sig + raw


def lists(*specs):
    ls = tc.TrustLists()
    for spec in specs:
        ls.add(*spec[:3], reason="test", added_by="tester", **(spec[3] if len(spec) > 3 else {}))
    return ls


def decide(raw, ls):
    return tc.classify(raw, ls, own_domains=["host.example"], dnsfunc=dns)


def test_rows_are_what_the_hash_covers():
    import hashlib
    import json
    ls = lists(("allow", "address", "a@example.org"), ("block", "domain", "bad.test", {"include_subdomains": True}))
    expected = hashlib.sha256(json.dumps(ls.rows(), separators=(",", ":"), ensure_ascii=True).encode()).hexdigest()
    assert ls.sha256() == expected and len(ls.rows()) == 2, ls.rows()


def test_sender_address_follows_the_rule_classify_applies():
    assert tc.sender_address(msg("A <A@Example.org>")) == "a@example.org"
    assert tc.sender_address(b"From: a@example.org\r\nFrom: b@example.org\r\n\r\nx\r\n") is None
    assert tc.sender_address(b"Subject: no sender\r\n\r\nx\r\n") is None
    assert tc.sender_address(msg("a@example.org, b@example.org")) is None


def test_allowed_and_signed():
    d = decide(signed("A <a@example.org>", "example.org"), lists(("allow", "address", "a@example.org")))
    assert d.action == tc.ALLOW and d.reason_code == "allowed", d


def test_allowed_but_unsigned_is_held():
    d = decide(msg("a@example.org"), lists(("allow", "address", "a@example.org")))
    assert d.action == tc.HOLD and d.reason_code == "allowed-sender-unauthenticated", d


def test_unknown_sender_is_held_with_approved_reason():
    d = decide(signed("z@unknown.test", "unknown.test"), lists())
    assert d.action == tc.HOLD and d.reason == "sender not on allow list", d
    assert d.dkim_summary.startswith("pass"), d.dkim_summary


def test_block_needs_no_authentication():
    d = decide(msg("x@spam.example"), lists(("block", "domain", "spam.example")))
    assert d.action == tc.BLOCK, d


def test_own_domain_unsigned_is_held():
    d = decide(msg("person@host.example"), lists())
    assert d.action == tc.HOLD and d.reason_code == "own-domain-unauthenticated", d


def test_own_domain_signed_is_allowed():
    d = decide(signed("quarantine@host.example", "host.example"), lists())
    assert d.action == tc.ALLOW and d.reason_code == "own-domain-authenticated", d


def test_address_allow_overrides_domain_block():
    ls = lists(("block", "domain", "example.org"), ("allow", "address", "ok@example.org"))
    assert decide(signed("ok@example.org", "example.org"), ls).action == tc.ALLOW
    assert decide(msg("bad@example.org"), ls).action == tc.BLOCK


def test_subdomain_matching_is_opt_in():
    raw = signed("x@mail.example.org", "example.org")
    assert decide(raw, lists(("allow", "domain", "example.org"))).action == tc.HOLD
    assert decide(raw, lists(("allow", "domain", "example.org", {"include_subdomains": True}))).action == tc.ALLOW


def test_tampered_body_fails_dkim():
    raw = signed("a@example.org", "example.org").replace(b"hello", b"HELLO")
    d = decide(raw, lists(("allow", "address", "a@example.org")))
    assert d.action == tc.HOLD and d.dkim_summary.startswith("fail"), d


def test_signature_not_aligned_with_from():
    d = decide(signed("a@example.org", "attacker.test"), lists(("allow", "address", "a@example.org")))
    assert d.action == tc.HOLD and "not aligned" in d.dkim_summary, d.dkim_summary


def test_block_beats_allow_at_same_level():
    ls = lists(("allow", "address", "a@example.org"), ("block", "address", "a@example.org"))
    assert decide(signed("a@example.org", "example.org"), ls).action == tc.BLOCK


def test_expired_entry_ignored():
    past = (datetime.now(timezone.utc) - timedelta(days=1)).isoformat()
    ls = lists(("allow", "address", "a@example.org", {"expires_at": past}))
    assert decide(signed("a@example.org", "example.org"), ls).reason_code == "not-on-allow-list"


def test_malformed_and_multiple_from_held():
    assert decide(b"Subject: x\r\n\r\nno from\r\n", lists()).reason_code == "no-usable-from"
    assert decide(msg("a@example.org, b@example.org"), lists()).reason_code == "no-usable-from"


def test_lists_hash_changes_with_content():
    ls = lists(("allow", "address", "a@example.org"))
    before = ls.sha256()
    ls.add("block", "domain", "spam.example", reason="t", added_by="t")
    assert ls.sha256() != before


def test_validation_rejects_bad_values():
    for kind, val in (("address", "not-an-address"), ("domain", "bad domain"), ("domain", "x")):
        try:
            tc.normalize(kind, val)
        except ValueError:
            continue
        raise AssertionError(f"accepted {kind} {val!r}")


if __name__ == "__main__":
    tests = [(n, f) for n, f in sorted(globals().items()) if n.startswith("test_")]
    failed = 0
    for name, fn in tests:
        try:
            fn()
            print("PASS", name)
        except Exception as exc:
            failed += 1
            print("FAIL", name, "->", repr(exc)[:300])
    raise SystemExit(1 if failed else 0)
