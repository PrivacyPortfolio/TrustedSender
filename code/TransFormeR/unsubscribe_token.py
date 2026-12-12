"""Unsubscribe tokens. A token is a random secret; its stored record has its own UUIDv7 (token_id) and says
what it was issued for. Only the token's hash is stored.

Two kinds, one module:
  recipient     issued for an (identifier-id, message-id); can only unsubscribe.
  registration  issued for a registration-id; ends that Registration and every Registration nested under it.

Every token carries expires_at, like a cookie's max-age; the default is one year.
"""
import base64, hashlib, secrets, time, uuid
from datetime import datetime, timedelta, timezone

DEFAULT_TTL = timedelta(days=365)  # one year; pass ttl= to change it for a call


def uuid7() -> str:
    v = (int(time.time() * 1000) << 80) | (7 << 76) | (secrets.randbits(12) << 64) | (2 << 62) | secrets.randbits(62)
    return str(uuid.UUID(int=v))


def token_hash(token: str) -> str:  # same format as the Apps Script
    return "sha256:" + base64.b64encode(hashlib.sha256(token.encode()).digest()).decode()


def _issue(store, fields: dict, now, ttl) -> str:
    """`store` is dict-like keyed by token hash; use a real table in production."""
    now = now or datetime.now(timezone.utc)
    token = secrets.token_urlsafe(32)  # 43 characters, fits the form's pattern
    store[token_hash(token)] = {"token_id": uuid7(), **fields,
                                "created_at": now.isoformat(),
                                "expires_at": (now + ttl).isoformat(),
                                "revoked_at": None}
    return token


def mint(identifier_id: str, message_id: str, store, *, now=None, ttl=DEFAULT_TTL) -> str:
    """Recipient token: one per recipient per message."""
    return _issue(store, {"kind": "recipient", "identifier_id": identifier_id, "message_id": message_id}, now, ttl)


def mint_registration(registration_id: str, store, *, parent_registration_id=None, now=None, ttl=DEFAULT_TTL) -> str:
    """Registration token. parent_registration_id is None for the root, else the Registration it is nested under."""
    return _issue(store, {"kind": "registration", "registration_id": registration_id,
                          "parent_registration_id": parent_registration_id}, now, ttl)


def lookup(hashed: str, store, now=None):
    """Takes the hash (what capture-all stored). Returns (record, reason); reason is
    'ok', 'unknown', 'expired' or 'revoked'. Log the reason, but never show it to the requester."""
    rec = store.get(hashed)
    if rec is None:
        return None, "unknown"
    if rec.get("revoked_at"):
        return None, "revoked"
    exp = rec.get("expires_at")  # records minted before expiry existed have none and do not expire
    if exp and (now or datetime.now(timezone.utc)) >= datetime.fromisoformat(exp):
        return None, "expired"
    return rec, "ok"


def resolve(hashed: str, store, now=None):
    """The record if the token is valid right now, else None."""
    rec, reason = lookup(hashed, store, now)
    return rec if reason == "ok" else None


def revoke(hashed: str, store, now=None) -> list:
    """Revoke a valid token and return the records it revoked, so the caller can log the changes.
    Recipient token: just that token. Registration token: its Registration and every Registration nested
    under it (a nested token revokes itself and its own children, never its parent), root first.
    A scan over `store`; index parent_registration_id in a real table."""
    rec, _ = lookup(hashed, store, now)
    if rec is None:
        return []
    stamp = (now or datetime.now(timezone.utc)).isoformat()
    if rec["kind"] == "recipient":
        targets = [rec]
    else:
        order = [rec["registration_id"]]
        for rid in order:  # breadth first; `order` grows while we walk it
            for r in store.values():
                if r.get("parent_registration_id") == rid and r["registration_id"] not in order:
                    order.append(r["registration_id"])
        targets = [r for rid in order for r in store.values()
                   if r.get("registration_id") == rid and not r["revoked_at"]]
    for r in targets:
        r["revoked_at"] = stamp
    return targets


if __name__ == "__main__":
    import re
    db = {}
    t = mint(uuid7(), uuid7(), db)
    assert re.fullmatch(r"[A-Za-z0-9_-]{16,128}", t) and t not in str(db)
    assert resolve(token_hash(t), db)["token_id"][14] == "7"
    assert resolve(token_hash("x" * 43), db) is None

    # expiry: one year by default, checked on every lookup
    rec = resolve(token_hash(t), db)
    assert datetime.fromisoformat(rec["expires_at"]) - datetime.fromisoformat(rec["created_at"]) == timedelta(days=365)
    soon, later = datetime.now(timezone.utc) + timedelta(days=364), datetime.now(timezone.utc) + timedelta(days=366)
    assert lookup(token_hash(t), db, soon)[1] == "ok" and lookup(token_hash(t), db, later) == (None, "expired")
    assert lookup(token_hash("x" * 43), db)[1] == "unknown"

    # registration tree: reg1 <- reg2 <- reg3, plus an unrelated reg4 under reg1
    tree, tok = {}, {}
    for rid, parent in [("reg1", None), ("reg2", "reg1"), ("reg3", "reg2"), ("reg4", "reg1")]:
        tok[rid] = mint_registration(rid, tree, parent_registration_id=parent)
    assert [r["registration_id"] for r in revoke(token_hash(tok["reg2"]), tree)] == ["reg2", "reg3"]
    assert lookup(token_hash(tok["reg2"]), tree)[1] == "revoked" and lookup(token_hash(tok["reg3"]), tree)[1] == "revoked"
    assert resolve(token_hash(tok["reg1"]), tree) and resolve(token_hash(tok["reg4"]), tree)  # parent and sibling untouched
    assert revoke(token_hash(tok["reg2"]), tree) == []  # already revoked
    assert [r["registration_id"] for r in revoke(token_hash(tok["reg1"]), tree)] == ["reg1", "reg4"]  # reg2 and reg3 were already revoked
    assert all(lookup(token_hash(x), tree)[1] == "revoked" for x in tok.values())

    # recipient revoke touches only that token
    a, b = mint("i1", "m1", db), mint("i1", "m2", db)
    assert len(revoke(token_hash(a), db)) == 1 and resolve(token_hash(b), db)
    print("ok:", "https://privacyportfolio.com/general-unsubscribe-form.html?token=" + t)
