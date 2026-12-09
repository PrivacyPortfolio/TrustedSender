"""Unsubscribe tokens. A token is a random secret; its stored record has its own UUIDv7 and says
which (identifier-id, message-id) it was issued for. Only the token's hash is stored."""
import base64, hashlib, secrets, time, uuid
from datetime import datetime, timezone


def uuid7() -> str:
    v = (int(time.time() * 1000) << 80) | (7 << 76) | (secrets.randbits(12) << 64) | (2 << 62) | secrets.randbits(62)
    return str(uuid.UUID(int=v))


def token_hash(token: str) -> str:  # same format as the Apps Script
    return "sha256:" + base64.b64encode(hashlib.sha256(token.encode()).digest()).decode()


def mint(identifier_id: str, message_id: str, store) -> str:
    """One per recipient per message. `store` is dict-like; use a real table in production."""
    token = secrets.token_urlsafe(32)  # 43 characters, fits the form's pattern
    store[token_hash(token)] = {"token_id": uuid7(), "identifier_id": identifier_id,
                                "message_id": message_id,
                                "created_at": datetime.now(timezone.utc).isoformat()}
    return token


def resolve(hashed: str, store):
    """Takes the hash (what capture-all stored). Returns the record, or None."""
    return store.get(hashed)


if __name__ == "__main__":
    import re
    db = {}
    t = mint(uuid7(), uuid7(), db)
    assert re.fullmatch(r"[A-Za-z0-9_-]{16,128}", t) and t not in str(db)
    assert resolve(token_hash(t), db)["token_id"][14] == "7"
    assert resolve(token_hash("x" * 43), db) is None
    print("ok:", "https://privacyportfolio.com/general-unsubscribe-form.html?token=" + t)
