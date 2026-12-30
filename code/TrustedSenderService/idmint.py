"""idmint: primitives for minting primary identifiers. Random only: nothing here is derived from PII.

Names follow data-dictionary idKinds. The modules named there (entity-registry, event-log) call these
primitives; they also own the conditional write (e.g. DynamoDB ConditionExpression=attribute_not_exists(pk))
that makes a mint idempotent and collision-safe.
"""
import os
import threading
import time
import uuid

_LOCK = threading.Lock()
_last = (None, 0)                     # the newest event-id made here: its millisecond, and the whole id as a number
_B32 = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"  # Crockford base32


def _b32(raw: bytes) -> str:
    n, out = int.from_bytes(raw, "big"), []
    for _ in range(26):  # 128 bits -> 26 characters
        out.append(_B32[n & 31])
        n >>= 5
    return "".join(reversed(out))


def mint_entity_id() -> str:
    """entity-id (private): 'ent_' + 128 random bits."""
    return "ent_" + _b32(os.urandom(16))


def mint_event_id(now_ms: int | None = None) -> tuple[str, int]:
    """event-id (public): UUIDv7 per RFC 9562. Returns (id, ms).

    Store ms as recordedAt: the clock is read once, so the ID's embedded time and recordedAt agree by
    construction and any later mismatch is a real signal. Ids made one after the other by one process sort in that order, also inside
    one millisecond: some clocks stand still for 16 of them. Between processes, order inside one millisecond is not guaranteed.
    """
    global _last
    ms = time.time_ns() // 1_000_000 if now_ms is None else now_ms
    b = bytearray(os.urandom(16))
    b[0:6] = ms.to_bytes(6, "big")
    b[6] = (b[6] & 0x0F) | 0x70   # version 7
    b[8] = (b[8] & 0x3F) | 0x80   # RFC variant
    n = int.from_bytes(b, "big")
    with _LOCK:
        if ms == _last[0]:        # RFC 9562, 6.2, method 2: go on from the last one by a random step
            after = _last[1] + 1 + int.from_bytes(os.urandom(4), "big")
            if (after >> 62) == (_last[1] >> 62):                     # else the 62 bits are used up, which is as good as impossible
                n = after
        _last = (ms, n)
    return str(uuid.UUID(int=n)), ms


def event_id_time_ms(event_id: str) -> int:
    u = uuid.UUID(event_id)
    if u.version != 7:
        raise ValueError("not a UUIDv7")
    return int.from_bytes(u.bytes[:6], "big")


def check_event_id(event_id: str, recorded_ms: int, tolerance_ms: int = 0) -> bool:
    """True if the embedded timestamp matches recordedAt. A mismatch flags a bug or tampering; it is not
    proof of forgery, because IDs are server-minted and an ID absent from the log is simply invalid."""
    try:
        return abs(event_id_time_ms(event_id) - recorded_ms) <= tolerance_ms
    except ValueError:
        return False
