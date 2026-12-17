"""TOTP (RFC 6238): HMAC-SHA1, 30-second steps, 6 digits, the profile authenticator apps speak. Standard library only.

A code works once: verify() refuses any time step at or before the last one accepted for that secret."""
import base64
import hashlib
import hmac
import secrets
import struct
import urllib.parse

STEP_SECONDS = 30
DIGITS = 6
WINDOW = 1  # accept the previous, current and next step: one step of clock drift either way


def new_secret() -> bytes:
    return secrets.token_bytes(20)  # 160 bits, the RFC 4226 recommended length


def to_base32(secret: bytes) -> str:
    return base64.b32encode(secret).decode().rstrip("=")


def hotp(secret: bytes, counter: int, digits: int = DIGITS) -> str:
    mac = hmac.new(secret, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = mac[-1] & 0x0F
    number = (struct.unpack(">I", mac[offset:offset + 4])[0] & 0x7FFFFFFF) % (10 ** digits)
    return str(number).zfill(digits)


def step_at(now_s: float) -> int:
    return int(now_s // STEP_SECONDS)


def verify(secret: bytes, code: str, now_s: float, last_step: int = -1) -> int | None:
    """Return the matching time step, or None. Does the same work whether or not a step matches."""
    code = "".join(str(code).split())
    if len(code) != DIGITS or not code.isdigit():
        return None
    current, matched = step_at(now_s), None
    for step in range(current - WINDOW, current + WINDOW + 1):
        if hmac.compare_digest(hotp(secret, step), code) and step > last_step:
            matched = step
    return matched


def otpauth_uri(secret: bytes, account: str, issuer: str) -> str:
    label = urllib.parse.quote(f"{issuer}:{account}", safe="")
    query = urllib.parse.urlencode({"secret": to_base32(secret), "issuer": issuer, "algorithm": "SHA1",
                                    "digits": DIGITS, "period": STEP_SECONDS})
    return f"otpauth://totp/{label}?{query}"
