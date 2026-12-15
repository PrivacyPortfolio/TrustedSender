"""Onboarding an OAuth client: two factors, then a key, then least privilege.

The caller must already have proved control of the contact address (confirm_handler). Then:
  1. start()        mints the client's Entity ID and a TOTP secret, shown once.
  2. confirm_mfa()  the person types a code from their authenticator app. This is the second factor.
  3. register_key() uploads a PUBLIC key (ES256 or EdDSA) together with a fresh TOTP code. The client becomes
                    active and is granted only DEFAULT_ROLE ('viewer') for the Entity it acts for.
Adding or revoking a key also needs a fresh code. A code works once, so register_key cannot reuse the code that
confirm_mfa just consumed: the person waits for the next one (at most 30 seconds).

Every API call afterwards is signed with the private key alone, because a program cannot answer a prompt. The second
factor guards what an attacker could do with a stolen key: they cannot add their own, or remove yours.
Five wrong codes lock the client for 15 minutes.

Not here: lost phone or lost key recovery (an operator decision, see docs/unsubscribe-token-options.md 'To decide'),
widening a client's scopes, and raising its role (RepresentativeChanged under 'manage-representatives')."""
import base64
import hashlib
import json
import time
from typing import Callable, Protocol

from cryptography.fernet import Fernet, InvalidToken
from jwt import PyJWK

import idmint
import totp
from oauth_clients import CLIENT_ACTOR_TYPES, DEFAULT_ROLE, Client, ClientStore

ALLOWED_ALGS = ("ES256", "EdDSA")
MAX_ACTIVE_KEYS = 3
MAX_MFA_FAILURES = 5
LOCK_MS = 15 * 60 * 1000
_PRIVATE_JWK_MEMBERS = {"d", "p", "q", "dp", "dq", "qi", "k", "oth"}


class OnboardingError(Exception):
    """code: mfa_failed | locked | bad_state | bad_key | not_found. Messages are generic on purpose."""

    def __init__(self, code: str, message: str = ""):
        super().__init__(message or code)
        self.code = code


class Sealer(Protocol):
    def seal(self, plaintext: bytes, context: str) -> str: ...
    def unseal(self, token: str, context: str) -> bytes: ...


class FernetSealer:
    """Local sealer for tests and development. Production uses KmsSealer."""

    def __init__(self, key: bytes | None = None):
        self._f = Fernet(key or Fernet.generate_key())

    def seal(self, plaintext, context):
        return self._f.encrypt(context.encode() + b"\x00" + plaintext).decode()

    def unseal(self, token, context):
        try:
            data = self._f.decrypt(token.encode())
        except InvalidToken as exc:
            raise OnboardingError("bad_state") from exc
        head, _, body = data.partition(b"\x00")
        if head != context.encode():
            raise OnboardingError("bad_state")
        return body


class KmsSealer:
    """Seals with a symmetric KMS key. The context is bound as the KMS encryption context. Not run against AWS yet."""

    def __init__(self, kms, key_id: str):
        self._kms, self._key = kms, key_id

    def seal(self, plaintext, context):
        blob = self._kms.encrypt(KeyId=self._key, Plaintext=plaintext, EncryptionContext={"client": context})
        return base64.b64encode(blob["CiphertextBlob"]).decode()

    def unseal(self, token, context):
        out = self._kms.decrypt(CiphertextBlob=base64.b64decode(token), KeyId=self._key,
                                EncryptionContext={"client": context})
        return out["Plaintext"]


class RepresentationWriter(Protocol):
    def add(self, representative: str, entity: str, role: str, valid_from_ms: int, valid_to_ms: int | None = None): ...


def _b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def _b64u_len(s: str) -> int:
    return len(base64.urlsafe_b64decode(s + "=" * (-len(s) % 4)))


def thumbprint(jwk: dict) -> str:
    """RFC 7638 JWK thumbprint, used as the key's kid."""
    members = {"EC": ("crv", "kty", "x", "y"), "OKP": ("crv", "kty", "x")}[jwk["kty"]]
    canonical = json.dumps({m: jwk[m] for m in members}, sort_keys=True, separators=(",", ":"))
    return _b64u(hashlib.sha256(canonical.encode()).digest())


def validate_public_jwk(jwk) -> tuple[str, str]:
    """Return (kid, alg) for an acceptable public key, or raise OnboardingError('bad_key')."""
    try:
        if not isinstance(jwk, dict) or _PRIVATE_JWK_MEMBERS & set(jwk):
            raise ValueError("not a public key")
        if jwk.get("kty") == "EC" and jwk.get("crv") == "P-256" and _b64u_len(jwk["x"]) == 32 and _b64u_len(jwk["y"]) == 32:
            alg = "ES256"
        elif jwk.get("kty") == "OKP" and jwk.get("crv") == "Ed25519" and _b64u_len(jwk["x"]) == 32:
            alg = "EdDSA"
        else:
            raise ValueError("unsupported key type")
        if jwk.get("alg", alg) != alg:
            raise ValueError("alg does not match key")
        PyJWK(jwk)  # must load
        return thumbprint(jwk), alg
    except Exception as exc:  # a malformed key is never an internal error
        raise OnboardingError("bad_key", "use an EC P-256 or Ed25519 public key as a JWK") from exc


class Onboarding:
    def __init__(self, clients: ClientStore, reps: RepresentationWriter, sealer: Sealer, *,
                 issuer: str = "TrustedSender", clock_ms: Callable[[], int] | None = None,
                 on_event: Callable[[str, dict], None] | None = None):
        self._clients, self._reps, self._sealer, self._issuer = clients, reps, sealer, issuer
        self._now = clock_ms or (lambda: int(time.time() * 1000))
        self._emit = on_event or (lambda kind, details: None)

    # ------------------------------------------------------------------ steps
    def start(self, acted_for: str | None = None, actor_type: str = "agent", account_label: str = "") -> dict:
        if actor_type not in CLIENT_ACTOR_TYPES:
            raise OnboardingError("bad_state", "actor_type must be agent or human")
        entity_id = idmint.mint_entity_id()
        secret = totp.new_secret()
        client = Client(entity_id=entity_id, acted_for=acted_for or entity_id, actor_type=actor_type,
                        totp_sealed=self._sealer.seal(secret, entity_id), created_at_ms=self._now())
        self._clients.create(client)
        self._emit("client_onboarding_started", {"client": entity_id, "acted_for": client.acted_for})
        return {"client_id": entity_id, "totp_secret": totp.to_base32(secret),
                "otpauth_uri": totp.otpauth_uri(secret, account_label or entity_id, self._issuer)}

    def confirm_mfa(self, client_id: str, code: str) -> None:
        client = self._load(client_id, ("pending_mfa",))
        self._check_code(client, code)
        client.status, client.mfa_verified_at_ms = "mfa_enrolled", self._now()
        self._clients.save(client)
        self._emit("mfa_enrolled", {"client": client_id})

    def register_key(self, client_id: str, jwk: dict, code: str) -> dict:
        client = self._load(client_id, ("mfa_enrolled", "active"))
        kid, alg = validate_public_jwk(jwk)
        if kid in client.active_keys() or len(client.active_keys()) >= MAX_ACTIVE_KEYS:
            raise OnboardingError("bad_key", "key already registered, or too many keys")
        self._check_code(client, code)
        first = client.status == "mfa_enrolled"
        client.keys[kid] = {"jwk": {k: jwk[k] for k in jwk if k in ("kty", "crv", "x", "y")}, "alg": alg,
                            "added_at_ms": self._now(), "revoked_at_ms": None}
        client.status = "active"
        self._clients.save(client)
        self._emit("key_registered", {"client": client_id, "kid": kid})
        if first and client.acted_for != client.entity_id:
            # Least privilege: 'viewer' only. A Person acting for themselves is covered by the processor's self role.
            self._reps.add(client.entity_id, client.acted_for, DEFAULT_ROLE, self._now())
            self._emit("representative_granted", {"client": client_id, "entity": client.acted_for, "role": DEFAULT_ROLE})
        return {"kid": kid, "alg": alg}

    def revoke_key(self, client_id: str, kid: str, code: str) -> None:
        client = self._load(client_id, ("active",))
        if kid not in client.active_keys():
            raise OnboardingError("not_found")
        self._check_code(client, code)
        client.keys[kid]["revoked_at_ms"] = self._now()
        if not client.active_keys():
            client.status = "mfa_enrolled"
        self._clients.save(client)
        self._emit("key_revoked", {"client": client_id, "kid": kid})

    def revoke_client(self, client_id: str, code: str) -> None:
        client = self._load(client_id, ("mfa_enrolled", "active"))
        self._check_code(client, code)
        client.status = "revoked"
        self._clients.save(client)
        self._emit("client_revoked", {"client": client_id})

    # ------------------------------------------------------------------ internals
    def _load(self, client_id: str, statuses: tuple) -> Client:
        client = self._clients.get(client_id)
        if client is None or client.status not in statuses:
            raise OnboardingError("not_found" if client is None else "bad_state")
        return client

    def _check_code(self, client: Client, code: str) -> None:
        """Verify a TOTP code on the client, which the caller then saves. Failures are counted and saved here."""
        now = self._now()
        if client.locked_until_ms > now:
            raise OnboardingError("locked")
        secret = self._sealer.unseal(client.totp_sealed, client.entity_id)
        step = totp.verify(secret, code, now / 1000, client.last_totp_step)
        if step is None:
            client.mfa_failures += 1
            if client.mfa_failures >= MAX_MFA_FAILURES:
                client.locked_until_ms, client.mfa_failures = now + LOCK_MS, 0
                self._emit("mfa_locked", {"client": client.entity_id})
            self._clients.save(client)
            raise OnboardingError("mfa_failed")
        client.last_totp_step, client.mfa_failures = step, 0
