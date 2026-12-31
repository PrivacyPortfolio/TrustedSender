"""OAuth 2.0 client credentials with private_key_jwt (RFC 7523, RFC 6749 sec. 4.4), and the access tokens it issues.

A client signs a short assertion with its private key and posts it to the token endpoint. The service checks it
against the public key registered at onboarding and returns a short-lived access token that the authorizer accepts.

Rules enforced here:
- Only ES256 and EdDSA. 'none', HMAC and RSA are refused, so there is no algorithm confusion to exploit.
- The assertion names this endpoint as its audience, lives at most 5 minutes, and carries a jti that works once.
- Only active clients that completed MFA can get a token. Every refusal looks the same to the caller (invalid_client).
- Scopes: the client gets what it asks for up to what it was granted; with none asked, everything it was granted,
  which by default is read-only. Roles are NOT put in the token: they are looked up per request, so removing one
  takes effect at once.
Times are checked against an injected clock, not the library's, so tests can control them."""
import base64
import json
import secrets
import time
from typing import Callable, Protocol
from urllib.parse import parse_qs

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from jwt import PyJWK

from oauth_clients import ClientStore
from onboarding import ALLOWED_ALGS, thumbprint

CLIENT_ASSERTION_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
ASSERTION_MAX_LIFETIME_S = 300
LEEWAY_S = 30
ACCESS_TOKEN_TTL_S = 600
ACCESS_TOKEN_TYP = "at+jwt"  # RFC 9068
_NO_CHECKS = {"verify_signature": False}
_MANUAL_TIME = {"verify_exp": False, "verify_iat": False, "verify_nbf": False, "verify_aud": False}


class OAuthError(Exception):
    def __init__(self, error: str, description: str = "", status: int = 400):
        super().__init__(error)
        self.error, self.description, self.status = error, description, status

    def body(self) -> dict:
        return {"error": self.error, **({"error_description": self.description} if self.description else {})}


def _b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def _ec_public_jwk(public_key) -> dict:
    n = public_key.public_numbers()
    jwk = {"kty": "EC", "crv": "P-256", "x": _b64u(n.x.to_bytes(32, "big")), "y": _b64u(n.y.to_bytes(32, "big"))}
    return {**jwk, "kid": thumbprint(jwk), "use": "sig", "alg": "ES256"}


class Signer(Protocol):
    def sign(self, claims: dict) -> str: ...
    def public_jwk(self) -> dict: ...


class LocalSigner:
    """ES256 with a key held in memory: tests and development."""

    def __init__(self, private_key: ec.EllipticCurvePrivateKey | None = None):
        self._key = private_key or ec.generate_private_key(ec.SECP256R1())
        self._jwk = _ec_public_jwk(self._key.public_key())

    def sign(self, claims):
        return jwt.encode(claims, self._key, algorithm="ES256", headers={"kid": self._jwk["kid"], "typ": ACCESS_TOKEN_TYP})

    def public_jwk(self):
        return dict(self._jwk)


class KmsSigner:
    """ES256 with an asymmetric KMS key (key spec ECC_NIST_P256): the private key never leaves KMS.
    Not run against AWS yet; the signature conversion is tested with a fake client."""

    def __init__(self, kms, key_id: str):
        self._kms, self._key = kms, key_id
        der = kms.get_public_key(KeyId=key_id)["PublicKey"]
        self._jwk = _ec_public_jwk(serialization.load_der_public_key(der))

    def sign(self, claims):
        header = {"alg": "ES256", "typ": ACCESS_TOKEN_TYP, "kid": self._jwk["kid"]}
        signing_input = _b64u(json.dumps(header, separators=(",", ":")).encode()) + "." + \
            _b64u(json.dumps(claims, separators=(",", ":")).encode())
        der = self._kms.sign(KeyId=self._key, Message=signing_input.encode(), MessageType="RAW",
                             SigningAlgorithm="ECDSA_SHA_256")["Signature"]
        r, s = decode_dss_signature(der)  # KMS returns DER; JWS wants raw r||s
        return signing_input + "." + _b64u(r.to_bytes(32, "big") + s.to_bytes(32, "big"))

    def public_jwk(self):
        return dict(self._jwk)


class TokenService:
    def __init__(self, clients: ClientStore, signer: Signer, *, issuer: str, audience: str, token_url: str,
                 clock: Callable[[], float] = time.time):
        self._clients, self._signer, self._now = clients, signer, clock
        self._issuer, self._audience, self._token_url = issuer, audience, token_url

    def issue(self, params: dict) -> dict:
        if params.get("grant_type") != "client_credentials":
            raise OAuthError("unsupported_grant_type")
        assertion = params.get("client_assertion", "")
        if params.get("client_assertion_type") != CLIENT_ASSERTION_TYPE or not assertion:
            raise OAuthError("invalid_request", "client_assertion is required")
        client, _ = self._authenticate(assertion)
        return self.grant(client, set(params.get("scope", "").split()))

    def grant(self, client, asked=frozenset()) -> dict:
        """A token for a client that has just proved who it is: here with its key, in sign_in.py with a passkey."""
        granted = set(client.scopes)
        if asked - granted:
            raise OAuthError("invalid_scope")
        scopes = sorted(asked or granted)

        now = int(self._now())
        token = self._signer.sign({"iss": self._issuer, "aud": self._audience, "sub": client.entity_id,
                                   "client_id": client.entity_id, "actor_type": client.actor_type,
                                   "scope": " ".join(scopes), "iat": now, "exp": now + ACCESS_TOKEN_TTL_S,
                                   "jti": secrets.token_urlsafe(16)})
        return {"access_token": token, "token_type": "Bearer", "expires_in": ACCESS_TOKEN_TTL_S, "scope": " ".join(scopes)}

    def _authenticate(self, assertion: str):
        denied = OAuthError("invalid_client", status=401)  # one answer for every reason
        try:
            header = jwt.get_unverified_header(assertion)
            unverified = jwt.decode(assertion, options=_NO_CHECKS)
        except jwt.PyJWTError:
            raise denied
        client_id, kid, alg = unverified.get("iss"), header.get("kid"), header.get("alg")
        if not isinstance(client_id, str) or alg not in ALLOWED_ALGS or not isinstance(kid, str):
            raise denied
        client = self._clients.get(client_id)
        key = client.active_keys().get(kid) if client else None
        if client is None or not client.can_authenticate() or key is None or key["alg"] != alg:
            raise denied
        try:
            claims = jwt.decode(assertion, PyJWK(key["jwk"]).key, algorithms=[alg],
                                options={**_MANUAL_TIME, "require": ["iss", "sub", "aud", "exp", "iat", "jti"]})
        except jwt.PyJWTError:
            raise denied
        now = self._now()
        audience = claims["aud"] if isinstance(claims["aud"], list) else [claims["aud"]]
        try:
            ok = (claims["sub"] == client_id and audience == [self._token_url]
                  and isinstance(claims["jti"], str) and claims["jti"]
                  and claims["iat"] <= now + LEEWAY_S and claims["exp"] + LEEWAY_S >= now
                  and 0 < claims["exp"] - claims["iat"] <= ASSERTION_MAX_LIFETIME_S)
        except TypeError:
            ok = False
        if not ok or not self._clients.claim_jti(f"{client_id}:{claims['jti']}", int(claims["exp"]) + LEEWAY_S):
            raise denied
        return client, claims


def verify_access_token(token: str, jwks: list, *, issuer: str, audience: str, now_s: float | None = None) -> dict:
    """Return the claims of a valid access token or raise jwt.InvalidTokenError."""
    header = jwt.get_unverified_header(token)
    if header.get("alg") != "ES256" or str(header.get("typ", "")).lower() != ACCESS_TOKEN_TYP:
        raise jwt.InvalidTokenError("wrong token type")
    key = next((k for k in jwks if k.get("kid") == header.get("kid")), None)
    if key is None:
        raise jwt.InvalidTokenError("unknown signing key")
    claims = jwt.decode(token, PyJWK(key).key, algorithms=["ES256"], issuer=issuer,
                        options={**_MANUAL_TIME, "require": ["iss", "sub", "aud", "exp", "iat", "jti", "scope", "actor_type"]})
    now = time.time() if now_s is None else now_s
    audiences = claims["aud"] if isinstance(claims["aud"], list) else [claims["aud"]]
    if audience not in audiences:
        raise jwt.InvalidAudienceError("wrong audience")
    if claims["iat"] > now + LEEWAY_S or claims["exp"] + LEEWAY_S < now:
        raise jwt.ExpiredSignatureError("token is not valid at this time")
    return claims


def token_handler(event, context=None, *, service: TokenService | None = None) -> dict:
    """API Gateway HTTP API (payload v2) handler for POST /oauth/token. The service comes from the caller or
    from the environment (see authorizer.build_from_env)."""
    body = event.get("body") or ""
    if event.get("isBase64Encoded"):
        body = base64.b64decode(body).decode()
    params = {k: v[0] for k, v in parse_qs(body).items()}
    headers = {"Content-Type": "application/json", "Cache-Control": "no-store", "Pragma": "no-cache"}
    try:
        result, status = (service or _service_from_env()).issue(params), 200
    except OAuthError as err:
        result, status = err.body(), err.status
    except Exception:  # never leak internals
        result, status = {"error": "server_error"}, 500
    return {"statusCode": status, "headers": headers, "body": json.dumps(result)}


def _service_from_env() -> TokenService:  # pragma: no cover - needs AWS
    import os
    import boto3
    from oauth_clients import DynamoClientStore
    return TokenService(DynamoClientStore(boto3.client("dynamodb"), os.environ["CLIENTS_TABLE"]),
                        KmsSigner(boto3.client("kms"), os.environ["TOKEN_SIGNING_KEY_ID"]),
                        issuer=os.environ["TOKEN_ISSUER"], audience=os.environ["TOKEN_AUDIENCE"],
                        token_url=os.environ["TOKEN_URL"])
