"""Calls the TrustedSender API as one client: proves who it is with its private key, gets a short token, sends requests.

A key file holds the client's id, the API's address and the private key. For a person the key is locked with a passphrase that
only they know. Keep the file out of the repository and off shared machines: whoever has it, and the passphrase, is that client."""
import json
import secrets
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from oauth_tokens import CLIENT_ASSERTION_TYPE, _ec_public_jwk


def new_key() -> tuple[ec.EllipticCurvePrivateKey, dict]:
    """(private key, public JWK)"""
    key = ec.generate_private_key(ec.SECP256R1())
    return key, {k: v for k, v in _ec_public_jwk(key.public_key()).items() if k in ("kty", "crv", "x", "y")}


def lock(key, passphrase: str) -> str:
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                             serialization.BestAvailableEncryption(passphrase.encode())).decode()


class ApiClient:
    def __init__(self, base_url: str, client_id: str, key, timeout: float = 20):
        self._base, self._id, self._key, self._timeout = base_url.rstrip("/"), client_id, key, timeout
        self._kid = _ec_public_jwk(key.public_key())["kid"]
        self._token, self._until = None, 0.0

    @classmethod
    def from_file(cls, path: str, passphrase: str) -> "ApiClient":
        with open(path, encoding="utf-8") as f:
            doc = json.load(f)
        return cls(doc["api"], doc["client_id"], serialization.load_pem_private_key(doc["key"].encode(), passphrase.encode()))

    def _send(self, method, path, body=None, headers=None):
        request = urllib.request.Request(self._base + path, data=body, method=method, headers=headers or {})
        try:
            with urllib.request.urlopen(request, timeout=self._timeout) as r:
                status, text = r.status, r.read()
        except urllib.error.HTTPError as e:
            status, text = e.code, e.read()
        try:
            return status, json.loads(text or b"{}")
        except ValueError:
            return status, {}

    def _bearer(self) -> str:
        if time.time() > self._until - 30:
            url, now = self._base + "/oauth/token", int(time.time())
            assertion = jwt.encode({"iss": self._id, "sub": self._id, "aud": url, "iat": now, "exp": now + 120, "jti": secrets.token_urlsafe(16)},
                                   self._key, algorithm="ES256", headers={"kid": self._kid})
            form = urllib.parse.urlencode({"grant_type": "client_credentials", "client_assertion_type": CLIENT_ASSERTION_TYPE,
                                           "client_assertion": assertion}).encode()
            status, answer = self._send("POST", "/oauth/token", form, {"Content-Type": "application/x-www-form-urlencoded"})
            if status != 200:
                raise PermissionError(f"no token: {status} {answer.get('error', '')}")
            self._token, self._until = answer["access_token"], time.time() + answer["expires_in"]
        return self._token

    def call(self, method: str, path: str, body: dict | None = None) -> tuple[int, dict]:
        headers = {"Authorization": "Bearer " + self._bearer()}
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            headers.update({"Content-Type": "application/json", "Idempotency-Key": str(uuid.uuid4())})
        return self._send(method, path, data, headers)
