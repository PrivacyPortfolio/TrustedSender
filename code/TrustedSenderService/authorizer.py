"""API Gateway Lambda authorizer (HTTP API, payload format 2.0, simple responses).

It accepts only access tokens this service issued (oauth_tokens), then looks the client up again on every
request, so revoking a client or key takes effect at once rather than when its token expires. Set the
authorizer's result cache low (0 to 60 s) in the template. It also looks up the registration of whoever the client acts for: with one that is pending
or ended nobody gets in, not a person and not an agent, and with one that is suspended the API lets them read and ask (api_router.py). It answers allow or deny and logs only a reason
code, never a token. The context it returns is what the API handler turns into a Principal.

Environment: CLIENTS_TABLE, REGISTRY_TABLE, TOKEN_ISSUER, TOKEN_AUDIENCE, TOKEN_PUBLIC_JWKS (JSON list of the signing key's
public JWK, or the KMS key's, from KmsSigner.public_jwk())."""
import json
import logging
import os

import jwt

from oauth_clients import ClientStore
from oauth_tokens import verify_access_token
from trusted_sender_service import Principal

log = logging.getLogger("authorizer")
DENY = {"isAuthorized": False}
_cached = None


def authorize(authorization_header: str, *, clients: ClientStore, jwks: list, issuer: str, audience: str,
              now_s: float | None = None, people=None) -> tuple[dict | None, str]:
    """Return (context, 'ok') or (None, reason). people: a registry.Directory."""
    scheme, _, token = (authorization_header or "").partition(" ")
    if scheme.lower() != "bearer" or not token.strip():
        return None, "no_bearer_token"
    try:
        claims = verify_access_token(token.strip(), jwks, issuer=issuer, audience=audience, now_s=now_s)
    except jwt.PyJWTError:
        return None, "invalid_token"
    client = clients.get(claims["sub"])
    if client is None or not client.can_authenticate():
        return None, "client_not_active"
    if client.actor_type != claims["actor_type"]:
        return None, "actor_type_changed"
    if client.recovered_at_ms and claims["iat"] < client.recovered_at_ms // 1000:
        return None, "before_recovery"                                 # a token of whoever had the device that was lost
    standing = people.standing_of(client.acted_for) if people else None
    if standing not in (None, "accepted", "suspended"):
        return None, "registration_not_active"
    granted = set(client.scopes)
    scopes = sorted(set(claims["scope"].split()) & granted)  # a scope removed since issue is dropped at once
    return {"entity_id": client.entity_id, "actor_type": client.actor_type, "acted_for": client.acted_for,
            "scopes": " ".join(scopes), **({"standing": standing} if standing == "suspended" else {})}, "ok"


def build_from_env() -> dict:
    import boto3
    from oauth_clients import DynamoClientStore
    from registry import Directory, DynamoItems
    return {"clients": DynamoClientStore(boto3.client("dynamodb"), os.environ["CLIENTS_TABLE"]),
            "people": Directory(DynamoItems(boto3.client("dynamodb"), os.environ["REGISTRY_TABLE"])),
            "jwks": json.loads(os.environ["TOKEN_PUBLIC_JWKS"]),
            "issuer": os.environ["TOKEN_ISSUER"], "audience": os.environ["TOKEN_AUDIENCE"]}


def handler(event, context=None, *, deps: dict | None = None):
    global _cached
    if deps is None:
        if _cached is None:
            _cached = build_from_env()
        deps = _cached
    headers = {k.lower(): v for k, v in (event.get("headers") or {}).items()}
    try:
        ctx, reason = authorize(headers.get("authorization", ""), **deps)
    except Exception:  # fail closed
        log.exception("authorizer error")
        return DENY
    if ctx is None:
        log.info("denied: %s", reason)
        return DENY
    return {"isAuthorized": True, "context": ctx}


def principal_from_request(event: dict) -> Principal:
    """The verified caller for the API handler. Raises KeyError if the request did not pass the authorizer."""
    ctx = event["requestContext"]["authorizer"]["lambda"]
    return Principal(ctx["entity_id"], ctx["actor_type"])


def scopes_from_request(event: dict) -> set:
    return set(event["requestContext"]["authorizer"]["lambda"].get("scopes", "").split())
