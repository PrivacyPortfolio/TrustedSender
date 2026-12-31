"""sign_in: a TrustedSender in person signs in with a passkey (WebAuthn): the fingerprint, face or PIN that unlocks their device.

POST {...} from the Host's site, without a sign-in, so each step proves something by itself:
  /sign-in/setup/start    {ticket}               what the browser needs to make a passkey
  /sign-in/setup/finish   {ticket, credential}   keeps the public half. The private half never leaves the person's devices
  /sign-in/start          {}                     a challenge to sign
  /sign-in/finish         {credential}           an access token, the same kind that an agent gets from /oauth/token

A ticket comes from confirming the registered address (verification.py), so whoever sets up a passkey has just shown that they read its mail.
It works once, for half an hour, and only while there is no passkey: with one, a ticket would let whoever reads the mailbox in beside its owner.
A ticket that was asked for by mail (sign_in_link.py) does replace it. Then every earlier passkey and token of theirs ends, it is logged as
recovered, and for three days no agent can be added or allowed more (agents.py): whoever took over a mailbox gets no lasting hold, and the
owner of it has time to notice. Removing an agent stays possible.

The person acts as their own Entity, which holds the owner role for itself and for nobody else. A registration that is pending or ended gets
no token; a suspended one does. This never touches mail: whoever cannot sign in is still let through.

A challenge is one we made, for this step, not used and not old. Every refusal looks the same from outside. The library `webauthn` checks the
passkey itself. No page is part of this: passkey_sign_in.js does the browser's half for any screen. A passkey belongs to a domain, so all the
Host's sites can share it. Environment: CLIENTS_TABLE, REGISTRY_TABLE, EVENTS_TABLE, SYSTEM_ENTITY_ID, SITE_ORIGINS (comma-separated),
PASSKEY_DOMAIN (default: the first site's name without www.), DICTIONARY_PATH and the TOKEN_* settings of oauth_tokens.py. Not run against AWS or a real device yet."""
import base64
import json
import logging
import os
import secrets
import time
from urllib.parse import urlsplit

import webauthn
from webauthn.helpers import base64url_to_bytes, bytes_to_base64url
from webauthn.helpers.structs import AuthenticatorSelectionCriteria, ResidentKeyRequirement, UserVerificationRequirement

import registry as rg
import trusted_sender_service as tss
from oauth_clients import Client, ClientExists, StaleClient
from sign_in_tickets import Refused, Tickets, digest as _hash

log = logging.getLogger("sign_in")
SCOPES = ["preferences:read", "preferences:write"]            # their own side. Never policy:write or classify:run, which are about the Host's mail
CHALLENGE_LIFETIME_S = 5 * 60
MAX_BODY = 16_384


class SignIns:
    def __init__(self, clients, registry, service, tokens, system: str, origins: list, clock=time.time, domain: str | None = None):
        """clients: an oauth_clients.ClientStore. tokens: an oauth_tokens.TokenService. origins: the sites with a screen that
        signs in, such as https://www.host.example. domain: what the passkeys belong to. After a change everybody sets up again."""
        self._clients, self._registry, self._svc, self._tokens = clients, registry, service, tokens
        self._system, self._origins, self._now = tss.Principal(system, "system"), list(origins), clock
        names = [urlsplit(o).hostname for o in origins]
        self._site = domain or names[0].removeprefix("www.")
        if any(n != self._site and not n.endswith("." + self._site) for n in names):
            raise ValueError(f"every site must be {self._site} or below it: a browser gives its passkeys to no other")
        self.tickets = Tickets(registry.items, clock)

    # ------------------------------------------------------------------ setting up
    def _may_set_up(self, ticket):
        row = self.tickets.row(ticket)
        tsid = row["trusted_sender_id"]
        if self._registry.status(tsid) != "accepted":
            raise Refused("registration")
        entity = self._registry.entity_of(tsid)
        client = self._clients.get(entity)
        if client is not None and not row.get("again"):
            raise Refused("already_set_up")
        return tsid, entity, client

    def setup_start(self, ticket) -> dict:
        tsid, entity, _ = self._may_set_up(ticket)
        options = webauthn.generate_registration_options(
            rp_id=self._site, rp_name=self._site, user_id=entity.encode(), user_name=f"TrustedSender {tsid[-6:]}",      # no address on the device
            challenge=self._challenge(f"setup:{_hash(ticket)}"),
            authenticator_selection=AuthenticatorSelectionCriteria(resident_key=ResidentKeyRequirement.REQUIRED,
                                                                   user_verification=UserVerificationRequirement.REQUIRED))
        return json.loads(webauthn.options_to_json(options))

    def setup_finish(self, ticket, credential) -> dict:
        _, entity, before = self._may_set_up(ticket)
        challenge = self._answered(credential, f"setup:{_hash(ticket)}")
        made = self._checked(webauthn.verify_registration_response, credential=credential, expected_challenge=challenge)
        name = bytes_to_base64url(made.credential_id)
        now = int(self._now() * 1000)
        client = before or Client(entity_id=entity, acted_for=entity, actor_type="human", status="active", scopes=list(SCOPES), created_at_ms=now)
        for passkey in client.passkeys.values():
            passkey["revoked_at_ms"] = passkey["revoked_at_ms"] or now
        client.recovered_at_ms = now if before else None
        client.passkeys[name] = {"public_key": bytes_to_base64url(made.credential_public_key), "sign_count": made.sign_count, "added_at_ms": now, "revoked_at_ms": None}
        self.tickets.use(ticket)
        # logged first: there is never a sign-in that nobody can see. acted_for is the TrustedSender, so it is in their activity
        self._svc.process_event({"type": "ClientChanged", "idempotency_key": f"sign-in-setup:{_hash(ticket)}", "actor_type": "system",
                                 "actor": self._system.entity_id, "acted_for": entity, "subject": entity,
                                 "evidence": {"change": "recovered" if before else "onboarded", "clientId": entity, "keyId": _hash(name)[:16], "scopes": sorted(SCOPES)}}, principal=self._system)
        try:
            self._clients.save(client) if before else self._clients.create(client)
        except (ClientExists, StaleClient):
            raise Refused("at_the_same_time") from None
        return {"ok": True}

    # ------------------------------------------------------------------ signing in
    def start(self) -> dict:
        options = webauthn.generate_authentication_options(rp_id=self._site, challenge=self._challenge("sign-in"),
                                                           user_verification=UserVerificationRequirement.REQUIRED)
        return json.loads(webauthn.options_to_json(options))

    def finish(self, credential) -> dict:
        challenge = self._answered(credential, "sign-in")
        try:
            entity, name = base64url_to_bytes(credential["response"]["userHandle"]).decode(), credential["id"]
        except (KeyError, TypeError, ValueError, AttributeError):
            raise Refused("credential") from None
        client = self._clients.get(entity)
        passkey = client.active_passkeys().get(name) if client and client.can_authenticate() and isinstance(name, str) else None
        if passkey is None:
            raise Refused("unknown_passkey")
        checked = self._checked(webauthn.verify_authentication_response, credential=credential, expected_challenge=challenge,
                                credential_public_key=base64url_to_bytes(passkey["public_key"]), credential_current_sign_count=passkey["sign_count"])
        tsid = self._registry.registration_of(entity)
        if tsid is None or self._registry.status(tsid) not in ("accepted", "suspended"):
            raise Refused("registration")
        if checked.new_sign_count != passkey["sign_count"]:           # a passkey that counts: a copy of it would fall behind
            client.passkeys[name]["sign_count"] = checked.new_sign_count
            try:
                self._clients.save(client)
            except StaleClient:
                raise Refused("at_the_same_time") from None
        return self._tokens.grant(client)

    # ------------------------------------------------------------------ internals
    def _challenge(self, purpose: str) -> bytes:
        challenge = secrets.token_bytes(32)
        self._clients.open_challenge(f"{purpose}:{bytes_to_base64url(challenge)}", int(self._now()) + CHALLENGE_LIFETIME_S)
        return challenge

    def _answered(self, credential, purpose: str) -> bytes:
        """The challenge that this answers, if we made it for this step and nobody has answered it before."""
        try:
            said = json.loads(base64url_to_bytes(credential["response"]["clientDataJSON"]))["challenge"]
            challenge = base64url_to_bytes(said)
        except (KeyError, TypeError, ValueError, AttributeError):
            raise Refused("credential") from None
        if not self._clients.take_challenge(f"{purpose}:{bytes_to_base64url(challenge)}", int(self._now())):
            raise Refused("challenge")
        return challenge

    def _checked(self, verify, **what):
        try:
            return verify(expected_rp_id=self._site, expected_origin=self._origins, require_user_verification=True, **what)
        except Exception as exc:                                       # whatever a stranger sends is a refusal and never an error of ours
            raise Refused(type(exc).__name__) from exc


ROUTES = {"/sign-in/setup/start": lambda s, b: s.setup_start(b["ticket"]), "/sign-in/setup/finish": lambda s, b: s.setup_finish(b["ticket"], b["credential"]),
          "/sign-in/start": lambda s, b: s.start(), "/sign-in/finish": lambda s, b: s.finish(b["credential"])}


def _reply(status: int, body: dict) -> dict:
    return {"statusCode": status, "headers": {"Content-Type": "application/json", "Cache-Control": "no-store"}, "body": json.dumps(body)}


def handle(event: dict, sign_ins: SignIns | None) -> dict:
    """Before a call to another site a browser asks whether it may (OPTIONS). API Gateway puts the answer in the headers of whatever we say."""
    http = (event.get("requestContext") or {}).get("http") or {}
    if http.get("method") == "OPTIONS":
        return {"statusCode": 204, "headers": {}, "body": ""}
    if sign_ins is None:
        return _reply(503, {"error": "sign_in_unavailable"})
    step = ROUTES.get(http.get("path") or event.get("rawPath"))
    if step is None or http.get("method") != "POST":
        return _reply(404, {"error": "not_found"})
    try:
        raw = event.get("body") or ""
        raw = base64.b64decode(raw).decode() if event.get("isBase64Encoded") else raw
        body = json.loads(raw) if len(raw) <= MAX_BODY else None
        if not isinstance(body, dict):
            raise ValueError
    except (ValueError, RecursionError):
        return _reply(400, {"error": "invalid_request"})
    try:
        return _reply(200, step(sign_ins, body))
    except KeyError:
        return _reply(400, {"error": "invalid_request"})
    except Refused as r:
        log.info(json.dumps({"msg": "sign_in_refused", "reason": str(r)}))
        return _reply(401, {"error": "sign_in_failed"})
    except Exception as exc:
        log.error(json.dumps({"msg": "sign_in_error", "error": type(exc).__name__}))
        return _reply(500, {"error": "server_error"})


_sign_ins = None


def _build() -> SignIns | None:
    import boto3

    from dynamodb_store import DynamoDBStore
    from oauth_clients import DynamoClientStore
    from oauth_tokens import KmsSigner, TokenService
    env = os.environ
    if not env.get("SITE_ORIGINS"):
        return None
    path = env.get("DICTIONARY_PATH") or os.path.join(os.path.dirname(os.path.abspath(__file__)), "dictionary.source.json")
    with open(path, encoding="utf-8") as f:
        dictionary = json.load(f)
    db = boto3.client("dynamodb")
    clients = DynamoClientStore(db, env["CLIENTS_TABLE"])
    tokens = TokenService(clients, KmsSigner(boto3.client("kms"), env["TOKEN_SIGNING_KEY_ID"]), issuer=env["TOKEN_ISSUER"], audience=env["TOKEN_AUDIENCE"],
                          token_url=env["TOKEN_URL"])
    people = rg.Registry(rg.DynamoItems(db, env["REGISTRY_TABLE"]), b"not used")            # it looks up no address
    return SignIns(clients, people, tss.TrustedSenderService(dictionary, DynamoDBStore(db, env["EVENTS_TABLE"]), None), tokens, env["SYSTEM_ENTITY_ID"],
                   env["SITE_ORIGINS"].split(","), domain=env.get("PASSKEY_DOMAIN") or None)


def lambda_handler(event, context=None):
    """Each path is a route of its own, so it is not looked for behind a stage's name: use the $default stage, as template.yaml does."""
    global _sign_ins
    _sign_ins = _sign_ins or _build()
    return handle(event, _sign_ins)
