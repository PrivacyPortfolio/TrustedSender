"""Onboarding with two factors, private_key_jwt token issue, the authorizer, and the stores. Mocked AWS only."""
import base64
import json
import os
import sys
import time
import unittest
from unittest import mock

import jwt
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import authorizer
import idmint
import oauth_clients as oc
import oauth_tokens as ot
import onboarding as ob
import totp
import trusted_sender_service as tss

try:
    import boto3
    from moto import mock_aws
except ImportError:  # the AWS-shaped tests skip without them
    boto3 = None

NOW_MS = 1_796_000_000_000
ISSUER, AUDIENCE, TOKEN_URL = "https://issuer.example.test", "https://api.example.test", "https://issuer.example.test/oauth/token"
DICT_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "data-dictionary", "dictionary.source.json")
ORG = idmint.mint_entity_id()


def b64u(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


class Clock:
    def __init__(self):
        self.ms = NOW_MS

    def advance(self, seconds):
        self.ms += int(seconds * 1000)

    def seconds(self):
        return self.ms / 1000


def ec_jwk(key):
    n = key.public_key().public_numbers()
    return {"kty": "EC", "crv": "P-256", "x": b64u(n.x.to_bytes(32, "big")), "y": b64u(n.y.to_bytes(32, "big"))}


def ed_jwk(key):
    raw = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return {"kty": "OKP", "crv": "Ed25519", "x": b64u(raw)}


def forge_hs256(claims, kid, secret):
    """Built by hand, because PyJWT itself refuses to sign with a key-shaped secret. An attacker would not."""
    import hashlib
    import hmac
    head = b64u(json.dumps({"alg": "HS256", "typ": "JWT", "kid": kid}).encode())
    body = b64u(json.dumps(claims).encode())
    return head + "." + body + "." + b64u(hmac.new(secret, f"{head}.{body}".encode(), hashlib.sha256).digest())


def code_for(secret_b32, clock, offset=0):
    secret = base64.b32decode(secret_b32 + "=" * (-len(secret_b32) % 8))
    return totp.hotp(secret, totp.step_at(clock.seconds()) + offset)


class Base(unittest.TestCase):
    def setUp(self):
        self.clock = Clock()
        self.clients = self.make_store()
        self.reps = tss.MemoryRepresentations()
        self.events = []
        self.onb = ob.Onboarding(self.clients, self.reps, ob.FernetSealer(), clock_ms=lambda: self.clock.ms,
                                 on_event=lambda kind, d: self.events.append(kind))
        self.signer = ot.LocalSigner()
        self.tokens = ot.TokenService(self.clients, self.signer, issuer=ISSUER, audience=AUDIENCE,
                                      token_url=TOKEN_URL, clock=self.clock.seconds)

    def make_store(self):
        return oc.MemoryClientStore()

    def onboard(self, key=None, acted_for=ORG, actor_type="agent"):
        """Full onboarding: returns (client_id, private key, kid, totp secret)."""
        key = key or ec.generate_private_key(ec.SECP256R1())
        jwk = ed_jwk(key) if isinstance(key, ed25519.Ed25519PrivateKey) else ec_jwk(key)
        started = self.onb.start(acted_for=acted_for, actor_type=actor_type)
        secret = started["totp_secret"]
        self.onb.confirm_mfa(started["client_id"], code_for(secret, self.clock))
        self.clock.advance(30)  # a code works once; wait for the next
        kid = self.onb.register_key(started["client_id"], jwk, code_for(secret, self.clock))["kid"]
        return started["client_id"], key, kid, secret

    def assertion(self, client_id, key, kid, **over):
        now = int(self.clock.seconds())
        claims = {"iss": client_id, "sub": client_id, "aud": TOKEN_URL, "iat": now, "exp": now + 120,
                  "jti": b64u(os.urandom(12))}
        claims.update(over)
        alg = "EdDSA" if isinstance(key, ed25519.Ed25519PrivateKey) else "ES256"
        return jwt.encode({k: v for k, v in claims.items() if v is not None}, key, algorithm=alg, headers={"kid": kid})

    def params(self, assertion, **over):
        p = {"grant_type": "client_credentials", "client_assertion_type": ot.CLIENT_ASSERTION_TYPE,
             "client_assertion": assertion}
        p.update(over)
        return p

    def issue(self, client_id, key, kid, **over):
        return self.tokens.issue(self.params(self.assertion(client_id, key, kid), **over))


class OnboardingTests(Base):
    def test_least_privilege_by_default(self):
        cid, _, _, _ = self.onboard()
        client = self.clients.get(cid)
        self.assertEqual(client.status, "active")
        self.assertEqual(client.scopes, ["preferences:read"])
        self.assertEqual(self.reps.roles(cid, ORG, self.clock.ms), {"viewer"})
        self.assertEqual(self.events, ["client_onboarding_started", "mfa_enrolled", "key_registered", "representative_granted"])

    def test_self_acting_client_gets_no_representation_row(self):
        cid, _, _, _ = self.onboard(acted_for=None)
        self.assertEqual(self.reps._rows, [])  # covered by the processor's self role

    def test_secret_is_shown_once_and_never_stored_in_clear(self):
        started = self.onb.start(acted_for=ORG)
        self.assertNotIn(started["totp_secret"], self.clients.get(started["client_id"]).to_doc())
        self.assertIn("otpauth://totp/", started["otpauth_uri"])

    def test_no_key_without_mfa(self):
        started = self.onb.start(acted_for=ORG)
        with self.assertRaises(ob.OnboardingError) as cm:
            self.onb.register_key(started["client_id"], ec_jwk(ec.generate_private_key(ec.SECP256R1())), "123456")
        self.assertEqual(cm.exception.code, "bad_state")

    def test_a_code_works_once_across_steps(self):
        started = self.onb.start(acted_for=ORG)
        code = code_for(started["totp_secret"], self.clock)
        self.onb.confirm_mfa(started["client_id"], code)
        with self.assertRaises(ob.OnboardingError) as cm:  # same code, same window
            self.onb.register_key(started["client_id"], ec_jwk(ec.generate_private_key(ec.SECP256R1())), code)
        self.assertEqual(cm.exception.code, "mfa_failed")

    def test_lockout_after_five_wrong_codes(self):
        started = self.onb.start(acted_for=ORG)
        for _ in range(5):
            with self.assertRaises(ob.OnboardingError):
                self.onb.confirm_mfa(started["client_id"], "000000")
        with self.assertRaises(ob.OnboardingError) as cm:   # even the right code is refused while locked
            self.onb.confirm_mfa(started["client_id"], code_for(started["totp_secret"], self.clock))
        self.assertEqual(cm.exception.code, "locked")
        self.clock.advance(16 * 60)
        self.onb.confirm_mfa(started["client_id"], code_for(started["totp_secret"], self.clock))

    def test_bad_keys_are_refused(self):
        started = self.onb.start(acted_for=ORG)
        secret, cid = started["totp_secret"], started["client_id"]
        self.onb.confirm_mfa(cid, code_for(secret, self.clock))
        ec_key = ec.generate_private_key(ec.SECP256R1())
        with_private = dict(ec_jwk(ec_key), d=b64u(b"x" * 32))
        rsa_pub = rsa.generate_private_key(65537, 2048).public_key().public_numbers()
        rsa_jwk = {"kty": "RSA", "n": b64u(rsa_pub.n.to_bytes(256, "big")), "e": "AQAB"}
        wrong_curve = {"kty": "EC", "crv": "P-384", "x": b64u(os.urandom(48)), "y": b64u(os.urandom(48))}
        for bad in (with_private, rsa_jwk, wrong_curve, {"kty": "EC"}, "not a jwk", None, dict(ec_jwk(ec_key), alg="HS256")):
            self.clock.advance(30)
            with self.assertRaises(ob.OnboardingError) as cm:
                self.onb.register_key(cid, bad, code_for(secret, self.clock))
            self.assertEqual(cm.exception.code, "bad_key", bad)

    def test_second_key_needs_a_fresh_code_and_revoking_the_last_deactivates(self):
        cid, _, kid, secret = self.onboard()
        self.clock.advance(30)
        other = ec_jwk(ec.generate_private_key(ec.SECP256R1()))
        with self.assertRaises(ob.OnboardingError):
            self.onb.register_key(cid, other, "000000")
        kid2 = self.onb.register_key(cid, other, code_for(secret, self.clock))["kid"]
        self.clock.advance(30)
        self.onb.revoke_key(cid, kid, code_for(secret, self.clock))
        self.assertEqual(self.clients.get(cid).status, "active")
        self.clock.advance(30)
        self.onb.revoke_key(cid, kid2, code_for(secret, self.clock))
        self.assertEqual(self.clients.get(cid).status, "mfa_enrolled")
        self.assertFalse(self.clients.get(cid).can_authenticate())

    def test_actor_type_system_is_refused(self):
        with self.assertRaises(ob.OnboardingError):
            self.onb.start(acted_for=ORG, actor_type="system")

    def test_sealer_binds_the_context(self):
        s = ob.FernetSealer()
        token = s.seal(b"secret", "client-a")
        self.assertEqual(s.unseal(token, "client-a"), b"secret")
        with self.assertRaises(ob.OnboardingError):
            s.unseal(token, "client-b")


class TokenTests(Base):
    def test_issue_and_verify(self):
        cid, key, kid, _ = self.onboard()
        r = self.issue(cid, key, kid)
        self.assertEqual((r["token_type"], r["scope"]), ("Bearer", "preferences:read"))
        claims = ot.verify_access_token(r["access_token"], [self.signer.public_jwk()], issuer=ISSUER,
                                        audience=AUDIENCE, now_s=self.clock.seconds())
        self.assertEqual((claims["sub"], claims["actor_type"]), (cid, "agent"))

    def test_ed25519_client(self):
        cid, key, kid, _ = self.onboard(key=ed25519.Ed25519PrivateKey.generate())
        self.assertIn("access_token", self.issue(cid, key, kid))

    def test_replayed_assertion_is_refused(self):
        cid, key, kid, _ = self.onboard()
        a = self.assertion(cid, key, kid)
        self.tokens.issue(self.params(a))
        with self.assertRaises(ot.OAuthError) as cm:
            self.tokens.issue(self.params(a))
        self.assertEqual(cm.exception.error, "invalid_client")

    def test_every_refusal_looks_the_same(self):
        cid, key, kid, _ = self.onboard()
        now = int(self.clock.seconds())
        other_key = ec.generate_private_key(ec.SECP256R1())
        hs = forge_hs256({"iss": cid, "sub": cid, "aud": TOKEN_URL, "iat": now, "exp": now + 60, "jti": "x"}, kid,
                         json.dumps(ec_jwk(key)).encode())  # algorithm confusion: public key used as an HMAC secret
        none = jwt.encode({"iss": cid, "sub": cid, "aud": TOKEN_URL, "iat": now, "exp": now + 60, "jti": "y"},
                          None, algorithm="none", headers={"kid": kid})
        bad = {
            "wrong audience": self.assertion(cid, key, kid, aud="https://elsewhere.example"),
            "expired": self.assertion(cid, key, kid, iat=now - 900, exp=now - 600),
            "too long lived": self.assertion(cid, key, kid, exp=now + 3600),
            "sub differs": self.assertion(cid, key, kid, sub=ORG),
            "no jti": self.assertion(cid, key, kid, jti=None),
            "signed by another key": self.assertion(cid, other_key, kid),
            "unknown kid": self.assertion(cid, key, "nope"),
            "unknown client": self.assertion(ORG, key, kid, iss=ORG, sub=ORG),
            "hmac confusion": hs, "alg none": none, "garbage": "a.b.c",
        }
        for why, assertion in bad.items():
            with self.assertRaises(ot.OAuthError, msg=why) as cm:
                self.tokens.issue(self.params(assertion))
            self.assertEqual((cm.exception.error, cm.exception.status, cm.exception.description), ("invalid_client", 401, ""), why)

    def test_inactive_clients_get_nothing(self):
        started = self.onb.start(acted_for=ORG)           # never finished onboarding
        key = ec.generate_private_key(ec.SECP256R1())
        with self.assertRaises(ot.OAuthError):
            self.issue(started["client_id"], key, "any")
        cid, key, kid, secret = self.onboard()
        self.clock.advance(30)
        self.onb.revoke_client(cid, code_for(secret, self.clock))
        with self.assertRaises(ot.OAuthError):
            self.issue(cid, key, kid)

    def test_scopes_never_exceed_the_grant(self):
        cid, key, kid, _ = self.onboard()
        with self.assertRaises(ot.OAuthError) as cm:
            self.issue(cid, key, kid, scope="preferences:read preferences:write")
        self.assertEqual(cm.exception.error, "invalid_scope")
        client = self.clients.get(cid)
        client.scopes = ["preferences:read", "preferences:write"]  # an operator widens it
        self.clients.save(client)
        self.assertEqual(self.issue(cid, key, kid, scope="preferences:write")["scope"], "preferences:write")
        self.assertEqual(self.issue(cid, key, kid)["scope"], "preferences:read preferences:write")

    def test_wrong_grant_and_missing_assertion(self):
        for params, error in (({"grant_type": "password"}, "unsupported_grant_type"),
                              ({"grant_type": "client_credentials"}, "invalid_request")):
            with self.assertRaises(ot.OAuthError) as cm:
                self.tokens.issue(params)
            self.assertEqual(cm.exception.error, error)

    def test_http_handler(self):
        cid, key, kid, _ = self.onboard()
        from urllib.parse import urlencode
        ok = ot.token_handler({"body": urlencode(self.params(self.assertion(cid, key, kid)))}, service=self.tokens)
        self.assertEqual(ok["statusCode"], 200)
        self.assertEqual(ok["headers"]["Cache-Control"], "no-store")
        bad = ot.token_handler({"body": "grant_type=nope"}, service=self.tokens)
        self.assertEqual((bad["statusCode"], json.loads(bad["body"])["error"]), (400, "unsupported_grant_type"))


class AuthorizerTests(Base):
    def setUp(self):
        super().setUp()
        self.cid, self.key, self.kid, self.secret = self.onboard()
        self.deps = dict(clients=self.clients, jwks=[self.signer.public_jwk()], issuer=ISSUER, audience=AUDIENCE,
                         now_s=self.clock.seconds())

    def token(self, **over):
        return self.issue(self.cid, self.key, self.kid, **over)["access_token"]

    def call(self, header):
        return authorizer.authorize(header, **self.deps)

    def test_allows_a_valid_token_and_builds_the_principal(self):
        ctx, why = self.call("Bearer " + self.token())
        self.assertEqual(why, "ok")
        self.assertEqual(ctx, {"entity_id": self.cid, "actor_type": "agent", "acted_for": ORG, "scopes": "preferences:read"})
        response = authorizer.handler({"headers": {"Authorization": "Bearer " + self.token()}}, deps=self.deps)
        self.assertEqual(response["isAuthorized"], True)
        event = {"requestContext": {"authorizer": {"lambda": response["context"]}}}
        self.assertEqual(authorizer.principal_from_request(event), tss.Principal(self.cid, "agent"))
        self.assertEqual(authorizer.scopes_from_request(event), {"preferences:read"})

    def test_denies_everything_else_without_saying_why(self):
        other = ot.LocalSigner()
        forged = other.sign({"iss": ISSUER, "aud": AUDIENCE, "sub": self.cid, "client_id": self.cid, "actor_type": "agent",
                             "scope": "preferences:read", "iat": int(self.clock.seconds()),
                             "exp": int(self.clock.seconds()) + 600, "jti": "z"})
        for header in ("", "Basic abc", "Bearer", "Bearer junk", "Bearer " + forged):
            self.assertIsNone(self.call(header)[0], header)
            self.assertEqual(authorizer.handler({"headers": {"authorization": header}}, deps=self.deps), {"isAuthorized": False})

    def test_expiry_audience_and_issuer(self):
        token = self.token()
        self.deps["now_s"] += ot.ACCESS_TOKEN_TTL_S + 31
        self.assertEqual(self.call("Bearer " + token)[1], "invalid_token")
        self.deps["now_s"] = self.clock.seconds()
        for over in ({"audience": "https://elsewhere.example"}, {"issuer": "https://elsewhere.example"}):
            self.assertEqual(authorizer.authorize("Bearer " + token, **{**self.deps, **over})[1], "invalid_token")

    def test_revocation_is_immediate(self):
        token = self.token()
        self.assertIsNotNone(self.call("Bearer " + token)[0])
        self.clock.advance(30)
        self.onb.revoke_client(self.cid, code_for(self.secret, self.clock))
        self.assertEqual(self.call("Bearer " + token), (None, "client_not_active"))

    def test_a_narrowed_scope_applies_at_once(self):
        client = self.clients.get(self.cid)
        client.scopes = ["preferences:read", "preferences:write"]
        self.clients.save(client)
        token = self.token(scope="preferences:read preferences:write")
        client = self.clients.get(self.cid)
        client.scopes = ["preferences:read"]
        self.clients.save(client)
        self.assertEqual(self.call("Bearer " + token)[0]["scopes"], "preferences:read")


class ProcessorIntegrationTests(Base):
    """The default role really is least privilege when it meets the real processor."""

    def test_viewer_cannot_set_preferences_until_promoted(self):
        with open(DICT_PATH, encoding="utf-8") as f:
            dictionary = json.load(f)
        svc = tss.TrustedSenderService(dictionary, tss.MemoryStore(), None, self.reps, clock=lambda: self.clock.ms)
        cid, _, _, _ = self.onboard()
        principal = tss.Principal(cid, "agent")
        event = {"type": "PreferencesChanged", "idempotency_key": "p1", "actor_type": "agent", "actor": cid,
                 "acted_for": ORG, "agent_protocol": "https", "agent_id": cid,
                 "evidence": {"preference": "marketing", "fromValue": "on", "toValue": "off"}}
        with self.assertRaises(tss.NotAuthorized):
            svc.process_event(event, principal=principal)
        self.reps.add(cid, ORG, "manager", self.clock.ms)   # what an owner's RepresentativeChanged would do
        self.assertEqual(svc.process_event(event, principal=principal)["status"], "logged")


class FakeKms:
    """Signs like KMS does (DER), so the conversion to a JWS signature is tested without AWS."""

    def __init__(self):
        self.key = ec.generate_private_key(ec.SECP256R1())

    def get_public_key(self, KeyId):
        return {"PublicKey": self.key.public_key().public_bytes(serialization.Encoding.DER,
                                                                 serialization.PublicFormat.SubjectPublicKeyInfo)}

    def sign(self, KeyId, Message, MessageType, SigningAlgorithm):
        assert (MessageType, SigningAlgorithm) == ("RAW", "ECDSA_SHA_256")
        return {"Signature": self.key.sign(Message, ec.ECDSA(hashes.SHA256()))}


class KmsSignerTests(unittest.TestCase):
    def test_kms_signed_tokens_verify(self):
        signer = ot.KmsSigner(FakeKms(), "alias/test")
        now = int(time.time())
        token = signer.sign({"iss": ISSUER, "aud": AUDIENCE, "sub": "c", "scope": "preferences:read", "actor_type": "agent",
                             "iat": now, "exp": now + 60, "jti": "j"})
        claims = ot.verify_access_token(token, [signer.public_jwk()], issuer=ISSUER, audience=AUDIENCE)
        self.assertEqual(claims["sub"], "c")


class StoreContract:
    """Run against MemoryClientStore and, with moto, DynamoClientStore."""

    def test_create_get_save_and_stale(self):
        c = oc.Client(entity_id="e1", acted_for="e1", actor_type="agent")
        self.clients.create(c)
        with self.assertRaises(oc.ClientExists):
            self.clients.create(oc.Client(entity_id="e1", acted_for="e1", actor_type="agent"))
        a, b = self.clients.get("e1"), self.clients.get("e1")
        a.status = "mfa_enrolled"
        self.clients.save(a)
        b.status = "revoked"
        with self.assertRaises(oc.StaleClient):
            self.clients.save(b)
        self.assertEqual(self.clients.get("e1").status, "mfa_enrolled")
        self.assertIsNone(self.clients.get("missing"))

    def test_jti_is_claimed_once(self):
        self.assertTrue(self.clients.claim_jti("c:j1", 2_000_000_000))
        self.assertFalse(self.clients.claim_jti("c:j1", 2_000_000_000))
        self.assertTrue(self.clients.claim_jti("c:j2", 2_000_000_000))


class MemoryStoreTests(StoreContract, unittest.TestCase):
    def setUp(self):
        self.clients = oc.MemoryClientStore()


@unittest.skipIf(boto3 is None, "needs boto3 and moto")
class DynamoStoreTests(StoreContract, unittest.TestCase):
    def setUp(self):
        self.mock = mock_aws()
        self.mock.start()
        ddb = boto3.client("dynamodb", region_name="us-east-1")
        oc.create_table(ddb, "clients")
        self.clients = oc.DynamoClientStore(ddb, "clients")

    def tearDown(self):
        self.mock.stop()


@unittest.skipIf(boto3 is None, "needs boto3 and moto")
class DynamoOnboardingTests(OnboardingTests, TokenTests):
    """The same onboarding and token tests, with the clients on (mocked) DynamoDB."""

    def make_store(self):
        self.mock = mock_aws()
        self.mock.start()
        self.addCleanup(self.mock.stop)
        ddb = boto3.client("dynamodb", region_name="us-east-1")
        oc.create_table(ddb, "clients")
        return oc.DynamoClientStore(ddb, "clients")


@unittest.skipIf(boto3 is None, "needs boto3 and moto")
class KmsSealerTests(unittest.TestCase):
    def test_roundtrip_and_context_binding(self):
        with mock_aws():
            kms = boto3.client("kms", region_name="us-east-1")
            key_id = kms.create_key()["KeyMetadata"]["KeyId"]
            sealer = ob.KmsSealer(kms, key_id)
            token = sealer.seal(b"totp-secret", "client-a")
            self.assertEqual(sealer.unseal(token, "client-a"), b"totp-secret")
            with self.assertRaises(Exception):
                sealer.unseal(token, "client-b")


if __name__ == "__main__":
    unittest.main()
