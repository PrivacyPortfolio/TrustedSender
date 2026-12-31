"""Signing in with a passkey: who can set one up, what a stranger can try, and what the token is good for. The device is made up; the library
that checks what it signs is the real one."""
import base64
import hashlib
import json
import os
import sys
import unittest
from unittest import mock

import boto3
import cbor2
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from moto import mock_aws

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))
import authorizer  # noqa: E402
import dynamodb_store  # noqa: E402
import idmint  # noqa: E402
import oauth_clients as oc  # noqa: E402
import oauth_tokens as ot  # noqa: E402
import registry as rg  # noqa: E402
import sign_in  # noqa: E402
import trusted_sender_service as tss  # noqa: E402

DICT_PATH = os.path.join(HERE, "..", "..", "data-dictionary", "dictionary.source.json")
with open(DICT_PATH, encoding="utf-8") as f:
    D = json.load(f)
SITE, ISSUER, AUDIENCE = "https://www.host.example", "https://api.host.example", "https://api.host.example/trusted-sender"
NOW = 1_796_000_000


def b64(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


class Device:
    """What a phone does: makes a key for one site and signs that site's challenges."""

    def __init__(self, site="host.example", origin=SITE, unlocked=True, counts=False):
        self.key, self.id = ec.generate_private_key(ec.SECP256R1()), os.urandom(16)
        self.site, self.origin, self.unlocked, self.counts, self.count, self.user = site, origin, unlocked, counts, 0, None

    def _data(self, extra=b"", flags=0):
        self.count += self.counts
        return hashlib.sha256(self.site.encode()).digest() + bytes([flags | 1 | (4 if self.unlocked else 0)]) + self.count.to_bytes(4, "big") + extra

    def _said(self, kind, challenge):
        return json.dumps({"type": kind, "challenge": challenge, "origin": self.origin, "crossOrigin": False}).encode()

    def make(self, options):
        self.user = options["user"]["id"]
        n = self.key.public_key().public_numbers()
        cose = cbor2.dumps({1: 2, 3: -7, -1: 1, -2: n.x.to_bytes(32, "big"), -3: n.y.to_bytes(32, "big")})
        data = self._data(bytes(16) + len(self.id).to_bytes(2, "big") + self.id + cose, flags=0x40)
        return {"id": b64(self.id), "rawId": b64(self.id), "type": "public-key", "clientExtensionResults": {}, "response": {
            "clientDataJSON": b64(self._said("webauthn.create", options["challenge"])),
            "attestationObject": b64(cbor2.dumps({"fmt": "none", "attStmt": {}, "authData": data}))}}

    def answer(self, options, user=None):
        data, said = self._data(), self._said("webauthn.get", options["challenge"])
        return {"id": b64(self.id), "rawId": b64(self.id), "type": "public-key", "clientExtensionResults": {}, "response": {
            "clientDataJSON": b64(said), "authenticatorData": b64(data), "userHandle": user or self.user,
            "signature": b64(self.key.sign(data + hashlib.sha256(said).digest(), ec.ECDSA(hashes.SHA256())))}}


class Base(unittest.TestCase):
    def stores(self):
        return oc.MemoryClientStore(), rg.MemoryItems(), tss.MemoryStore()

    def setUp(self):
        self.now = NOW
        self.clients, items, self.log = self.stores()
        self.people, self.signer, self.system = rg.Registry(items, b"k"), ot.LocalSigner(), idmint.mint_entity_id()
        self.service = tss.TrustedSenderService(D, self.log, None, tss.MemoryRepresentations(), clock=lambda: int(self.now * 1000))
        tokens = ot.TokenService(self.clients, self.signer, issuer=ISSUER, audience=AUDIENCE, token_url=ISSUER + "/oauth/token", clock=lambda: self.now)
        self.s = sign_in.SignIns(self.clients, self.people, self.service, tokens, self.system, [SITE, "https://app.host.example"], clock=lambda: self.now)
        self.ts = self.people.add_trusted_sender("accepted")
        self.entity = self.people.entity_of(self.ts)

    def post(self, path, method="POST", raw=None, **body):
        out = sign_in.handle({"requestContext": {"http": {"method": method, "path": path}}, "body": json.dumps(body) if raw is None else raw}, self.s)
        return out["statusCode"], json.loads(out["body"])

    def set_up(self, device, ticket=None):
        ticket = ticket or self.s.tickets.make(self.ts)
        status, options = self.post("/sign-in/setup/start", ticket=ticket)
        return self.post("/sign-in/setup/finish", ticket=ticket, credential=device.make(options)) if status == 200 else (status, options)

    def sign_in(self, device, **kw):
        return self.post("/sign-in/finish", credential=device.answer(self.post("/sign-in/start")[1], **kw))

    def allowed(self, token):
        return authorizer.authorize("Bearer " + token, clients=self.clients, jwks=[self.signer.public_jwk()], issuer=ISSUER, audience=AUDIENCE, now_s=self.now,
                                    people=rg.Directory(self.people.items))

    def events(self):
        return [e for e in self.log._events.values() if e["type"] == "ClientChanged"]

    REFUSED = (401, {"error": "sign_in_failed"})


class SettingUp(Base):
    def test_from_the_ticket_to_a_token_that_the_authorizer_takes(self):
        device = Device()
        self.assertEqual(self.set_up(device), (200, {"ok": True}))
        status, answer = self.sign_in(device)
        self.assertEqual((status, answer["token_type"], answer["scope"]), (200, "Bearer", "preferences:read preferences:write"))
        context, why = self.allowed(answer["access_token"])
        self.assertEqual((why, context), ("ok", {"entity_id": self.entity, "actor_type": "human", "acted_for": self.entity, "scopes": "preferences:read preferences:write"}))

    def test_they_hold_their_own_side_and_nothing_of_the_hosts(self):
        self.set_up(Device())
        me, host = tss.Principal(self.entity, "human"), idmint.mint_entity_id()
        self.assertIn("set-preferences", self.service.held_decisions(me, self.entity))
        self.assertEqual(self.service.held_decisions(me, host), set())
        self.assertFalse({"policy:write", "policy:read", "classify:run"} & set(self.clients.get(self.entity).scopes))

    def test_it_is_logged_where_the_trusted_sender_sees_it_and_without_the_passkey(self):
        device = Device()
        self.set_up(device)
        [event] = self.events()
        self.assertEqual((tss.about(event), event["evidence"]["change"]), (self.entity, "onboarded"))
        self.assertNotIn(b64(device.id), json.dumps(event))
        self.assertEqual(tss.public_projection(D, event)["evidence"], {"change": "onboarded", "scopes": sorted(sign_in.SCOPES)})

    def test_nothing_about_them_goes_to_the_device(self):
        self.people.bind("ann@shop.example", self.ts, added_by="registration-form")
        options = self.post("/sign-in/setup/start", ticket=self.s.tickets.make(self.ts))[1]
        self.assertNotIn("ann", json.dumps(options))
        self.assertEqual((options["rp"]["id"], options["authenticatorSelection"]["userVerification"], options["authenticatorSelection"]["residentKey"]),
                         ("host.example", "required", "required"))

    def test_a_ticket_works_once_for_half_an_hour(self):
        ticket = self.s.tickets.make(self.ts)
        self.now += sign_in.CHALLENGE_LIFETIME_S
        self.assertEqual(self.set_up(Device(), ticket)[0], 200)
        self.assertEqual(self.set_up(Device(), ticket), self.REFUSED)
        with self.assertRaises(sign_in.Refused):
            self.s.tickets.use(ticket)
        other = self.people.add_trusted_sender("accepted")
        late = self.s.tickets.make(other)
        self.now += 30 * 60
        self.assertEqual(self.set_up(Device(), late), self.REFUSED)
        for guess in ("guess", "", None, 5, ["x"]):
            self.assertEqual(self.set_up(Device(), guess or "?"), self.REFUSED)
        self.assertNotIn(ticket, json.dumps([str(v) for v in getattr(self.people.items, "items", {}).items()]))

    def test_a_second_ticket_lets_nobody_in_beside_them(self):
        """Whoever reads the mailbox can get a ticket. It is worth nothing while there is a passkey."""
        early, mine = self.s.tickets.make(self.ts), Device()
        options = self.post("/sign-in/setup/start", ticket=early)[1]          # begun before, finished after
        self.set_up(mine)
        thief = Device()
        self.assertEqual(self.set_up(thief), self.REFUSED)
        self.assertEqual(self.post("/sign-in/setup/finish", ticket=early, credential=thief.make(options)), self.REFUSED)
        self.assertEqual((len(self.clients.get(self.entity).passkeys), len(self.events())), (1, 1))
        self.assertEqual(self.sign_in(mine)[0], 200)

    def test_only_an_accepted_registration_can_set_one_up(self):
        for status in ("pending", "suspended", "revoked"):
            who = self.people.add_trusted_sender(status)
            self.assertEqual(self.set_up(Device(), self.s.tickets.make(who)), self.REFUSED, status)
        self.assertEqual(self.events(), [])

    def test_a_ticket_of_somebody_else_does_not_finish_mine(self):
        other = self.people.add_trusted_sender("accepted")
        options = self.post("/sign-in/setup/start", ticket=self.s.tickets.make(self.ts))[1]
        self.assertEqual(self.post("/sign-in/setup/finish", ticket=self.s.tickets.make(other), credential=Device().make(options)), self.REFUSED)

    def test_a_device_that_was_not_unlocked_or_another_site_is_refused(self):
        for device in (Device(unlocked=False), Device(origin="https://evil.example"), Device(site="evil.example"), Device(origin="http://www.host.example")):
            self.assertEqual(self.set_up(device), self.REFUSED)
        self.assertIsNone(self.clients.get(self.entity))
        self.assertEqual(self.events(), [])


class Recovering(Base):
    def setUp(self):
        super().setUp()
        self.old, self.new = Device(), Device()
        self.set_up(self.old)

    def recover(self, device=None):
        return self.set_up(device or self.new, self.s.tickets.make(self.ts, again=True))

    def test_the_new_one_works_and_every_earlier_one_and_its_tokens_end(self):
        token = self.sign_in(self.old)[1]["access_token"]
        self.now += 5
        self.assertEqual(self.recover(), (200, {"ok": True}))
        self.assertEqual(self.sign_in(self.old), self.REFUSED)
        self.assertEqual(self.allowed(token), (None, "before_recovery"))
        fresh = self.sign_in(self.new)[1]["access_token"]
        self.assertEqual(self.allowed(fresh)[1], "ok")
        self.now += 5
        self.recover(Device())
        self.assertEqual(self.sign_in(self.new), self.REFUSED)

    def test_they_see_it_and_a_hold_begins(self):
        self.assertEqual(self.clients.get(self.entity).held_until_ms(), 0)
        self.recover()
        self.assertEqual([e["evidence"]["change"] for e in self.events()], ["onboarded", "recovered"])
        self.assertEqual(self.clients.get(self.entity).held_until_ms(), self.now * 1000 + 3 * 86_400_000)

    def test_somebody_who_never_had_one_is_not_held(self):
        other = self.people.add_trusted_sender("accepted")
        self.assertEqual(self.set_up(self.new, self.s.tickets.make(other, again=True))[0], 200)
        self.assertEqual(self.clients.get(self.people.entity_of(other)).held_until_ms(), 0)

    def test_the_ticket_from_confirming_still_replaces_nothing(self):
        self.assertEqual(self.set_up(self.new), self.REFUSED)
        self.assertEqual(self.sign_in(self.old)[0], 200)

    def test_two_at_the_same_time(self):
        real = self.clients.save

        def behind(client):
            real(self.clients.get(self.entity))
            real(client)
        self.clients.save = behind
        self.assertEqual(self.recover(), self.REFUSED)
        self.assertEqual(self.sign_in(self.old)[0], 200)

    def test_a_registration_that_ends_ends_tokens_already_given(self):
        token = self.sign_in(self.old)[1]["access_token"]
        self.people.set_status(self.ts, "suspended")
        self.assertEqual(self.allowed(token)[0]["standing"], "suspended")
        self.people.set_status(self.ts, "revoked")
        self.assertEqual(self.allowed(token), (None, "registration_not_active"))


class RecoveringOnDynamo(Recovering):
    def stores(self):
        return OnDynamo.stores(self)


class NoOneSite(Base):
    def test_a_passkey_made_on_one_site_works_on_another_of_the_hosts_and_nowhere_else(self):
        device = Device()
        self.set_up(device)
        for origin, status in (("https://app.host.example", 200), ("https://old.host.example", 401), ("https://host.example", 401)):
            device.origin = origin
            self.assertEqual(self.sign_in(device)[0], status, origin)

    def test_the_domain_can_be_named_and_every_site_has_to_be_in_it(self):
        def built(origins, domain=None):
            return sign_in.SignIns(self.clients, self.people, self.service, None, self.system, origins, domain=domain).start()["rpId"]
        self.assertEqual(built([SITE]), "host.example")
        self.assertEqual(built(["https://ts.host.example"]), "ts.host.example")
        self.assertEqual(built(["https://ts.host.example"], "host.example"), "host.example")
        for origins, domain in (([SITE, "https://other.example"], None), ([SITE], "other.example"), (["https://nothost.example"], "host.example")):
            with self.assertRaises(ValueError):
                built(origins, domain)


class SigningIn(Base):
    def setUp(self):
        super().setUp()
        self.device = Device()
        self.set_up(self.device)

    def test_an_answer_works_once_and_for_five_minutes(self):
        answer = self.device.answer(self.post("/sign-in/start")[1])
        self.assertEqual(self.post("/sign-in/finish", credential=answer)[0], 200)
        self.assertEqual(self.post("/sign-in/finish", credential=answer), self.REFUSED)
        late = self.device.answer(self.post("/sign-in/start")[1])
        self.now += sign_in.CHALLENGE_LIFETIME_S
        self.assertEqual(self.post("/sign-in/finish", credential=late), self.REFUSED)

    def test_a_challenge_we_did_not_make_or_made_for_setting_up_is_refused(self):
        other = self.people.add_trusted_sender("accepted")
        setup = self.post("/sign-in/setup/start", ticket=self.s.tickets.make(other))[1]
        for options in ({"challenge": b64(os.urandom(32))}, setup):
            self.assertEqual(self.post("/sign-in/finish", credential=self.device.answer(options)), self.REFUSED)

    def test_another_key_another_person_another_site_and_a_locked_device(self):
        copy = Device()
        copy.id, copy.user = self.device.id, self.device.user                    # knows everything but the key
        self.assertEqual(self.sign_in(copy), self.REFUSED)
        self.assertEqual(self.sign_in(self.device, user=b64(idmint.mint_entity_id().encode())), self.REFUSED)
        for what, value in (("origin", "https://evil.example"), ("site", "evil.example"), ("unlocked", False)):
            with mock.patch.object(self.device, what, value):
                self.assertEqual(self.sign_in(self.device), self.REFUSED, what)
        self.assertEqual(self.sign_in(self.device)[0], 200)

    def test_what_follows_from_the_registration(self):
        self.people.set_status(self.ts, "suspended")
        self.assertEqual(self.sign_in(self.device)[0], 200)
        self.people.set_status(self.ts, "revoked")
        self.assertEqual(self.sign_in(self.device), self.REFUSED)

    def test_a_revoked_passkey_or_client_gets_nothing_and_an_earlier_token_ends(self):
        token = self.sign_in(self.device)[1]["access_token"]
        client = self.clients.get(self.entity)
        client.passkeys[b64(self.device.id)]["revoked_at_ms"] = 1
        self.clients.save(client)
        self.assertEqual(self.sign_in(self.device), self.REFUSED)
        self.assertEqual(self.allowed(token), (None, "client_not_active"))

    def test_a_copied_passkey_that_counts_falls_behind(self):
        who, device = self.people.add_trusted_sender("accepted"), Device(counts=True)
        self.set_up(device, self.s.tickets.make(who))
        self.assertEqual([self.sign_in(device)[0] for _ in range(2)], [200, 200])
        device.count = 1
        self.assertEqual(self.sign_in(device), self.REFUSED)

    def test_rubbish_is_a_refusal_and_never_an_error(self):
        good = self.device.answer(self.post("/sign-in/start")[1])
        for bad in (None, 5, "x", [], {}, {"response": None}, {"response": {"clientDataJSON": "!"}}, {**good, "id": 5}, {**good, "id": ["x"]},
                    {**good, "response": {**good["response"], "userHandle": 7}}, {**good, "response": {**good["response"], "userHandle": "_w"}},
                    {**good, "response": {**good["response"], "clientDataJSON": b64(b"[]")}}):
            self.assertEqual(self.post("/sign-in/finish", credential=bad), self.REFUSED, bad)
        for broken in ("signature", "authenticatorData"):
            fresh = self.device.answer(self.post("/sign-in/start")[1])
            fresh["response"][broken] = "AAAA"
            self.assertEqual(self.post("/sign-in/finish", credential=fresh), self.REFUSED)
        for raw in ("", "[]", "{", "x" * 20_000, "[" * 9_000):
            self.assertEqual(self.post("/sign-in/finish", raw=raw), (400, {"error": "invalid_request"}))
        self.assertEqual(self.post("/sign-in/finish"), (400, {"error": "invalid_request"}))
        self.assertEqual((self.post("/sign-in/finish", method="GET")[0], self.post("/elsewhere")[0]), (404, 404))

    def test_without_a_site_it_says_that_it_is_not_there(self):
        self.s = None
        self.assertEqual(self.post("/sign-in/start"), (503, {"error": "sign_in_unavailable"}))

    def test_a_browser_that_asks_first_gets_an_empty_answer(self):
        self.assertEqual(sign_in.handle({"requestContext": {"http": {"method": "OPTIONS", "path": "/trusted-sender/activity"}}}, None), {"statusCode": 204, "headers": {}, "body": ""})

    def test_a_passkey_does_not_open_the_agents_door_and_the_other_way_round(self):
        client = oc.Client("ent_x", "ent_x", "agent", status="active", keys={"k": {"revoked_at_ms": None}})
        self.assertFalse(client.can_authenticate())                               # a key alone still needs its code
        self.assertEqual(self.clients.get(self.entity).active_keys(), {})


class OnDynamo:
    """The same on DynamoDB's tables."""

    def stores(self):
        aws = mock_aws()
        aws.start()
        self.addCleanup(aws.stop)
        db = boto3.client("dynamodb", region_name="us-east-1")
        oc.create_table(db, "state")
        rg.DynamoItems.create_table(db, "registry")
        return oc.DynamoClientStore(db, "state"), rg.DynamoItems(db, "registry"), tss.MemoryStore()


class SettingUpOnDynamo(OnDynamo, SettingUp):
    pass


class SigningInOnDynamo(OnDynamo, SigningIn):
    pass


@mock_aws
class AsDeployed(unittest.TestCase):
    def test_it_is_put_together_from_the_environment(self):
        db, kms = boto3.client("dynamodb", region_name="us-east-1"), boto3.client("kms", region_name="us-east-1")
        oc.create_table(db, "state")
        rg.DynamoItems.create_table(db, "registry")
        dynamodb_store.create_table(db, "events")
        key = kms.create_key(KeySpec="ECC_NIST_P256", KeyUsage="SIGN_VERIFY")["KeyMetadata"]["KeyId"]
        env = {"AWS_DEFAULT_REGION": "us-east-1", "CLIENTS_TABLE": "state", "REGISTRY_TABLE": "registry", "EVENTS_TABLE": "events", "SYSTEM_ENTITY_ID": idmint.mint_entity_id(),
               "SITE_ORIGINS": SITE + ",https://app.host.example", "TOKEN_ISSUER": ISSUER, "TOKEN_AUDIENCE": AUDIENCE, "TOKEN_URL": ISSUER + "/oauth/token", "TOKEN_SIGNING_KEY_ID": key, "DICTIONARY_PATH": DICT_PATH}
        people = rg.Registry(rg.DynamoItems(db, "registry"), b"k")
        ticket, device = sign_in.Tickets(people.items).make(people.add_trusted_sender("accepted")), Device()

        def post(path, **body):
            out = sign_in.lambda_handler({"requestContext": {"http": {"method": "POST", "path": path}}, "body": json.dumps(body)})
            self.assertEqual(out["statusCode"], 200, out)
            return json.loads(out["body"])
        with mock.patch.dict(os.environ, env), mock.patch.object(sign_in, "_sign_ins", None):
            post("/sign-in/setup/finish", ticket=ticket, credential=device.make(post("/sign-in/setup/start", ticket=ticket)))
            token = post("/sign-in/finish", credential=device.answer(post("/sign-in/start")))["access_token"]
        jwks = [ot.KmsSigner(kms, key).public_jwk()]
        env.update(TOKEN_PUBLIC_JWKS=json.dumps(jwks))
        with mock.patch.dict(os.environ, env), mock.patch.object(authorizer, "_cached", None):
            asked = {"headers": {"Authorization": "Bearer " + token}}
            self.assertTrue(authorizer.handler(asked)["isAuthorized"])
            whose = people.registration_of(authorizer.handler(asked)["context"]["entity_id"])
            people.set_status(whose, "revoked")
            self.assertEqual(authorizer.handler(asked), {"isAuthorized": False})
        self.assertEqual(authorizer.authorize("Bearer " + token, clients=oc.DynamoClientStore(db, "state"), jwks=jwks, issuer=ISSUER, audience=AUDIENCE)[1], "ok")


if __name__ == "__main__":
    unittest.main()
