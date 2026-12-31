"""Agents approved by a person: from the key to a call that works, how far each level goes, and that removing one ends it at once."""
import json
import unittest
import uuid

import boto3
import jwt
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from moto import mock_aws

import support as s
import activity
import activity_routes
import address_routes
import agent_routes
import agents
import app
import authorizer
import dynamodb_store
import oauth_clients as oc
import oauth_tokens as ot
import preference_routes
import preferences
import registered_addresses as ra
import test_request_routes as base

PATH, ISSUER, AUDIENCE = "/trusted-sender/agents", "https://api.host.example", "https://api.host.example/trusted-sender"
OWN = "ann@shop.example"


class AnAgent:
    def __init__(self, kind="EC"):
        self.key = ec.generate_private_key(ec.SECP256R1()) if kind == "EC" else ed25519.Ed25519PrivateKey.generate()
        self.alg = "ES256" if kind == "EC" else "EdDSA"
        algorithm = jwt.algorithms.ECAlgorithm if kind == "EC" else jwt.algorithms.OKPAlgorithm
        self.public = {k: v for k, v in json.loads(algorithm.to_jwk(self.key.public_key())).items() if k in ("kty", "crv", "x", "y")}
        self.private = json.loads(algorithm.to_jwk(self.key))

    def assertion(self, client_id, now):
        kid = ot.thumbprint(self.public)
        return jwt.encode({"iss": client_id, "sub": client_id, "aud": ISSUER + "/oauth/token", "iat": now, "exp": now + 60, "jti": uuid.uuid4().hex}, self.key, algorithm=self.alg, headers={"kid": kid})


class World(base.Desk):
    def __init__(self):
        super().__init__()
        self.registry.seal = ra.MemorySeal()
        self.registry.bind(OWN, self.ts, added_by="registration-form", link_status="confirmed")
        self.clients, self.signer = oc.MemoryClientStore(), ot.LocalSigner()
        self.tokens = ot.TokenService(self.clients, self.signer, issuer=ISSUER, audience=AUDIENCE, token_url=ISSUER + "/oauth/token", clock=lambda: self.clock.ms / 1000)
        self.agents = self.deps.agents = agents.Agents(self.service, self.items, self.clients, self.reps, self.org, self.system, self.clock, self.registry)
        self.deps.addresses = ra.RegisteredAddresses(self.service, self.registry, self.org, self.system, self.clock)
        self.deps.activity = activity.Activity(self.service, self.store, s.DICTIONARY, self.org, self.system, self.clock, self.registry, self.desk)
        self.deps.preferences = preferences.Preferences(self.service, self.items, s.DICTIONARY, self.org, self.registry, clock_ms=self.clock, sleep=lambda x: None)
        self.router = s.Router([*base.request_routes.OPERATIONS, *agent_routes.OPERATIONS, *address_routes.OPERATIONS, *activity_routes.OPERATIONS, *preference_routes.OPERATIONS], self.deps)

    def approve(self, who, agent, **more):
        return self.req(who, "POST", PATH, {"key": agent.public, **more})

    def change(self, who, agent_id, access):
        return self.req(who, "PUT", f"{PATH}/{agent_id}", {"access": access})

    def names(self, who, **query):
        return [(a["name"], a["access"]) for a in self.req(who, "GET", PATH, query=query).body["agents"]]

    def token(self, agent, agent_id):
        return self.tokens.issue({"grant_type": "client_credentials", "client_assertion_type": ot.CLIENT_ASSERTION_TYPE,
                                  "client_assertion": agent.assertion(agent_id, self.clock.ms // 1000)})["access_token"]

    def with_token(self, token, method, path, body=None, headers=None):
        """As it goes through the authorizer: status, code or body."""
        context, why = authorizer.authorize("Bearer " + token, clients=self.clients, jwks=[self.signer.public_jwk()], issuer=ISSUER, audience=AUDIENCE, now_s=self.clock.ms / 1000,
                                            people=s.rg.Directory(self.registry.items))
        if context is None:
            return 401, why
        event = s.api_event(method, path, entity=context["entity_id"], body=body, headers=headers)
        event["requestContext"]["authorizer"]["lambda"] = context
        self.clock.ms += 10
        out = self.router.handle(event)
        answer = json.loads(out["body"])
        return out["statusCode"], answer.get("code") or answer


class Approving(unittest.TestCase):
    def setUp(self):
        self.w = World()

    def test_an_agent_that_reads(self):
        for kind in ("EC", "OKP"):
            agent = AnAgent(kind)
            r = self.w.approve("sender", agent, name="Reader")
            self.assertEqual((r.status, r.body["access"], r.body["name"]), (200, "read", "Reader"))
            token = self.w.token(agent, r.body["agentId"])
            for path in ("/trusted-sender/activity", "/trusted-sender/preferences"):
                self.assertEqual(self.w.with_token(token, "GET", path)[0], 200, path)
            self.assertEqual(self.w.with_token(token, "GET", "/trusted-sender/addresses"), (403, "forbidden"))
            self.assertEqual(self.w.with_token(token, "PUT", "/trusted-sender/preferences/replies", {"value": "any"}), (403, "insufficient_scope"))

    def test_an_agent_that_manages_and_only_that_side(self):
        agent = AnAgent()
        token = self.w.token(agent, self.w.approve("sender", agent, access="manage").body["agentId"])
        self.assertEqual([a["address"] for a in self.w.with_token(token, "GET", "/trusted-sender/addresses")[1]["addresses"]], [OWN])
        self.assertEqual(self.w.with_token(token, "PUT", "/trusted-sender/preferences/replies", {"value": "any"})[0], 200)
        self.assertIn(self.w.with_token(token, "POST", "/trusted-sender/action", {"action": "RequestTask", "parameters": {"task": "x"}}, {"Idempotency-Key": "k"})[0], (200, 201, 202))
        self.assertEqual(self.w.req("sender2", "GET", "/trusted-sender/preferences").body["preferences"]["replies"]["set"], False)

    def test_no_level_reaches_the_hosts_mail_or_lets_an_agent_add_another(self):
        for role, scopes in agents.LEVELS.values():
            decisions = set(s.DICTIONARY["representation"]["roles"][role])
            self.assertFalse({"manage-representatives", "change-mail-policy", "release-message", "close-registration"} & decisions)
            self.assertLessEqual(set(scopes), {"preferences:read", "preferences:write"})
        agent, other = AnAgent(), AnAgent()
        agent_id = self.w.approve("sender", agent, access="manage").body["agentId"]
        token = self.w.token(agent, agent_id)
        self.assertEqual(self.w.with_token(token, "POST", PATH, {"key": other.public}), (403, "a_person_decides"))
        self.assertEqual(self.w.with_token(token, "PUT", f"{PATH}/{agent_id}", {"access": "read"}), (403, "a_person_decides"))
        lesser = (self.w.client("manager"), "human", self.w.org)                    # a person, but not one who may
        self.assertEqual(self.w.approve(lesser, other).body["code"], "forbidden")
        ours = self.w.approve("owner", other).body["agentId"]
        self.assertEqual(self.w.change(lesser, ours, "none").body["code"], "forbidden")
        self.assertTrue(self.w.clients.get(ours).can_authenticate())

    def test_removing_ends_a_token_that_was_already_given(self):
        agent = AnAgent()
        agent_id = self.w.approve("sender", agent, access="manage").body["agentId"]
        token = self.w.token(agent, agent_id)
        self.assertEqual(self.w.change("sender", agent_id, "none").body["access"], "none")
        self.assertEqual(self.w.with_token(token, "GET", "/trusted-sender/activity"), (401, "client_not_active"))
        with self.assertRaises(ot.OAuthError):
            self.w.token(agent, agent_id)
        self.assertEqual(self.w.reps.roles(agent_id, self.w.sender, self.w.clock.ms + 1), set())
        self.assertEqual(self.w.change("sender", agent_id, "read").body["code"], "removed")
        self.assertEqual(self.w.change("sender", agent_id, "none").status, 200)
        self.assertEqual(len(self.w.events("RepresentativeChanged")), 2)
        again = self.w.approve("sender", agent)
        self.assertEqual((again.status, again.body["agentId"] != agent_id), (200, True))

    def test_changing_what_it_may_do_counts_for_tokens_already_given(self):
        agent = AnAgent()
        agent_id = self.w.approve("sender", agent, access="manage").body["agentId"]
        token = self.w.token(agent, agent_id)
        self.w.change("sender", agent_id, "read")
        self.assertEqual(self.w.with_token(token, "PUT", "/trusted-sender/preferences/replies", {"value": "any"}), (403, "insufficient_scope"))
        self.assertEqual(self.w.with_token(token, "GET", "/trusted-sender/addresses"), (403, "forbidden"))
        self.w.change("sender", agent_id, "manage")
        self.assertEqual(self.w.with_token(self.w.token(agent, agent_id), "GET", "/trusted-sender/addresses")[0], 200)
        self.w.change("sender", agent_id, "manage")
        self.assertEqual([e["evidence"]["change"] for e in self.w.events("RepresentativeChanged")], ["added", "role-changed", "role-changed"])

    def test_nobody_reaches_the_agents_of_somebody_else(self):
        agent_id = self.w.approve("sender", AnAgent(), name="mine").body["agentId"]
        for who in ("sender2", "owner"):
            self.assertEqual(self.w.change(who, agent_id, "none").body["code"], "unknown_agent")
            self.assertEqual(self.w.names(who), [])
        self.assertEqual(self.w.names("owner", trusted_sender=self.w.ts), [("mine", "read")])
        self.assertEqual(self.w.req("sender2", "GET", PATH, query={"trusted_sender": self.w.ts}).body["code"], "forbidden")
        self.assertEqual(self.w.change("sender", s.idmint.mint_entity_id(), "none").status, 404)
        self.assertEqual(self.w.change("sender", self.w.sender, "none").status, 404)

    def test_the_host_approves_its_own_in_the_same_way(self):
        agent = AnAgent()
        token = self.w.token(agent, self.w.approve("owner", agent, access="manage", name="ours").body["agentId"])
        self.assertEqual(self.w.with_token(token, "GET", "/trusted-sender/activity")[0], 200)
        self.assertEqual(self.w.names("owner"), [("ours", "manage")])

    def test_it_is_in_their_activity_and_no_name_key_or_id_is(self):
        agent = AnAgent()
        agent_id = self.w.approve("sender", agent, name="Secretary").body["agentId"]
        self.w.change("sender", agent_id, "none")
        items = [e for e in self.w.req("sender", "GET", "/trusted-sender/activity").body["items"] if e["type"] != "RecordAccessed"]
        self.assertEqual([(e["type"], e["evidence"]["change"]) for e in items],
                         [("ClientChanged", "removed"), ("RepresentativeChanged", "removed"), ("ClientChanged", "onboarded"), ("RepresentativeChanged", "added")])
        self.assertNotIn(agent_id, json.dumps(items))
        self.assertEqual({e["evidence"]["clientId"] for e in self.w.events("ClientChanged")}, {agent_id})      # the Host can tell which one
        self.assertNotIn("Secretary", json.dumps(list(self.w.store._events.values())) + json.dumps(self.w.logs))
        self.assertEqual([e["type"] for e in self.w.req("sender2", "GET", "/trusted-sender/activity").body["items"]], ["RecordAccessed"])

    def test_after_a_recovery_nobody_is_let_in_for_three_days_and_anybody_can_be_put_out(self):
        kept, gone = (self.w.approve("sender", AnAgent(), access="manage").body["agentId"] for _ in range(2))
        me = oc.Client(self.w.sender, self.w.sender, "human", status="active", recovered_at_ms=self.w.clock.ms)
        self.w.clients.create(me)
        self.assertEqual(self.w.approve("sender", AnAgent()).body["code"], "recently_recovered")
        self.assertEqual(self.w.change("sender", kept, "read").status, 200)
        self.assertEqual(self.w.change("sender", kept, "manage").body["code"], "recently_recovered")
        self.assertEqual(self.w.change("sender", gone, "none").status, 200)
        self.assertEqual(self.w.approve("sender2", AnAgent()).status, 200)
        self.w.clock.ms += oc.HOLD_MS
        self.assertEqual(self.w.change("sender", kept, "manage").status, 200)
        self.assertEqual(self.w.approve("sender", AnAgent()).status, 200)

    def test_what_follows_from_the_registration_counts_for_agents_too(self):
        agent = AnAgent()
        token = self.w.token(agent, self.w.approve("sender", agent, access="manage").body["agentId"])
        self.w.registry.set_status(self.w.ts, "suspended")
        for path in ("/trusted-sender/activity", "/trusted-sender/addresses", "/trusted-sender/requests"):
            self.assertEqual(self.w.with_token(token, "GET", path)[0], 200, path)
        self.assertEqual(self.w.with_token(token, "PUT", "/trusted-sender/preferences/replies", {"value": "any"}), (403, "registration_suspended"))
        status, asked = self.w.with_token(token, "POST", "/trusted-sender/action", {"action": "RequestTask", "parameters": {"task": "x"}}, {"Idempotency-Key": "k"})
        self.assertLess(status, 300)
        self.assertEqual(self.w.with_token(token, "POST", f"/trusted-sender/requests/{asked['requestId']}/status", {"status": "withdrawn"})[0], 200)
        self.w.registry.set_status(self.w.ts, "revoked")
        self.assertEqual(self.w.with_token(token, "GET", "/trusted-sender/activity"), (401, "registration_not_active"))

    def test_a_key_that_must_not_be_here(self):
        agent = AnAgent()
        r = self.w.req("sender", "POST", PATH, {"key": agent.private})
        self.assertEqual((r.status, r.body["code"]), (400, "private_key"))
        self.assertNotIn(agent.private["d"], json.dumps([r.body, self.w.logs, [str(i) for i in self.w.items.items.values()]]))
        more = self.w.req("sender", "POST", PATH, {"key": {**agent.public, "note": "x", "kid": "mine"}}).body["agentId"]
        [kept] = self.w.clients.get(more).keys.values()
        self.assertEqual(kept["jwk"], agent.public)
        for key in (None, "x", {}, [], {"kty": "RSA", "n": "AQAB", "e": "AQAB"}, {**agent.public, "x": "AA"}):
            self.assertEqual(self.w.req("sender", "POST", PATH, {"key": key}).body["code"], "bad_key", key)

    def test_what_else_is_refused(self):
        agent = AnAgent()
        for more in ({"access": "none"}, {"access": "owner"}, {"access": ["read"]}, {"name": 5}, {"name": "x" * 61}, {"name": "a\nb"}, {"role": "owner"}, {"entity": self.w.sender2}):
            self.assertEqual(self.w.approve("sender", agent, **more).body["code"], "invalid_request", more)
        agent_id = self.w.approve("sender", agent).body["agentId"]
        self.assertEqual(self.w.approve("sender", agent, access="manage").body["code"], "already_approved")
        self.assertEqual(self.w.approve("sender", agent).body["agentId"], agent_id)
        self.assertEqual(self.w.change("sender", agent_id, "all").body["code"], "invalid_request")
        self.assertEqual(self.w.change("sender", agent_id, ["read"]).body["code"], "invalid_request")
        self.assertEqual(self.w.change("sender", "x", "read").status, 404)
        for _ in range(agents.MAX_AGENTS - 1):
            self.assertEqual(self.w.approve("sender", AnAgent()).status, 200)
        self.assertEqual(self.w.approve("sender", AnAgent()).body["code"], "too_many_agents")
        self.w.change("sender", agent_id, "none")
        self.assertEqual(self.w.approve("sender", AnAgent()).status, 200)
        self.w.deps.agents = None
        self.assertEqual(self.w.req("sender", "GET", PATH).body["code"], "agents_unavailable")


@mock_aws
class AsDeployed(unittest.TestCase):
    def test_on_the_stores_that_the_api_uses(self):
        ddb = boto3.client("dynamodb", region_name="us-east-1")
        dynamodb_store.create_table(ddb, "events")
        oc.create_table(ddb, "state")
        for table in ("registry", "requests"):
            s.rg.DynamoItems.create_table(ddb, table)
        people, clock = s.rg.Registry(s.rg.DynamoItems(ddb, "registry"), b"k"), s.Clock()
        host, system = s.idmint.mint_entity_id(), s.idmint.mint_entity_id()
        me = people.entity_of(people.add_trusted_sender("accepted"))
        router = app.build_router(app.build_deps(ddb=ddb, s3=None, events_table="events", state_table="state", bucket="-", dictionary=s.DICTIONARY, clock=clock,
                                                 log=lambda line: None, requests_table="requests", owner=host, system=system, registry=people))

        def call(method, path, body=None):
            clock.ms += 10
            out = router.handle(s.api_event(method, path, entity=me, actor_type="human", scopes="preferences:read preferences:write", body=body))
            return out["statusCode"], json.loads(out["body"])
        status, agent = call("POST", PATH, {"key": AnAgent().public, "access": "manage", "name": "a"})
        self.assertEqual((status, call("GET", PATH)[1]), (200, {"agents": [agent]}))
        self.assertTrue(oc.DynamoClientStore(ddb, "state").get(agent["agentId"]).can_authenticate())
        self.assertEqual(call("PUT", f"{PATH}/{agent['agentId']}", {"access": "none"})[1]["access"], "none")
        self.assertFalse(oc.DynamoClientStore(ddb, "state").get(agent["agentId"]).can_authenticate())


class Stopped(unittest.TestCase):
    """Something fails halfway. The second try finishes it, and in between nobody can do more than was decided."""

    def setUp(self):
        self.w = World()

    def steps(self, act, check):
        """Fail at the first call to a store, then at the second, and so on, until it gets through."""
        targets = [(self.w.service, "process_event"), (self.w.reps, "add"), (self.w.reps, "end"), (self.w.clients, "save"), (self.w.clients, "create")]
        for n in range(1, 20):
            count, real = [0], [(o, name, getattr(o, name)) for o, name in targets]

            def failing(f):
                def run(*a, **k):
                    count[0] += 1
                    if count[0] == n:
                        raise OSError
                    return f(*a, **k)
                return run
            for o, name, f in real:
                setattr(o, name, failing(f))
            r = act()
            for o, name, f in real:
                setattr(o, name, f)
            if r.status == 200:
                return n
            self.assertEqual(r.status, 500)
            check()
        self.fail("it never got through")

    def test_approving(self):
        agent = AnAgent()
        n = self.steps(lambda: self.w.approve("sender", agent, name="a"), lambda: self.assertEqual(self.w.names("sender"), []))
        self.assertGreater(n, 4)
        self.assertEqual(self.w.names("sender"), [("a", "read")])
        self.assertEqual(len(self.w.events("ClientChanged")), 1)

    def test_one_that_stopped_and_was_then_asked_with_less(self):
        agent = AnAgent()
        create, self.w.clients.create = self.w.clients.create, None
        self.assertEqual(self.w.approve("sender", agent, access="manage").status, 500)
        self.w.clients.create = create
        agent_id = self.w.approve("sender", agent).body["agentId"]
        self.assertEqual(self.w.reps.roles(agent_id, self.w.sender, self.w.clock.ms), {"viewer"})

    def test_less_and_none(self):
        for access, roles in (("read", {"viewer"}), ("none", set())):
            agent = AnAgent()
            agent_id = self.w.approve("sender", agent, access="manage").body["agentId"]
            token = self.w.token(agent, agent_id)
            out = []

            def check():
                got = self.w.with_token(token, "GET", "/trusted-sender/activity")[0]
                out.append(got)
                self.assertFalse(access == "none" and self.w.clients.get(agent_id).status == "revoked" and got == 200)
            self.steps(lambda: self.w.change("sender", agent_id, access), check)
            self.assertEqual(self.w.reps.roles(agent_id, self.w.sender, self.w.clock.ms), roles)
            self.assertEqual(self.w.with_token(token, "GET", "/trusted-sender/addresses")[0], 403 if access == "read" else 401)
            if access == "none":
                self.assertEqual(out[1:], [401] * len(out[1:]))                       # the very first thing it does is shut it out

    def test_two_people_at_the_same_time(self):
        agent_id = self.w.approve("sender", AnAgent()).body["agentId"]
        real = self.w.clients.save

        def behind(client):
            other = self.w.clients.get(agent_id)
            real(other)
            real(client)
        self.w.clients.save = behind
        self.assertEqual(self.w.change("sender", agent_id, "manage").body["code"], "at_the_same_time")


if __name__ == "__main__":
    unittest.main()
