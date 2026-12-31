"""The router and the policy operations, end to end in memory: real processor, real dictionary, real authorization."""
import json
import unittest

import support as s
from support import ADDRESSES, CONNECTION, HANDLING, World
import policy_adapter as pa
from api_router import ApiError, Operation, Response


class AuthorizationTests(unittest.TestCase):
    def setUp(self):
        self.w = World()
        self.owner, self.manager, self.viewer, self.stranger = (self.w.client("owner"), self.w.client("manager"),
                                                                self.w.client("viewer"), self.w.client())

    def test_the_owner_decides_and_it_is_logged(self):
        r = self.w.put(self.owner, "handling", HANDLING)
        self.assertEqual((r.status, r.body["status"], r.body["applied"]), (202, "logged", False))
        sha = pa.digest(pa.HandlingPolicy())
        self.assertEqual((r.headers["ETag"], r.body["etag"]), (f'"{sha}"', sha))
        self.assertEqual(r.headers["Location"], f"/trusted-sender/policy/handling?acted_for={self.w.org}")
        [event] = self.w.events(pa.CHANGED)
        self.assertEqual((event["event_id"], event["actor"], event["acted_for"]), (r.body["event_id"], self.owner, self.w.org))
        self.assertEqual((event["evidence"]["policyKind"], event["evidence"]["toSha256"]), ("handling", sha))
        self.assertNotIn("fromSha256", event["evidence"])
        self.assertEqual((event["agent_protocol"], event["agent_id"]), ("oauth2-private-key-jwt", self.owner))
        self.assertEqual(self.w.specs.get("handling", sha), pa.canonical_json(pa.HandlingPolicy()))
        self.assertEqual(self.w.heads.get(self.w.org, "handling"), {"event_id": event["event_id"], "sha256": sha})

    def test_only_the_owner_may_change_or_read_policy(self):
        for who in (self.manager, self.viewer, self.stranger):
            r = self.w.put(who, "handling", HANDLING)
            self.assertEqual((r.status, r.body["code"]), (403, "forbidden"))
            self.assertEqual(self.w.get(who, "handling").status, 403)
        self.assertEqual(self.w.events(pa.CHANGED), [])
        self.assertIsNone(self.w.specs.get("handling", pa.digest(pa.HandlingPolicy())))   # nothing stored either
        self.assertIsNone(self.w.heads.get(self.w.org, "handling"))

    def test_an_agent_cannot_replace_the_address_lists_whatever_its_role(self):
        r = self.w.put(self.owner, "addresses", ADDRESSES, actor_type="agent")
        self.assertEqual((r.status, r.body["code"]), (403, "request_needed"))
        self.assertEqual((self.w.events(pa.CHANGED), self.w.heads.get(self.w.org, "addresses")), ([], None))
        self.assertEqual(self.w.put(self.manager, "addresses", ADDRESSES, actor_type="agent").body["code"], "forbidden")
        self.assertEqual(self.w.put(self.owner, "addresses", ADDRESSES, actor_type="human").status, 202)

    def test_refusal_comes_before_any_detail_about_the_policy(self):
        self.w.put(self.owner, "handling", HANDLING)
        # a stranger learns nothing: same answer for an invalid policy, a stale ETag and a valid one
        for spec, kw in (({"onBlock": "explode"}, {}), (HANDLING, {"if_none_match": False, "if_match": '"' + "0" * 64 + '"'}), (HANDLING, {})):
            r = self.w.put(self.stranger, "handling", spec, **kw)
            self.assertEqual((r.status, r.body["code"]), (403, "forbidden"))

    def test_a_system_principal_cannot_use_the_api(self):
        r = self.w.put(self.owner, "handling", HANDLING, actor_type="system")
        self.assertEqual(r.status, 403)

    def test_scopes_are_checked_first(self):
        for scopes in ("preferences:read", "policy:read", ""):
            r = self.w.put(self.owner, "handling", HANDLING, scopes=scopes)
            self.assertEqual((r.status, r.body["code"]), (403, "insufficient_scope"))
            self.assertEqual(r.headers["WWW-Authenticate"], 'Bearer error="insufficient_scope", scope="policy:write"')
        self.assertEqual(self.w.get(self.owner, "handling", scopes="policy:write").status, 403)
        self.assertEqual(self.w.events(pa.CHANGED), [])

    def test_no_authenticated_caller_is_a_401(self):
        out = self.w.router.handle(s.api_event("GET", "/trusted-sender/policy/handling", entity=self.owner, authorizer=False))
        self.assertEqual(out["statusCode"], 401)
        self.assertEqual(out["headers"]["WWW-Authenticate"], "Bearer")

    def test_revoking_a_role_stops_it_at_once(self):
        self.assertEqual(self.w.put(self.owner, "handling", HANDLING).status, 202)
        self.w.reps._rows[:] = [(a, b, c, d, s.NOW + 5 if a == self.owner else e) for (a, b, c, d, e) in self.w.reps._rows]
        self.w.clock.ms = s.NOW + 10                       # the owner's row ended five milliseconds ago
        r = self.w.put(self.owner, "handling", {"onBlock": "reject"}, if_none_match=False, if_match="*")
        self.assertEqual(r.status, 403)
        self.assertEqual(self.w.get(self.owner, "handling").status, 403)


class PreconditionTests(unittest.TestCase):
    def setUp(self):
        self.w = World()
        self.owner = self.w.client("owner")

    def test_a_put_must_say_what_it_replaces(self):
        r = self.w.put(self.owner, "handling", HANDLING, if_none_match=False)
        self.assertEqual((r.status, r.body["code"]), (428, "precondition_required"))
        self.w.put(self.owner, "handling", HANDLING)
        r = self.w.put(self.owner, "handling", {"onBlock": "reject"}, if_none_match=False)
        self.assertEqual((r.status, r.headers["ETag"]), (428, f'"{pa.digest(pa.HandlingPolicy())}"'))

    def test_a_stale_etag_is_refused_with_the_current_one(self):
        self.w.put(self.owner, "handling", HANDLING)
        current = pa.digest(pa.HandlingPolicy())
        r = self.w.put(self.owner, "handling", {"onBlock": "reject"}, if_match='"' + "0" * 64 + '"')
        self.assertEqual((r.status, r.body["code"], r.headers["ETag"]), (412, "precondition_failed", f'"{current}"'))
        self.assertEqual(len(self.w.events(pa.CHANGED)), 1)

    def test_the_first_policy_cannot_overwrite_an_existing_one(self):
        self.w.put(self.owner, "handling", HANDLING)
        r = self.w.put(self.owner, "handling", {"onBlock": "reject"})            # If-None-Match: *
        self.assertEqual(r.status, 412)
        r = self.w.put(self.owner, "handling", HANDLING, if_none_match=False, if_match='"' + pa.digest(pa.HandlingPolicy()) + '"')
        self.assertEqual(r.status, 200)

    def test_a_change_records_what_it_replaced(self):
        first = self.w.put(self.owner, "addresses", ADDRESSES)
        second = self.w.put(self.owner, "addresses", {"block": ["spam@example.net", "more@example.net"]}, if_match=f'"{first.body["etag"]}"')
        self.assertEqual(second.status, 202)
        e1, e2 = self.w.events(pa.CHANGED)
        self.assertEqual(e2["evidence"]["fromSha256"], first.body["etag"])
        self.assertEqual(e2["evidence"]["summary"], "addresses: block +1 -0")
        self.assertEqual(self.w.heads.get(self.w.org, "addresses")["event_id"], e2["event_id"])

    def test_a_weak_or_bare_etag_and_star_work(self):
        sha = self.w.put(self.owner, "handling", HANDLING).body["etag"]
        for header in (f'W/"{sha}"', sha, "*"):
            self.assertEqual(self.w.put(self.owner, "handling", HANDLING, if_none_match=False, if_match=header).status, 200, header)
        self.assertEqual(self.w.put(self.owner, "handling", HANDLING, if_none_match=False, if_match="not-a-sha").status, 400)

    def test_putting_what_is_current_logs_nothing(self):
        first = self.w.put(self.owner, "handling", HANDLING)
        again = self.w.put(self.owner, "handling", {"onBlock": "discard"}, if_none_match=False, if_match=f'"{first.body["etag"]}"')
        self.assertEqual((again.status, again.body["status"], again.body["event_id"]), (200, "unchanged", first.body["event_id"]))
        self.assertEqual(len(self.w.events(pa.CHANGED)), 1)


class IdempotencyTests(unittest.TestCase):
    def setUp(self):
        self.w = World()
        self.owner = self.w.client("owner")

    def test_a_retry_returns_the_same_event(self):
        a = self.w.put(self.owner, "handling", HANDLING, key="same")
        b = self.w.put(self.owner, "handling", HANDLING, key="same")
        self.assertEqual((a.status, a.body["status"]), (202, "logged"))
        self.assertEqual((b.status, b.body["event_id"]), (200, a.body["event_id"]))   # now current: unchanged
        self.assertEqual(len(self.w.events(pa.CHANGED)), 1)

    def test_a_crash_before_the_head_moves_heals_on_retry(self):
        original, calls = self.w.heads.advance, []

        def flaky(*args, **kw):
            calls.append(1)
            if len(calls) == 1:
                raise RuntimeError("disk is full, secret detail")
            return original(*args, **kw)

        self.w.heads.advance = flaky
        first = self.w.put(self.owner, "handling", HANDLING, key="k")
        self.assertEqual((first.status, first.body["code"]), (500, "server_error"))
        self.assertNotIn("secret detail", json.dumps(first.body))
        self.assertEqual(len(self.w.events(pa.CHANGED)), 1)                           # logged...
        self.assertIsNone(self.w.heads.get(self.w.org, "handling"))                    # ...but the head did not move
        retry = self.w.put(self.owner, "handling", HANDLING, key="k")
        self.assertEqual((retry.status, retry.body["status"]), (202, "duplicate"))
        self.assertEqual(retry.body["event_id"], self.w.events(pa.CHANGED)[0]["event_id"])
        self.assertEqual(self.w.heads.get(self.w.org, "handling")["sha256"], pa.digest(pa.HandlingPolicy()))
        self.assertEqual(len(self.w.events(pa.CHANGED)), 1)

    def test_one_key_for_two_different_requests_is_a_conflict(self):
        first = self.w.put(self.owner, "handling", HANDLING, key="k")
        r = self.w.put(self.owner, "handling", {"onBlock": "reject"}, key="k", if_none_match=False, if_match=f'"{first.body["etag"]}"')
        self.assertEqual((r.status, r.body["code"]), (409, "idempotency_conflict"))

    def test_the_key_is_required_and_bounded(self):
        for key in ("", "x" * 201, "has space", "tab\t", "é"):
            r = self.w.call("PUT", "/trusted-sender/policy/handling", client=self.owner,
                            headers={"Idempotency-Key": key, "If-None-Match": "*"}, body={"acted_for": self.w.org, "policy": HANDLING})
            self.assertEqual((r.status, r.body["code"]), (400, "invalid_idempotency_key"), repr(key))
        r = self.w.call("PUT", "/trusted-sender/policy/handling", client=self.owner, headers={"If-None-Match": "*"},
                        body={"acted_for": self.w.org, "policy": HANDLING})
        self.assertEqual(r.status, 400)


class InputTests(unittest.TestCase):
    def setUp(self):
        self.w = World()
        self.owner = self.w.client("owner")

    def raw_put(self, **kw):
        kw.setdefault("headers", {"Idempotency-Key": "k", "If-None-Match": "*"})
        return self.w.call("PUT", "/trusted-sender/policy/handling", client=self.owner, **kw)

    def test_invalid_policies(self):
        for kind, spec in (("connection", {"recipients": []}), ("connection", {"recipients": ["a@b.example"], "minTls": "1.0"}),
                           ("connection", {"recipients": ["a@b.example"], "denyIps": ["nope"]}), ("connection", {}),
                           ("handling", {"onBlock": "explode"}), ("handling", {"extra": 1}), ("handling", "text"),
                           ("addresses", {"block": "a@b.example"}), ("addresses", {"block": ["x"]})):
            r = self.w.put(self.owner, kind, spec)
            self.assertEqual((r.status, r.body["code"]), (400, "invalid_policy"), (kind, spec))
        self.assertEqual(self.w.events(pa.CHANGED), [])

    def test_unknown_kind_is_a_404(self):
        self.assertEqual(self.w.put(self.owner, "everything", HANDLING).status, 404)
        self.assertEqual(self.w.get(self.owner, "everything").status, 404)

    def test_body_shape(self):
        for body in ({"policy": HANDLING}, {"acted_for": self.w.org}, {"acted_for": self.w.org, "policy": HANDLING, "extra": 1},
                     {"acted_for": "not-an-entity", "policy": HANDLING}, {"acted_for": 5, "policy": HANDLING}):
            self.assertEqual(self.raw_put(body=body).status, 400, body)
        self.assertEqual(self.raw_put().status, 400)                                  # no body at all
        self.assertEqual(self.raw_put(raw="[1, 2]").status, 400)
        self.assertEqual(self.raw_put(raw="{not json").body["code"], "invalid_json")
        self.assertEqual(self.raw_put(body={"acted_for": self.w.org, "policy": HANDLING}, content_type="text/plain").status, 415)
        self.assertEqual(self.raw_put(body={"acted_for": self.w.org, "policy": HANDLING}, content_type=None).status, 415)
        self.assertEqual(self.raw_put(raw="{" + " " * 70_000 + "}").status, 413)
        event = s.api_event("PUT", "/trusted-sender/policy/handling", entity=self.owner, headers={"Idempotency-Key": "k", "If-None-Match": "*"}, body={})
        event["isBase64Encoded"], event["body"] = True, "!!!not base64"
        self.assertEqual(self.w.router.handle(event)["statusCode"], 400)

    def test_a_base64_body_works(self):
        r = self.raw_put(body={"acted_for": self.w.org, "policy": HANDLING}, base64_body=True)
        self.assertEqual(r.status, 202)

    def test_get_needs_a_valid_entity(self):
        self.assertEqual(self.w.call("GET", "/trusted-sender/policy/handling", client=self.owner).status, 400)
        self.assertEqual(self.w.call("GET", "/trusted-sender/policy/handling", client=self.owner, query={"acted_for": "x"}).status, 400)

    def test_routing(self):
        self.assertEqual(self.w.call("GET", "/nope", client=self.owner).status, 404)
        r = self.w.call("DELETE", "/trusted-sender/policy/handling", client=self.owner)
        self.assertEqual((r.status, r.headers["Allow"]), (405, "GET, PUT"))
        slash = self.w.call("GET", "/trusted-sender/policy/handling/", client=self.owner, query={"acted_for": self.w.org})
        self.assertEqual((slash.status, slash.body["code"]), (404, "no_policy"))   # a trailing slash still routes

    def test_every_response_is_uncacheable_json(self):
        for r in (self.w.get(self.owner, "handling"), self.w.put(self.owner, "handling", HANDLING)):
            self.assertEqual((r.headers["Cache-Control"], r.headers["Content-Type"], r.headers["X-Content-Type-Options"]),
                             ("no-store", "application/json", "nosniff"))


class GetTests(unittest.TestCase):
    def test_read_back_what_was_decided(self):
        w = World()
        owner = w.client("owner")
        self.assertEqual((w.get(owner, "addresses").status, w.get(owner, "addresses").body["code"]), (404, "no_policy"))
        put = w.put(owner, "addresses", {"block": ["B@x.example", "a@x.example"], "allow": ["c@x.example"]})
        r = w.get(owner, "addresses")
        self.assertEqual(r.status, 200)
        self.assertEqual(r.body["policy"], {"allow": w.listed("c@x.example"), "hold": [], "block": w.listed("a@x.example", "b@x.example")})
        self.assertNotIn("x.example", json.dumps([list(w.specs._specs.values()), w.registry.items.items], default=str))
        self.assertEqual((r.body["etag"], r.headers["ETag"], r.body["event_id"]), (put.body["etag"], f'"{put.body["etag"]}"', put.body["event_id"]))

    def test_a_missing_spec_is_a_clear_server_error(self):
        w = World()
        owner = w.client("owner")
        w.put(owner, "handling", HANDLING)
        w.specs._specs.clear()
        r = w.get(owner, "handling")
        self.assertEqual((r.status, r.body["code"]), (500, "spec_unavailable"))


class HygieneTests(unittest.TestCase):
    def test_no_address_reaches_a_log_line_or_the_evidence(self):
        w = World()
        owner = w.client("owner")
        w.put(owner, "addresses", {"block": ["secret.person@example.com"]})
        w.put(owner, "addresses", {"block": ["secret.person@example.com", "other.person@example.net"]}, if_none_match=False, if_match="*")
        w.put(owner, "addresses", {"block": ["bad address"]})
        text = json.dumps(w.logs) + json.dumps([e["evidence"] for e in w.events(pa.CHANGED)])
        self.assertNotIn("secret.person", text)
        self.assertNotIn("other.person", text)
        self.assertTrue(w.logs and all(set(line) <= {"level", "msg", "request_id", "operation", "principal", "status", "error"} for line in w.logs))

    def test_an_unexpected_error_is_a_500_without_detail(self):
        def boom(req, deps):
            raise RuntimeError("secret detail")
        w = World(extra_operations=[Operation("boom", "GET", "/boom", "policy:read", boom)])
        r = w.call("GET", "/boom", client=w.client("owner"))
        self.assertEqual((r.status, r.body["code"], r.body["request_id"]), (500, "server_error", "req-1"))
        self.assertNotIn("secret", json.dumps(r.body))
        self.assertIn({"level": "error", "msg": "unhandled", "request_id": "req-1", "operation": "boom", "error": "RuntimeError"}, w.logs)

    def test_a_handler_can_return_any_status(self):
        w = World(extra_operations=[Operation("empty", "GET", "/empty", "policy:read", lambda req, deps: Response(204))])
        r = w.call("GET", "/empty", client=w.client())
        self.assertEqual((r.status, r.body), (204, None))

    def test_duplicate_routes_are_refused_at_startup(self):
        from api_router import Router
        op = s.policy_routes.OPERATIONS[0]
        with self.assertRaises(ValueError):
            Router([op, op], World().deps)

    def test_api_error_defaults(self):
        self.assertEqual(ApiError(400, "x").headers, {})


class PipelineTests(unittest.TestCase):
    """PUT -> log -> applier -> gateway adapter -> MailPolicyApplied: the whole loop, with a fake gateway."""

    def test_decision_to_applied(self):
        w = World()
        owner, system = w.client("owner"), s.idmint.mint_entity_id()

        class Gateway(pa.PolicyAdapter):
            implementation = "fake-gateway"

            def __init__(self):
                self.seen = []

            def apply(self, policy):
                self.seen.append(policy)
                return pa.ApplyResult("applied")

        gateway = Gateway()
        applier = pa.PolicyApplier(w.service, gateway, w.specs, pa.MemoryAppliedStore(), system, w.org)
        first = w.put(owner, "addresses", ADDRESSES)
        second = w.put(owner, "addresses", {"block": ["spam@example.net", "x@example.net"]}, if_match=f'"{first.body["etag"]}"')
        for event_id in (first.body["event_id"], second.body["event_id"]):
            w.clock.ms += 10                                   # the applier calls the processor directly: tick like a real clock
            applier.handle(w.store.get(event_id))
        self.assertEqual([p.block for p in gateway.seen], [tuple(w.listed("spam@example.net")), tuple(w.listed("spam@example.net", "x@example.net"))])
        applied = w.events(pa.APPLIED)
        self.assertEqual([e["evidence"]["outcome"] for e in applied], ["applied", "applied"])
        self.assertEqual(applied[1]["evidence"]["appliedSha256"], second.body["etag"])
        self.assertEqual(w.get(owner, "addresses").body["etag"], second.body["etag"])


if __name__ == "__main__":
    unittest.main()
