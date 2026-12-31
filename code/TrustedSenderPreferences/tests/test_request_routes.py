"""The request routes end to end: real router, processor, dictionary and authorization. Every test runs twice: with the
requests kept in memory, and on DynamoDB (mocked with moto; skipped without it)."""
import json
import unittest

import support as s
import idmint
import permissions
import registry as rg
import request_desk
import request_routes
import schema_check

try:
    import boto3
    from moto import mock_aws
except ImportError:  # pragma: no cover
    boto3 = None

SCOPES = "preferences:read preferences:write"
WORKFLOW = "0192f0c0-0000-7000-8000-0000000000aa"
SECRET = "someone.private@sender.example"
NEW_ITEMS = rg.MemoryItems         # what a Desk keeps its requests in; the DynamoDB classes change it


class Desk(s.World):
    """An installation (self.org) with its owner in person, a helper agent, a Recipient, and two TrustedSenders."""

    def __init__(self, decider=None, days=None):
        super().__init__(extra_operations=request_routes.OPERATIONS)
        self.items, self.system = NEW_ITEMS(), idmint.mint_entity_id()
        self.deps.desk = self.desk = request_desk.RequestDesk(
            self.service, self.items, self.org, self.system, s.DICTIONARY["requests"]["statuses"], decider=decider,
            registry=self.registry, answer_days=days, clock_ms=self.clock)
        self.person, self.helper, self.recipient = self.client("owner"), self.client("manager"), self.client("recipient")
        self.ts, self.ts2 = (self.registry.add_trusted_sender("accepted") for _ in range(2))
        self.sender, self.sender2 = self.registry.entity_of(self.ts), self.registry.entity_of(self.ts2)
        self.n = 0

    def who(self, name):
        """client, kind, the Entity it was onboarded for"""
        return {"owner": (self.person, "human", self.org), "helper": (self.helper, "agent", self.org),
                "recipient": (self.recipient, "human", self.org), "sender": (self.sender, "human", self.sender),
                "sender2": (self.sender2, "human", self.sender2)}[name]

    def req(self, who, method, path, body=None, headers=None, query=None, scopes=SCOPES):
        client, kind, acted_for = self.who(who) if isinstance(who, str) else who
        event = s.api_event(method, path, entity=client, actor_type=kind, scopes=scopes, headers=headers, body=body, query=query)
        event["requestContext"]["authorizer"]["lambda"]["acted_for"] = acted_for
        self.clock.ms += 10
        out = self.router.handle(event)
        return s.Resp(out["statusCode"], out["headers"], json.loads(out["body"]))

    def ask(self, who, action, to=None, key=None, workflow=None, **params):
        self.n += 1
        headers = {"Idempotency-Key": key or f"key-{self.n}", **({"X-Context-Id": workflow} if workflow else {})}
        return self.req(who, "POST", "/trusted-sender/action", {"action": action, **({"parameters": params} if params else {}),
                                                                **({"to": to} if to else {})}, headers)

    def answer(self, who, request_id, status, **more):
        return self.req(who, "POST", f"/trusted-sender/requests/{request_id}/status", {"status": status, **more})

    def get(self, who, request_id):
        return self.req(who, "GET", f"/trusted-sender/requests/{request_id}")

    def list(self, who, **query):
        return [i["requestId"] for i in self.req(who, "GET", "/trusted-sender/requests", query=query).body["items"]]


class Asking(unittest.TestCase):
    def setUp(self):
        self.w = Desk()

    def test_a_trusted_sender_asks_and_the_owner_has_it(self):
        r = self.w.ask("sender", "FileComplaint", about="decision", event_id=WORKFLOW, complaint="false-positive")
        self.assertEqual((r.status, r.body["status"]), (202, "open"))
        self.assertFalse(schema_check.errors(request_routes.DEFS["response"], r.body, request_routes.DEFS))
        self.assertEqual(r.headers["Location"], f"/trusted-sender/requests/{r.body['requestId']}")
        self.assertEqual(self.w.list("owner", waiting_on="owner"), [r.body["requestId"]])
        [e] = self.w.events("RequestRecorded")
        self.assertEqual((e["evidence"]["kind"], e["evidence"]["reason"], e["evidence"]["direction"], e["evidence"]["waitingOn"]),
                         ("FileComplaint", "false-positive", "to-owner", "owner"))
        self.assertEqual((e["actor"], e["acted_for"], e["subject"]), (self.w.system, self.w.org, self.w.sender))

    def test_who_may_ask_for_what(self):
        params = {"BlockAddress": {"address": SECRET}, "AllowAddress": {"address": SECRET}, "ReleaseMessage": {"event_id": WORKFLOW},
                  "SponsorAddress": {"address": SECRET}, "ProvisionSender": {"address": SECRET}, "QuarantineMessage": {"reason": "x"},
                  "SendMessage": {"template": "x"}, "NotifyContact": {"change": "x"}, "RegisterParty": {"contact": SECRET}, "AnalyzeMessage": {}}
        self.assertEqual(set(params), request_desk.OWN_SYSTEM)
        for action, p in params.items():
            for who in ("sender", "recipient"):
                r = self.w.ask(who, action, **p)
                self.assertEqual((r.status, r.body["code"]), (403, "action_not_allowed"), (who, action))
        self.assertEqual(self.w.events("RequestRecorded"), [])
        self.assertEqual(self.w.ask("recipient", "RequestPrecedence", preference="allow").status, 202)
        for who in ("sender", "owner", "helper"):
            self.assertEqual(self.w.ask(who, "RequestPrecedence", preference="allow").status, 403, who)

    def test_every_action_has_a_place(self):
        groups = (request_desk.BETWEEN_PARTIES, request_desk.OWN_SYSTEM, request_desk.RECIPIENT_ONLY)
        self.assertEqual(sorted(a for g in groups for a in g), sorted(s.DICTIONARY["actions"]))

    def test_the_owners_own_decision_is_accepted_at_once(self):
        r = self.w.ask("owner", "AllowAddress", address=SECRET)
        self.assertEqual((r.status, r.body["status"], r.body["outcome"]), (202, "accepted", "pending"))
        [e] = self.w.events("RequestStatusChanged")
        self.assertEqual((e["evidence"]["fromStatus"], e["evidence"]["toStatus"], e["evidence"]["decidedBy"]), ("open", "accepted", "owner"))

    def test_an_agent_does_the_safe_things_and_asks_for_the_rest(self):
        self.assertEqual(self.w.ask("helper", "QuarantineMessage", reason="x").body["status"], "accepted")
        for action in ("BlockAddress", "ReleaseMessage"):
            self.assertEqual(self.w.ask("helper", action, **({"address": SECRET} if action == "BlockAddress" else {"event_id": WORKFLOW})).body["status"], "open")
        r = self.w.ask("helper", "AllowAddress", address=SECRET)
        self.assertEqual(r.body["status"], "open")
        self.assertEqual(self.w.list("owner", waiting_on="owner")[0], r.body["requestId"])

    def test_a_correction_is_asked_by_a_trusted_sender_and_answered_by_the_host(self):
        r = self.w.ask("sender", "CorrectRecord", record="name", correction=SECRET)
        self.assertEqual((r.status, r.body["status"]), (202, "open"))
        self.assertEqual(self.w.answer("helper", r.body["requestId"], "accepted").status, 403)
        self.assertEqual(self.w.answer("owner", r.body["requestId"], "accepted").body["status"], "accepted")
        self.assertEqual(self.w.answer("owner", r.body["requestId"], "done").body["status"], "done")
        self.assertEqual(self.w.get("sender", r.body["requestId"]).body["status"], "done")
        self.assertNotIn(SECRET, json.dumps(list(self.w.store._events.values()), default=str))

    def test_an_agent_with_the_owner_role_is_still_an_agent(self):
        boss_agent = (self.w.client("owner"), "agent", self.w.org)
        r = self.w.ask(boss_agent, "AllowAddress", address=SECRET)
        self.assertEqual(r.body["status"], "open")
        self.assertEqual(self.w.answer(boss_agent, r.body["requestId"], "accepted").status, 403)

    def test_the_implementers_decision_maker_is_asked(self):
        seen = []

        def decision_maker(q):
            seen.append(q)
            return {"ask_id": q["ask_id"], "decision": {"AllowAddress": "yes", "BlockAddress": "no"}[q["action"]], "reason": "r"}
        w = Desk(decider=permissions.Connected(decision_maker))
        self.assertEqual(w.ask("helper", "AllowAddress", workflow=WORKFLOW, address=SECRET).body["status"], "accepted")
        r = w.ask("helper", "BlockAddress", address=SECRET)
        self.assertEqual((r.status, r.body["status"], r.body["outcome"]), (200, "refused", "rejected"))
        self.assertTrue(r.body["reason"])
        self.assertEqual((seen[0]["agent"], seen[0]["owner"], seen[0]["workflow_id"]), (w.helper, w.org, WORKFLOW))
        self.assertNotIn(SECRET, json.dumps(seen))
        w.ask("owner", "AllowAddress", address=SECRET)
        w.ask("sender", "RequestTask", task="x")
        assistant = (w.client("manager"), "human", w.org)              # a person with a lesser role: the simple default applies
        self.assertEqual([w.ask(assistant, a, address=SECRET).body["status"] for a in ("BlockAddress", "AllowAddress")], ["open", "open"])
        self.assertEqual(len(seen), 2, "only an agent's requests go to it")

    def test_permission_for_a_workflow(self):
        w = Desk()
        p = permissions.Permissions(rg.MemoryItems(), lambda who, owner: True, w.clock)
        w.desk._decider = p
        wf = p.start_workflow(w.helper, w.org)
        p.grant(s.tss.Principal(w.person, "human"), wf, "ReleaseMessage", max_uses=1)
        first = w.ask("helper", "ReleaseMessage", workflow=wf, key="same", event_id=WORKFLOW)
        self.assertEqual(first.body["status"], "accepted")
        self.assertEqual(w.ask("helper", "ReleaseMessage", workflow=wf, key="same", event_id=WORKFLOW).body, first.body)   # not a second use
        self.assertEqual(w.ask("helper", "ReleaseMessage", workflow=wf, event_id=WORKFLOW).body["status"], "open")

    def test_asking_a_trusted_sender(self):
        r = self.w.ask("owner", "LimitProcessing", to=self.w.ts, channels=["sms"])
        self.assertEqual((r.status, r.body["status"]), (202, "open"))
        self.assertEqual(self.w.list("sender", waiting_on="counterparty"), [r.body["requestId"]])
        self.assertEqual(self.w.list("sender2"), [])
        for to, status in ((None, 400), ("0" * 26, 404)):
            self.assertEqual(self.w.ask("owner", "LimitProcessing", to=to, channels=["sms"]).status, status)
        self.assertEqual(self.w.ask("owner", "BlockAddress", to=self.w.ts, address=SECRET).status, 400)
        self.assertEqual(self.w.ask("sender", "RequestTask", to=self.w.ts2, task="x").status, 400)

    def test_a_retry_asks_once(self):
        a = self.w.ask("sender", "RequestTask", key="k", task="x")
        b = self.w.ask("sender", "RequestTask", key="k", task="x")
        self.assertEqual(a.body, b.body)
        self.assertEqual(len(self.w.events("RequestRecorded")), 1)
        self.assertEqual(self.w.ask("sender", "RequestTask", key="k", task="y").status, 409)
        self.assertNotEqual(self.w.ask("sender2", "RequestTask", key="k", task="x").body["requestId"], a.body["requestId"])

    def test_bad_requests(self):
        for body in (None, {}, {"action": "Explode"}, {"action": "BlockAddress"}, {"action": "RequestTask", "parameters": {"task": "x"}, "dueAt": "x"}):
            r = self.w.req("owner", "POST", "/trusted-sender/action", body, {"Idempotency-Key": "k"})
            self.assertEqual((r.status, r.body["code"]), (400, "invalid_request"), body)
        good = {"action": "RequestTask", "parameters": {"task": "x"}}
        self.assertEqual(self.w.req("sender", "POST", "/trusted-sender/action", good).body["code"], "invalid_idempotency_key")
        self.assertEqual(self.w.req("sender", "POST", "/trusted-sender/action", good, {"Idempotency-Key": "k", "X-Context-Id": "mine"}).status, 400)
        self.assertEqual(self.w.req("owner", "GET", "/trusted-sender/requests", query={"acted_for": "x"}).status, 400)
        self.assertEqual(self.w.req("owner", "GET", "/trusted-sender/requests", query={"status": "maybe"}).status, 400)

    def test_a_reader_reads_and_a_stranger_does_neither(self):
        r = self.w.ask("sender", "RequestTask", task="x")
        viewer = (self.w.client("viewer"), "agent", self.w.org)
        self.assertEqual(self.w.get(viewer, r.body["requestId"]).status, 200)
        self.assertEqual(self.w.ask(viewer, "BlockAddress", address=SECRET).status, 403)
        self.assertEqual(self.w.answer(viewer, r.body["requestId"], "acknowledged").status, 403)
        stranger = (idmint.mint_entity_id(), "agent", self.w.org)
        self.assertEqual(self.w.ask(stranger, "RequestTask", task="x").status, 403)
        self.assertEqual(self.w.req((self.w.sender, "system", self.w.sender), "GET", "/trusted-sender/requests").status, 403)
        # a TrustedSender's own agent that may only read
        self.w.reps.add(stranger[0], self.w.sender, "viewer", s.NOW - 1)
        theirs = (stranger[0], "agent", self.w.sender)
        self.assertEqual(self.w.get(theirs, r.body["requestId"]).status, 200)
        self.assertEqual(self.w.ask(theirs, "RequestTask", task="x").status, 403)

    def test_due_dates_are_the_owners(self):
        w = Desk(days={"RequestTask": 10})
        r = w.ask("sender", "RequestTask", task="x")
        self.assertIn("dueAt", w.get("sender", r.body["requestId"]).body)
        self.assertNotIn("dueAt", w.get("sender", w.ask("sender", "CorrectRecord", record="a", correction="b").body["requestId"]).body)

    def test_not_configured(self):
        self.w.deps.desk = None
        self.assertEqual(self.w.ask("owner", "RequestTask", task="x").status, 503)


class Answering(unittest.TestCase):
    def setUp(self):
        self.w = Desk()

    def test_the_owner_accepts_then_finishes(self):
        rid = self.w.ask("sender", "CorrectRecord", record="membership", correction="none").body["requestId"]
        r = self.w.answer("owner", rid, "accepted")
        self.assertEqual((r.status, r.body["status"], r.body["waitingOn"], r.body["outcome"]), (200, "accepted", "owner", "pending"))
        r = self.w.answer("owner", rid, "done")
        self.assertEqual((r.body["status"], r.body["waitingOn"], r.body["outcome"]), ("done", "nobody", "applied"))
        self.assertEqual([h["status"] for h in self.w.get("sender", rid).body["history"]], ["accepted", "done"])
        self.assertEqual(self.w.answer("owner", rid, "refused", reason="x").status, 409)

    def test_only_the_owner_in_person_answers_for_the_owner(self):
        rid = self.w.ask("sender", "RequestTask", task="x").body["requestId"]
        for who in ("helper", "sender"):
            for status in ("accepted", "done", "acknowledged"):
                self.assertEqual(self.w.answer(who, rid, status).body["code"], "not_yours_to_answer", (who, status))
        mine = self.w.ask("helper", "ReleaseMessage", event_id=WORKFLOW).body["requestId"]
        self.assertEqual(self.w.answer("helper", mine, "accepted").status, 403)
        self.assertEqual(self.w.answer("helper", mine, "withdrawn").status, 200)
        self.assertEqual(self.w.answer("helper", rid, "withdrawn").status, 403)

    def test_requests_that_are_not_yours_do_not_exist(self):
        rid = self.w.ask("sender", "RequestTask", task="x").body["requestId"]
        missing = self.w.get("sender2", "0192f0c0-0000-7000-8000-000000000000")
        for who in ("sender2", "recipient"):
            self.assertEqual((self.w.get(who, rid).status, self.w.get(who, rid).body["code"]), (404, missing.body["code"]))
            self.assertEqual(self.w.answer(who, rid, "withdrawn").status, 404)
        self.assertEqual(self.w.get("sender2", "nonsense").status, 404)

    def test_one_recipient_cannot_see_or_touch_anothers_requests(self):
        other = (self.w.client("recipient"), "human", self.w.org)
        rid = self.w.ask("recipient", "RequestPrecedence", preference="allow").body["requestId"]
        self.assertEqual((self.w.get(other, rid).status, self.w.answer(other, rid, "withdrawn").status, self.w.list(other)), (404, 404, []))
        self.assertEqual(self.w.list("recipient"), [rid])
        self.assertEqual(self.w.answer("recipient", rid, "withdrawn").status, 200)

    def test_an_agent_cannot_withdraw_what_the_owner_or_another_agent_asked(self):
        theirs = self.w.ask((self.w.client("manager"), "agent", self.w.org), "AllowAddress", address=SECRET).body["requestId"]
        for rid in (theirs, self.w.ask("owner", "BlockAddress", address=SECRET).body["requestId"]):
            self.assertEqual(self.w.answer("helper", rid, "withdrawn").status, 403)
            self.assertEqual(self.w.answer("owner", rid, "withdrawn").status, 200)

    def test_the_other_side_answers_what_it_was_asked(self):
        rid = self.w.ask("owner", "RequestAddressChange", to=self.w.ts, from_identifier="a@x.example", to_identifier="b@x.example").body["requestId"]
        self.assertEqual(self.w.answer("owner", rid, "accepted").status, 403)
        self.assertEqual(self.w.answer("sender", rid, "accepted").body["waitingOn"], "counterparty")
        self.assertEqual(self.w.answer("owner", rid, "done").status, 403)
        self.assertEqual(self.w.answer("sender", rid, "done").body["history"][-1]["by"], "counterparty")

    def test_what_an_agent_wants_to_ask_goes_out_only_when_the_owner_says_so(self):
        params = {"from_identifier": "a@x.example", "to_identifier": "b@x.example"}
        rid = self.w.ask("helper", "RequestAddressChange", to=self.w.ts, **params).body["requestId"]
        self.assertEqual((self.w.get("sender", rid).status, self.w.list("sender")), (404, []))
        self.assertEqual(self.w.answer("sender", rid, "accepted").status, 404)
        r = self.w.answer("owner", rid, "accepted")
        self.assertEqual((r.body["status"], r.body["waitingOn"]), ("acknowledged", "counterparty"))
        self.assertEqual(self.w.answer("sender", rid, "accepted").status, 200)
        kept = self.w.ask("helper", "RequestAddressChange", to=self.w.ts, **params).body["requestId"]
        self.w.answer("owner", kept, "refused", reason="no")
        self.assertEqual(self.w.get("sender", kept).status, 404)

    def test_an_ask_the_decision_maker_refused_is_never_seen_by_the_other_side(self):
        w = Desk(decider=permissions.Connected(lambda q: {"ask_id": q["ask_id"], "decision": "no"}))
        rid = w.ask("helper", "RequestTask", to=w.ts, task="x").body["requestId"]
        self.assertEqual(w.get("sender", rid).status, 404)

    def test_a_refusal_needs_a_reason_and_the_log_never_gets_the_wording(self):
        rid = self.w.ask("sender", "RequestTask", task=f"write to {SECRET}").body["requestId"]
        self.assertEqual(self.w.answer("owner", rid, "refused").body["code"], "reason_needed")
        self.assertEqual(self.w.answer("owner", rid, "refused", reason=" ").status, 400)
        r = self.w.answer("owner", rid, "refused", reason=f"ask {SECRET}")
        self.assertEqual((r.body["reason"], r.body["outcome"]), (f"ask {SECRET}", "rejected"))
        self.assertNotIn(SECRET, json.dumps([self.w.store._events, self.w.logs]))
        self.assertEqual(self.w.events("RequestStatusChanged")[-1]["evidence"]["reason"], "see-request")

    def test_nobody_can_agree_to_a_deletion_yet(self):
        rid = self.w.ask("sender", "RequestDeletion", concerning="everything").body["requestId"]
        for status in ("accepted", "done"):
            self.assertEqual(self.w.answer("owner", rid, status).body["code"], "not_built")
        self.assertEqual(self.w.answer("owner", rid, "acknowledged").status, 200)

    def test_either_side_ends_an_agreement(self):
        for who in ("owner", "sender"):
            rid = self.w.ask("sender", "ProposeAgreement", terms="signatures instead of codes").body["requestId"]
            r = self.w.answer("owner", rid, "accepted", validUntil="2027-12-31T00:00:00Z")
            self.assertEqual((r.body["waitingOn"], r.body["outcome"], r.body["validUntil"]), ("nobody", "applied", "2027-12-31T00:00:00Z"))
            self.assertEqual(self.w.answer(who, rid, "withdrawn").body["status"], "withdrawn")
        offered = self.w.ask("sender", "ProposeAgreement", terms="x").body["requestId"]
        self.assertEqual(self.w.answer("owner", offered, "withdrawn").status, 403)      # not agreed yet: refuse it instead
        rid = self.w.ask("sender", "RequestTask", task="x").body["requestId"]
        self.assertEqual(self.w.answer("owner", rid, "withdrawn").status, 403)
        self.assertEqual(self.w.answer("owner", rid, "accepted", validUntil="2027-12-31T00:00:00Z").status, 400)

    def test_only_a_person_accepts_an_agreement_on_either_side(self):
        w, theirs = self.w, self.w.client()
        w.reps.add(theirs, w.sender, "manager", s.NOW - 1)
        agent = (theirs, "agent", w.sender)
        offered = w.ask("owner", "ProposeAgreement", to=w.ts, terms="x").body["requestId"]
        for status in ("accepted", "done"):
            r = w.answer(agent, offered, status)
            self.assertEqual((r.status, r.body["code"]), (403, "person_needed"), status)
        self.assertEqual(w.get("sender", offered).body["status"], "open")
        self.assertEqual(w.answer(agent, offered, "acknowledged").status, 200)                  # it can say that it has it
        self.assertEqual(w.answer("sender", offered, "accepted").body["status"], "accepted")
        proposed = w.ask(agent, "ProposeAgreement", terms="x")
        self.assertEqual(proposed.status, 202)
        self.assertEqual(w.answer("helper", proposed.body["requestId"], "accepted").status, 403)
        self.assertEqual(w.answer("owner", proposed.body["requestId"], "accepted").body["status"], "accepted")
        task = w.ask("owner", "RequestTask", to=w.ts, task="x").body["requestId"]
        self.assertEqual(w.answer(agent, task, "accepted").body["status"], "accepted")          # what is no agreement stays as it was

    def test_which_agreement_is_in_force_and_that_a_person_of_each_side_agreed(self):
        w, theirs = self.w, self.w.client()
        w.reps.add(theirs, w.sender, "manager", s.NOW - 1)
        agent, force = (theirs, "agent", w.sender), lambda kind="baa", who=None: w.desk.agreement_in_force(who or w.sender, kind)
        self.assertIsNone(force())
        rid = w.ask("owner", "ProposeAgreement", to=w.ts, terms="x", kind="baa").body["requestId"]
        self.assertIsNone(force(), "only proposed")
        w.answer("sender", rid, "accepted")
        self.assertEqual((force(), force("dpa"), force("other"), force(who=w.sender2)), (rid, None, None, None))
        self.assertEqual(w.events("RequestRecorded")[-1]["evidence"]["reason"], "baa")
        w.answer("sender", rid, "withdrawn")
        self.assertIsNone(force(), "either side can end it")
        by_agent = w.ask(agent, "ProposeAgreement", terms="x", kind="baa").body["requestId"]
        w.answer("owner", by_agent, "accepted")
        self.assertIsNone(force(), "nobody on their side has agreed, only their agent")
        until = w.ask("sender", "ProposeAgreement", terms="x", kind="baa").body["requestId"]
        w.answer("owner", until, "accepted", validUntil=request_desk._iso(w.clock.ms + 60_000))
        self.assertEqual(force(), until)
        w.clock.ms += 60_000
        self.assertIsNone(force(), "it ran out")
        plain = w.ask("sender", "ProposeAgreement", terms="this is a BAA").body["requestId"]
        w.answer("owner", plain, "accepted")
        self.assertEqual((force(), force("other")), (None, plain), "what the terms say is not what kind it is")
        self.assertEqual(w.ask("sender", "ProposeAgreement", terms="x", kind="hipaa").status, 400)

    def test_what_a_helper_proposes_counts_once_the_owner_let_it_go(self):
        w = self.w
        rid = w.ask("helper", "ProposeAgreement", to=w.ts, terms="x", kind="baa").body["requestId"]
        w.answer("owner", rid, "accepted")
        self.assertIsNone(w.desk.agreement_in_force(w.sender, "baa"))
        w.answer("sender", rid, "accepted")
        self.assertEqual(w.desk.agreement_in_force(w.sender, "baa"), rid)

        class Yes:
            def decide(self, ask):
                return request_desk.permissions.Answer(request_desk.permissions.YES, "rule:x")
        w.answer("sender", rid, "withdrawn")
        w.desk._decider = Yes()
        rid = w.ask("helper", "ProposeAgreement", to=w.ts, terms="x", kind="baa").body["requestId"]
        w.answer("sender", rid, "accepted")
        self.assertIsNone(w.desk.agreement_in_force(w.sender, "baa"), "no person of the Host's agreed to that one")

    def test_impossible_answers(self):
        rid = self.w.ask("sender", "RequestTask", task="x").body["requestId"]
        for body in ({}, {"status": "maybe"}, {"status": "accepted", "note": "x"}, {"status": "refused", "reason": 5},
                     {"status": "accepted", "validUntil": "soon"}, {"status": "accepted", "validUntil": "2027-01-01T00:00:00"}):
            self.assertEqual(self.w.req("owner", "POST", f"/trusted-sender/requests/{rid}/status", body).status, 400, body)
        for status in ("open", "expired"):
            self.assertEqual(self.w.answer("owner", rid, status).status, 409)

    def test_two_answers_at_once(self):
        rid = self.w.ask("sender", "RequestTask", task="x").body["requestId"]
        real, raced = self.w.desk._steps, []

        def steps(request_id):
            found = real(request_id)
            if len(raced) == 1:                                       # between reading the request and logging the answer
                raced.append(None)
                self.w.desk._steps = real
                raced.append(self.w.answer("sender", rid, "withdrawn").status)
            else:
                raced.append(None)
            return found
        self.w.desk._steps = steps
        r = self.w.answer("owner", rid, "accepted")
        self.assertEqual((raced[-1], r.status, r.body["code"]), (200, 409, "already_answered"))
        self.assertEqual(self.w.get("owner", rid).body["status"], "withdrawn")
        self.assertEqual(len(self.w.events("RequestStatusChanged")), 1)


class Crashes(unittest.TestCase):
    def crash_on(self, w, prefix):
        real = w.items.put

        def put(*rows, new=False):
            if rows[0][1].startswith(prefix):
                w.items.put = real
                raise ConnectionError
            return real(*rows, new=new)
        w.items.put = put

    def test_logged_but_not_stored_is_finished_by_the_retry(self):
        w = Desk()
        self.crash_on(w, "-")
        self.assertEqual(w.ask("sender", "RequestTask", key="k", task="x").status, 500)
        r = w.ask("sender", "RequestTask", key="k", task="x")
        self.assertEqual((r.status, r.body["status"]), (202, "open"))
        self.assertEqual(len(w.events("RequestRecorded")), 1)

    def test_a_logged_answer_that_was_not_stored_still_counts(self):
        w = Desk()
        rid = w.ask("sender", "RequestTask", task="x").body["requestId"]
        self.crash_on(w, "STEP#")
        self.assertEqual(w.answer("owner", rid, "accepted").status, 500)
        self.assertEqual(w.get("sender", rid).body["status"], "accepted")

    def test_a_half_done_permission_falls_back_to_the_owner(self):
        w = Desk(decider=permissions.Connected(lambda q: {"ask_id": q["ask_id"], "decision": "yes"}))
        real = w.service.process_event

        def fail(event, *, principal):
            if event["type"] == "RequestStatusChanged":
                w.service.process_event = real
                raise ConnectionError
            return real(event, principal=principal)
        w.service.process_event = fail
        self.assertEqual(w.ask("helper", "AllowAddress", key="k", address=SECRET).status, 500)
        r = w.ask("helper", "AllowAddress", key="k", address=SECRET)
        self.assertEqual(r.body["status"], "open")
        self.assertEqual(w.get("owner", r.body["requestId"]).body["waitingOn"], "owner")


class OnDynamoDB:
    def setUp(self):
        global NEW_ITEMS
        if boto3 is None:
            self.skipTest("needs boto3 and moto")
        aws, made = mock_aws(), []
        aws.start()
        self.addCleanup(aws.stop)
        client = boto3.client("dynamodb", region_name="us-east-1")

        def new_items():
            made.append(f"requests-{len(made)}")
            rg.DynamoItems.create_table(client, made[-1])
            return rg.DynamoItems(client, made[-1])
        NEW_ITEMS = new_items
        self.addCleanup(self.restore)
        super().setUp()

    @staticmethod
    def restore():
        global NEW_ITEMS
        NEW_ITEMS = rg.MemoryItems


class AskingOnDynamoDB(OnDynamoDB, Asking):
    pass


class AnsweringOnDynamoDB(OnDynamoDB, Answering):
    pass


class CrashesOnDynamoDB(OnDynamoDB, Crashes):
    pass


if __name__ == "__main__":
    unittest.main()
