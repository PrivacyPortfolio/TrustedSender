"""POST /trusted-sender/classify/{event_id}: authorization, validation, and what goes on the queue."""
import json
import unittest

import support as s
from support import World
import classify_routes

EVENT = "01890a5d-ac96-774b-bcce-b302099a8057"
SCOPES = "classify:run"


class Classify(unittest.TestCase):
    def setUp(self):
        self.w = World(extra_operations=classify_routes.OPERATIONS)
        self.sent = []
        self.w.deps.reclassify = lambda event_id, entity: self.sent.append((event_id, entity))
        self.owner, self.manager, self.viewer, self.stranger = (self.w.client("owner"), self.w.client("manager"),
                                                                self.w.client("viewer"), self.w.client())

    def post(self, client, event_id=EVENT, body="default", **kw):
        kw.setdefault("scopes", SCOPES)
        body = {"acted_for": self.w.org} if body == "default" else body
        return self.w.call("POST", f"/trusted-sender/classify/{event_id}", client=client, body=body, **kw)

    def test_the_owner_queues_a_request(self):
        r = self.post(self.owner)
        self.assertEqual((r.status, r.body), (202, {"status": "queued", "event_id": EVENT, "acted_for": self.w.org}))
        self.assertEqual(self.sent, [(EVENT, self.w.org)])

    def test_the_message_on_the_queue_is_exactly_what_the_chain_reads(self):
        sent = []
        self.w.deps.reclassify = classify_routes.sqs_requester(type("Q", (), {"send_message": lambda _, **kw: sent.append(kw)})(), "https://queue.example/q")
        self.post(self.owner)
        (call,) = sent
        self.assertEqual(call["QueueUrl"], "https://queue.example/q")
        self.assertEqual(json.loads(call["MessageBody"]),
                         {"type": "reclassify", "emailReceivedEventId": EVENT, "actedFor": self.w.org})

    def test_only_the_owner_may_ask(self):
        for who in (self.manager, self.viewer, self.stranger):
            r = self.post(who)
            self.assertEqual((r.status, r.body["code"]), (403, "forbidden"))
        self.assertEqual(self.sent, [])

    def test_refusal_comes_before_anything_is_revealed(self):
        # a stranger gets the same answer whatever the event id or the configuration
        self.assertEqual(self.post(self.stranger, event_id="not-an-id").status, 403)
        self.w.deps.reclassify = None
        self.assertEqual(self.post(self.stranger).status, 403)

    def test_the_scope_is_checked_first(self):
        for scopes in ("policy:write", "preferences:read", ""):
            r = self.post(self.owner, scopes=scopes)
            self.assertEqual((r.status, r.body["code"]), (403, "insufficient_scope"))
            self.assertEqual(r.headers["WWW-Authenticate"], 'Bearer error="insufficient_scope", scope="classify:run"')
        self.assertEqual(self.sent, [])

    def test_a_system_principal_and_no_caller_are_refused(self):
        self.assertEqual(self.post(self.owner, actor_type="system").status, 403)
        out = self.w.router.handle(s.api_event("POST", f"/trusted-sender/classify/{EVENT}", entity=self.owner, authorizer=False))
        self.assertEqual(out["statusCode"], 401)

    def test_bad_input_is_a_400(self):
        for event_id in ("not-an-id", "01890a5d-ac96-474b-bcce-b302099a8057", "x" * 400):
            r = self.post(self.owner, event_id=event_id)
            self.assertEqual((r.status, r.body["code"]), (400, "invalid_request"), event_id)
        for body in (None, {}, {"acted_for": "x"}, {"acted_for": 5}, {"acted_for": self.w.org, "extra": 1}):
            self.assertEqual(self.post(self.owner, body=body).status, 400, body)
        self.assertEqual(self.sent, [])

    def test_a_deployment_that_takes_no_requests_says_so(self):
        self.w.deps.reclassify = None
        r = self.post(self.owner)
        self.assertEqual((r.status, r.body["code"]), (503, "classification_unavailable"))
        self.assertIn("does not take requests", r.body["message"])
        self.assertFalse(any(l.get("msg") == "reclassify_not_queued" for l in self.w.logs))    # not a queue failure

    def test_a_queue_failure_is_a_503_that_leaks_nothing(self):
        def broken(event_id, entity):
            raise RuntimeError("https://queue.example/secret-queue-name is unreachable")
        self.w.deps.reclassify = broken
        r = self.post(self.owner)
        self.assertEqual((r.status, r.body["code"]), (503, "classification_unavailable"))
        self.assertNotIn("secret", json.dumps(r.body))
        self.assertNotIn("secret", json.dumps(self.w.logs))
        self.assertTrue(any(l.get("msg") == "reclassify_not_queued" for l in self.w.logs))

    def test_other_methods_are_not_allowed(self):
        r = self.w.call("GET", f"/trusted-sender/classify/{EVENT}", client=self.owner, scopes=SCOPES)
        self.assertEqual((r.status, r.headers.get("Allow")), (405, "POST"))

    def test_nothing_is_written_to_the_event_log(self):
        self.post(self.owner)
        self.assertEqual(self.w.store._events, {})


if __name__ == "__main__":
    unittest.main()
