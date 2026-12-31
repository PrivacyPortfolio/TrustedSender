"""What became of a message: each TrustedSender sees its own, in words that give nothing away, and nobody sees a shared or claimed address's."""
import json
import unittest

import boto3
from moto import mock_aws

import support as s
import message_routes
import message_state
import messages
import test_request_routes as base

PATH = "/trusted-sender/messages"


class World(base.Desk):
    def __init__(self, items=None):
        super().__init__()
        self.rows = items or s.rg.MemoryItems()
        self.states = message_state.MessageStates(self.rows)
        self.deps.messages = messages.Messages(self.service, self.store, self.states, self.org, self.registry)
        self.router = s.Router([*base.request_routes.OPERATIONS, *message_routes.OPERATIONS], self.deps)

    def arrives(self, action=None, whose=None, **evidence):
        self.n += 1
        self.clock.ms += 1000
        m = self.service.process_event({"type": "EmailReceived", "idempotency_key": f"m{self.n}", "actor_type": "system", "actor": self.system, "acted_for": self.system,
                                        "evidence": {"rfcMessageId": f"<{self.n}@shop.example>", "s3Key": "secret-place", **evidence}},
                                       principal=s.tss.Principal(self.system, "system"))["event_id"]
        if action:
            self.states.decided(m, 1, "secret-event", action, "secret-rules", "secret-sender", True)
        self.states.belongs(m, whose or self.sender)
        return m

    def read(self, who, path=PATH, **query):
        r = self.req(who, "GET", path, query=query)
        return r.body if r.status == 200 else (r.status, r.body["code"])


class Statuses(unittest.TestCase):
    def setUp(self):
        self.w = World()

    def test_each_status_in_its_own_words(self):
        w, got = self.w, {}
        got["waiting"] = w.arrives()
        got["received"] = w.arrives("allow")
        got["owner only"] = w.arrives("restrict")
        got["held"] = w.arrives("hold")
        got["released"] = w.arrives("hold")
        w.states.released(got["released"], "secret-event")
        got["complaint"] = w.arrives("allow")
        w.states.hold(got["complaint"], "secret-request")
        got["closed"] = w.arrives("allow")
        w.states.close(got["closed"], "secret-request")
        got["unknown word"] = w.arrives("teleport")
        shown = {i["messageEventId"]: (i["status"], i.get("reason")) for i in w.read("sender")["items"]}
        self.assertEqual({k: shown[m] for k, m in got.items()}, {
            "waiting": ("waiting", None), "received": ("received", None), "owner only": ("received", None), "held": ("held", "not-confirmed"), "released": ("released", None),
            "complaint": ("held", "under-complaint"), "closed": ("closed", None), "unknown word": ("waiting", None)})
        text = json.dumps(w.read("sender"))
        for hidden in ("secret", "restrict", "teleport", "ent_"):
            self.assertNotIn(hidden, text)

    def test_when_it_came_and_its_own_id(self):
        m = self.w.arrives("allow")
        [item] = self.w.read("sender")["items"]
        self.assertEqual((item["messageEventId"], item["messageId"]), (m, f"<{self.w.n}@shop.example>"))
        self.assertEqual(item["receivedAt"], self.w.store.get(m)["recorded_at"])
        self.assertEqual(self.w.read("sender", f"{PATH}/{m}"), item)
        self.w.arrives("allow", rfcMessageId="x" * 5000)
        self.assertEqual(len(self.w.read("sender")["items"][0]["messageId"]), 998)

    def test_each_sees_its_own_and_no_other(self):
        mine, theirs = self.w.arrives("allow"), self.w.arrives("hold", whose=self.w.sender2)
        self.assertEqual([i["messageEventId"] for i in self.w.read("sender")["items"]], [mine])
        for path in (f"{PATH}/{theirs}", f"{PATH}/{s.idmint.mint_event_id()[0]}", f"{PATH}/x"):
            self.assertEqual(self.w.read("sender", path), (404, "unknown_message"))
        self.assertEqual(self.w.read("sender", trusted_sender=self.w.ts2), (403, "forbidden"))
        self.assertEqual(self.w.read("sender", f"{PATH}/{theirs}", trusted_sender=self.w.ts2), (403, "forbidden"))
        self.assertEqual(self.w.read("recipient"), (403, "forbidden"))

    def test_the_hosts_side_names_whose(self):
        m = self.w.arrives("hold")
        for who in ("owner", "helper"):
            self.assertEqual([i["messageEventId"] for i in self.w.read(who, trusted_sender=self.w.ts)["items"]], [m])
            self.assertEqual(self.w.read(who, f"{PATH}/{m}", trusted_sender=self.w.ts)["status"], "held")
            self.assertEqual(self.w.read(who, trusted_sender=self.w.ts2)["items"], [])
            self.assertEqual(self.w.read(who), (400, "invalid_request"))
            self.assertEqual(self.w.read(who, trusted_sender="A" * len(self.w.ts)), (404, "unknown_trusted_sender"))

    def pages(self, w):
        made = [w.arrives("allow") for _ in range(7)]
        w.arrives("allow", whose=w.sender2)
        for size in (1, 3, 7, 100):
            got, before = [], None
            for _ in range(10):                                        # and never on and on
                page = w.read("sender", limit=str(size), **({"before": before} if before else {}))
                self.assertLessEqual(len(page["items"]), size)
                got += [i["messageEventId"] for i in page["items"]]
                before = page.get("next")
                if not before:
                    break
            self.assertEqual(got, made[::-1], size)

    def test_page_by_page_newest_first(self):
        self.pages(self.w)
        with mock_aws():
            ddb = boto3.client("dynamodb", region_name="us-east-1")
            s.rg.DynamoItems.create_table(ddb, "requests")
            self.pages(World(s.rg.DynamoItems(ddb, "requests")))

    def test_what_is_refused(self):
        for query in ({"limit": "0"}, {"limit": "101"}, {"limit": "x"}, {"limit": "-1"}, {"before": "x"}, {"entity": self.w.sender2}, {"trusted_sender": "x"}):
            self.assertEqual(self.w.read("sender", **query), (400, "invalid_request"), query)
        self.w.deps.messages = None
        self.assertEqual(self.w.read("sender"), (503, "messages_unavailable"))


if __name__ == "__main__":
    unittest.main()
