"""Tests for sent_log.py: the real SES adapter with a fake SES client, and the real event service in memory."""
import json
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

import idmint  # noqa: E402
import sent_log  # noqa: E402
import transport_adapter as ta  # noqa: E402
import trusted_sender_service as tss  # noqa: E402

TASK = "3f2c9a60-1111-4222-8333-444455556666"
MESSAGE = "01890a5d-ac96-774b-bcce-b302099a8057"


class FakeSes:
    def __init__(self):
        self.calls = []

    def send_email(self, **kw):
        self.calls.append(kw)
        return {"MessageId": "0100abc-000000"}


class SendAndLog(unittest.TestCase):
    def setUp(self):
        with open(os.path.join(HERE, "..", "..", "data-dictionary", "dictionary.source.json"), encoding="utf-8") as f:
            dictionary = json.load(f)
        self.store, self.ses, self.entity = tss.MemoryStore(), FakeSes(), idmint.mint_entity_id()
        self.service = tss.TrustedSenderService(dictionary, self.store, None)
        self.adapter = ta.SesAdapter("us-east-1", "tls", ta.InMemoryStore(), client=self.ses,
                                     capture_bcc="capture@example.test")
        self.request = ta.SendRequest(task_id=TASK, message_id=MESSAGE, idempotency_key="k1", sender="a@example.org",
                                      to=["b@example.test"], subject="s", text="t", cleared=frozenset(["b@example.test"]))

    def send(self):
        return sent_log.send_and_log(self.adapter, self.service, self.request, system_entity=self.entity, region="us-east-1")

    def test_copies_the_capture_address_and_logs_the_message_id(self):
        _, receipt = self.send()
        self.assertEqual(self.ses.calls[0]["Destination"]["BccAddresses"], ["capture@example.test"])
        record = self.store.get(receipt["event_id"])
        self.assertEqual(record["evidence"], {"rfcMessageId": "<0100abc-000000@email.amazonses.com>"})
        self.assertEqual(record["message"], MESSAGE)
        self.assertNotIn("example", json.dumps(record["evidence"]).replace("amazonses", ""))

    def test_a_retry_sends_once_and_logs_once(self):
        first, second = self.send()[1], self.send()[1]
        self.assertEqual(len(self.ses.calls), 1)
        self.assertEqual((second["status"], second["event_id"]), ("duplicate", first["event_id"]))

    def test_without_a_capture_address_nothing_is_sent(self):
        self.adapter.capture_bcc = None
        with self.assertRaises(ValueError):
            self.send()
        self.assertEqual(self.ses.calls, [])

    def test_only_the_system_may_look_up_events(self):
        with self.assertRaises(tss.NotAuthorized):
            self.service.find_logged("x", principal=tss.Principal(self.entity, "human"))


if __name__ == "__main__":
    unittest.main()
