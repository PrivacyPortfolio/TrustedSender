import contextlib
import io
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import example


class Scenario(unittest.TestCase):
    def setUp(self):
        self.host = example.Installation()

    def test_the_request_reaches_one_sender_and_is_an_event(self):
        status, asked = self.host.stop_texting(self.host.shop)
        self.assertEqual((status, asked["status"]), (202, "open"))
        [seen] = self.host.waiting_for(self.host.shop)
        self.assertEqual((seen["action"], seen["parameters"], seen["waitingOn"]), ("LimitProcessing", {"channels": ["sms"]}, "counterparty"))
        self.assertEqual(self.host.waiting_for(self.host.other), [])
        [event] = [e for e in self.host.log._events.values() if e["type"] == "RequestRecorded"]
        self.assertEqual((event["event_id"], event["evidence"]["kind"], event["evidence"]["direction"]), (asked["requestId"], "LimitProcessing", "from-owner"))

    def test_only_the_sender_that_was_asked_answers(self):
        _, asked = self.host.stop_texting(self.host.shop)
        self.assertEqual(self.host.answer(self.host.other, asked["requestId"], "accepted")[0], 404)
        self.assertEqual(self.host.answer(self.host.shop, asked["requestId"], "done")[1]["status"], "done")

    def test_the_story_runs(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            example.main()
        self.assertIn("The shop answers: done.", out.getvalue())


if __name__ == "__main__":
    unittest.main()
