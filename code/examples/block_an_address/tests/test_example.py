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
        self.message, self.dns = example.signed_message(example.SENDER)

    def decision(self):
        d = self.host.arrives(self.message, self.dns)
        return d.action, d.reason_code

    def test_held_then_allowed_then_blocked(self):
        self.assertEqual(self.decision(), ("hold", "not-on-allow-list"))
        status, asked = self.host.ask(self.host.agent, "AllowAddress", example.SENDER)
        self.assertEqual((status, asked["status"], self.decision()[0]), (202, "open", "hold"))      # asking changes nothing
        status, answer = self.host.accept(asked["requestId"])
        self.assertEqual((status, answer["status"], self.decision()), (200, "done", ("allow", "allowed")))
        status, blocked = self.host.ask(self.host.host, "BlockAddress", example.SENDER)
        self.assertEqual((status, blocked["status"], self.decision()), (200, "done", ("block", "blocked")))

    def test_allowing_an_address_does_not_let_a_forged_message_in(self):
        self.host.ask(self.host.host, "AllowAddress", example.SENDER)
        forged = self.message.replace(b"The update is ready", b"Please pay at once")
        self.assertEqual(self.host.arrives(forged, self.dns).action, "hold")

    def test_the_printed_story_and_log_name_no_address_in_an_event(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            example.main()
        log = out.getvalue().split("The event log:")[1]
        self.assertEqual(log.count("MailPolicyChanged"), 2)
        self.assertNotIn(example.SENDER, log)


if __name__ == "__main__":
    unittest.main()
