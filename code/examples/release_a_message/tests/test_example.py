import contextlib
import io
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import example


class Scenario(unittest.TestCase):
    def test_one_message_is_released_by_somebody_else_than_who_asked(self):
        host = example.Installation()
        message, other = host.arrives("one"), host.arrives("two")
        self.assertEqual(host.states.now(message), "hold")
        status, asked = host.ask(host.worker, message)
        self.assertEqual((status, asked["status"]), (202, "open"))
        self.assertEqual(host.accept(host.worker, asked["requestId"])[0], 403)
        self.assertFalse(host.states.for_agents(message))
        self.assertEqual(host.accept(host.approver, asked["requestId"])[1]["status"], "done")
        self.assertTrue(host.states.for_agents(message))
        self.assertFalse(host.states.for_agents(other))
        self.assertFalse(host.states.for_agents(host.arrives("three")))

    def test_the_log_shows_the_release_and_no_address(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            example.main()
        log = out.getvalue().split("The event log:")[1]
        self.assertRegex(log, r"MessageReleased +by the authorized agent")
        self.assertNotIn("supplier", log)


if __name__ == "__main__":
    unittest.main()
