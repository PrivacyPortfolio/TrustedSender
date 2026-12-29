import contextlib
import io
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import example

NAME = "agents-read-body"


class Scenario(unittest.TestCase):
    def test_no_until_the_trusted_sender_says_yes(self):
        host = example.Installation()
        self.assertEqual((host.look_up(NAME)["value"], host.look_up(NAME)["set"]), ("no", False))
        self.assertEqual(host.choose(host.sender, NAME, "yes")[0], 200)
        self.assertEqual((host.look_up(NAME)["value"], host.look_up(NAME)["set"]), ("yes", True))
        self.assertEqual(host.choose(host.agent, NAME, "yes")[0], 403)
        self.assertEqual(len(host.log._events), 1)

    def test_the_story_runs(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            example.main()
        self.assertIn("403 person_needed", out.getvalue())


if __name__ == "__main__":
    unittest.main()
