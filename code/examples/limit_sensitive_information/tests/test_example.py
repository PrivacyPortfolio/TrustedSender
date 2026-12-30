import contextlib
import io
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import example


class Scenario(unittest.TestCase):
    def test_the_story_runs(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            example.main()
        for line in ("agent opens it: no (owner_said_no).", "tries again: no (sender_said_no).", "Now: yes.", "information: applied.",
                     "same message: no (sender_limited_it).", "tries to end it: 403.", "takes it back. The same message: yes."):
            self.assertIn(line, out.getvalue())
        self.assertNotIn("Monday", out.getvalue())


if __name__ == "__main__":
    unittest.main()
