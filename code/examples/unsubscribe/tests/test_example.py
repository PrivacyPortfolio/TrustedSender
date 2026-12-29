import contextlib
import io
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import example

NEWS, BOTH = ["news"], ["news", "Program messages"]


class Scenario(unittest.TestCase):
    def test_who_is_reached_after_each_step(self):
        self.assertEqual([[r["Sam"], r["Ann"], r["Pat"]] for _, r in example.story(example.Host())], [
            [NEWS, NEWS, BOTH],                       # Pat is registered
            [[], NEWS, BOTH],                         # Sam: one-click
            [[], [], BOTH],                           # Ann: general
            [[], [], ["Program messages"]],           # Pat: general, and still registered
            [[], [], []],                             # Pat: universal
            [[], [], BOTH]])                          # Pat registers again; nobody else is affected

    def test_the_log_names_nobody(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            example.main()
        log = out.getvalue().split("What the event log")[1]
        self.assertIn("resumed", log)
        self.assertNotIn("@", log)


if __name__ == "__main__":
    unittest.main()
