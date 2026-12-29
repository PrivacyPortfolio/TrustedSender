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
        self.host.happens()

    def kinds(self, who, **query):
        return sorted(e["type"] for e in self.host.activity(who, **query)["items"])

    def test_the_shop_finds_its_own_events_and_nobody_else_does(self):
        shop, other = self.host.entity(self.host.shop), self.host.entity(self.host.other)
        mine = ["PreferencesChanged", "RecordAccessed", "RegistrationStatusChanged", "RequestRecorded", "RequestStatusChanged"]
        self.assertEqual((self.kinds(shop), self.kinds(other)), (mine, ["RecordAccessed"]))
        self.assertEqual(self.kinds(self.host.host, trusted_sender=self.host.shop), sorted(mine + ["RecordAccessed"]))     # its own look is logged as well

    def test_the_story_runs(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            example.main()
        self.assertIn("finds 0 events", out.getvalue())
        self.assertIn("newest event there is now: RecordAccessed", out.getvalue())
        self.assertIn("page 2", out.getvalue())
        self.assertNotIn("page 3", out.getvalue())


if __name__ == "__main__":
    unittest.main()
