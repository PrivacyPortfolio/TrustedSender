import contextlib
import io
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import example


class Scenario(unittest.TestCase):
    def test_mail_from_that_address_is_closed_to_agents_until_a_person_says_otherwise(self):
        host = example.Installation()
        order, odd, other = host.arrives(example.SUPPLIER, "one"), host.arrives(example.SUPPLIER, "two"), host.arrives(example.OTHER, "three")
        self.assertEqual([host.states.for_agents(m) for m in (order, odd, other)], [True] * 3)
        status, asked = host.report(host.agent, odd)
        self.assertEqual((status, asked["status"]), (202, "open"))
        later = host.arrives(example.SUPPLIER, "four")
        self.assertEqual([host.states.for_agents(m) for m in (order, odd, later, other)], [False, False, False, True])
        self.assertEqual(host.answer(host.agent, asked["requestId"], "withdrawn")[0], 403)
        self.assertEqual(host.answer(host.person, asked["requestId"], "refused", "it is theirs")[1]["status"], "refused")
        self.assertEqual([host.states.for_agents(m) for m in (order, odd, later)], [True] * 3)

    def test_done_closes_the_address_for_good(self):
        host = example.Installation()
        odd = host.arrives(example.SUPPLIER, "one")
        asked = host.report(host.person, odd)[1]
        self.assertEqual(host.answer(host.person, asked["requestId"], "done")[1]["status"], "done")
        self.assertEqual([host.states.now(m) for m in (odd, host.arrives(example.SUPPLIER, "two"))], ["block", "block"])
        self.assertEqual(host.writes(example.SUPPLIER, example.OTHER), [example.OTHER])
        self.assertEqual(host.writes(example.SUPPLIER), [])

    def test_the_log_shows_it_and_neither_an_address_nor_the_reason_given(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            example.main()
        log = out.getvalue().split("The event log:")[1]
        self.assertRegex(log, r"RequestRecorded .*FileComplaint.*phishing")
        for private in ("supplier", "called"):
            self.assertNotIn(private, log)


if __name__ == "__main__":
    unittest.main()
