import contextlib
import io
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import example


class Scenario(unittest.TestCase):
    def test_every_clause_is_shown_and_kept(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            example.main()
        text = out.getvalue()
        for number, wording in example.CLAUSES.items():
            self.assertIn(f'{number}  "{wording}"', text)
        for line in ("limited are sms, voice", "409 not_a_question", "before the objection: sent.", "through it: not sent.", "400 not_listed",
                     "end Pat's objection: 403 not_yours_to_answer", "Pat ends it: withdrawn. Mail to Pat through Example Mail Service: sent.",
                     "a colleague: sent. A notice to Pat about the Program: sent.", "same as the Host: True"):
            self.assertIn(line, text)
        self.assertNotIn("partner.example", text)


if __name__ == "__main__":
    unittest.main()
