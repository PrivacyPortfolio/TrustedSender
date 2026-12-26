"""Tests for send_one.py: the real SES adapter with a fake SES client, and the real event service in memory."""
import contextlib
import io
import json
import os
import re
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

import idmint  # noqa: E402
import send_one  # noqa: E402
import trusted_sender_service as tss  # noqa: E402


class FakeSes:
    def __init__(self, fail=None):
        self.calls, self.fail = [], fail

    def send_email(self, **kw):
        if self.fail:
            raise self.fail
        self.calls.append(kw)
        return {"MessageId": "0100abc-000000"}


class SendOne(unittest.TestCase):
    def setUp(self):
        with open(os.path.join(HERE, "..", "..", "data-dictionary", "dictionary.source.json"), encoding="utf-8") as f:
            dictionary = json.load(f)
        self.store, self.ses = tss.MemoryStore(), FakeSes()
        self.service = tss.TrustedSenderService(dictionary, self.store, None)
        self.env = {"TABLE_NAME": "t", "SYSTEM_ENTITY_ID": idmint.mint_entity_id(), "OWN_DOMAINS": "own.test, other.test",
                    "SENDER": "me@own.test", "CAPTURE_BCC": "capture@inbound.own.test", "CONFIG_SET": "tls"}

    def run_main(self, argv, env=None, ses=None, region="us-east-1"):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = send_one.main(argv, environ=self.env if env is None else env, ses_client=ses or self.ses,
                                 service=self.service, region=region)
        return code, out.getvalue(), err.getvalue()

    def args(self, *to):
        return ["--to", *(to or ("you@own.test",)), "--subject", "s", "--text", "t"]

    def test_sends_once_with_the_capture_copy_and_logs_the_message_id(self):
        code, out, err = self.run_main(self.args())
        self.assertEqual((code, err), (0, ""))
        (call,) = self.ses.calls
        self.assertEqual((call["Destination"]["ToAddresses"], call["Destination"]["BccAddresses"], call["ConfigurationSetName"]),
                         (["you@own.test"], ["capture@inbound.own.test"], "tls"))
        event_id = re.search(r"EmailSent (\S+) \(", out).group(1)
        record = self.store.get(event_id)
        self.assertEqual(record["evidence"], {"rfcMessageId": "<0100abc-000000@email.amazonses.com>"})
        self.assertRegex(record["message"], tss.FORMATS["message-id"])
        self.assertIn("0100abc-000000", out)

    def test_each_run_is_its_own_send(self):
        self.run_main(self.args())
        self.run_main(self.args())
        self.assertEqual(len(self.ses.calls), 2)

    def test_a_recipient_outside_the_own_domains_is_refused_before_anything_is_sent(self):
        code, out, err = self.run_main(self.args("you@own.test", "someone@elsewhere.test"))
        self.assertEqual((code, self.ses.calls, out), (2, [], ""))
        self.assertIn("outside OWN_DOMAINS", err)
        self.assertNotIn("elsewhere", err)                       # the address itself is not echoed

    def test_a_lookalike_domain_is_not_an_own_domain(self):
        for address in ("a@notown.test", "a@own.test.evil.test", "a@own.testx", "no-at-sign"):
            self.assertEqual(send_one.outside([address], ["own.test"]), [address], address)
        self.assertEqual(send_one.outside(["a@own.test", "b@mail.own.test", "C@OWN.TEST"], ["own.test"]), [])

    def test_a_sender_outside_the_own_domains_is_refused(self):
        env = {**self.env, "SENDER": "me@elsewhere.test"}
        code, _, _ = self.run_main(self.args(), env=env)
        self.assertEqual((code, self.ses.calls), (2, []))

    def test_a_missing_setting_is_named_and_nothing_is_sent(self):
        env = {k: v for k, v in self.env.items() if k not in ("CAPTURE_BCC", "CONFIG_SET")}
        code, _, err = self.run_main(self.args(), env=env)
        self.assertEqual((code, self.ses.calls), (2, []))
        self.assertIn("CAPTURE_BCC, CONFIG_SET", err)

    def test_no_region_is_a_message(self):
        code, _, err = self.run_main(self.args(), region=None)
        self.assertEqual((code, err.strip(), self.ses.calls), (2, "error: set AWS_DEFAULT_REGION", []))

    def test_a_refused_send_logs_no_event(self):
        code, _, err = self.run_main(self.args(), ses=FakeSes(fail=RuntimeError("boom")))
        self.assertEqual(code, 1)
        self.assertIn("boom", err)
        self.assertEqual(self.store._events, {})


if __name__ == "__main__":
    unittest.main()
