"""The Host hears that something waits: what counts, how rarely, and that the message gives nothing away. With the real request desk."""
import json
import unittest

import support as s
import held_mail
import host_notice
import message_state
import test_request_routes as base

SENDER = "ann@shop.example"


class World(base.Desk):
    def __init__(self):
        super().__init__()
        self.states = message_state.MessageStates(self.items)
        self.held, self.outbox, self.fail, self.made = held_mail.HeldMail(self.items, None, "", clock_ms=self.clock), [], None, 0
        self.notice = host_notice.HostNotice(self.items, self.held, self.org, "me@host.example", self.send, self.clock, self.new_id)

    def new_id(self):
        self.made += 1
        return f"message-{self.made}"

    def send(self, message):
        if self.fail:
            raise self.fail
        self.outbox.append(message)

    def comes(self, state="hold", look=True, tell=True):
        m = base.idmint.mint_event_id()[0]
        self.states.decided(m, 1, "e", state, "r", "h", True, look=look)
        if tell:
            self.states.look_at(m)
        return m

    def goes(self):
        m = base.idmint.mint_event_id()[0]
        self.items.put(("OUT", f"MSG#{m}", {"key": "k", "sha256": "x", "reason": "stop-word", "at": str(self.clock.ms)}))
        return m

    def counts(self):
        return tuple(len(v) for v in self.notice.waiting().values())


class What(unittest.TestCase):
    def setUp(self):
        self.w = World()

    def test_requests_that_wait_for_the_host(self):
        w = self.w
        task = w.ask("sender", "RequestTask", task="x").body["requestId"]
        w.ask("helper", "ProposeAgreement", to=w.ts, terms="x")                                 # the owner has to let it go out
        theirs = w.ask("owner", "RequestTask", to=w.ts, task="x").body["requestId"]             # that one waits for the TrustedSender
        self.assertEqual(w.counts(), (2, 0, 0))
        self.assertNotIn(theirs, w.notice.waiting()["requests"])
        w.answer("owner", task, "accepted")
        self.assertEqual(w.counts(), (2, 0, 0), "said yes, and not done yet")
        w.answer("owner", task, "done")
        self.assertEqual(w.counts(), (1, 0, 0))

    def test_mail_that_somebody_has_to_look_at(self):
        w = self.w
        one, gone, complained = w.comes(), w.comes(), w.comes()
        w.comes(look=False, tell=False)                                                          # a stranger's, or one that the TrustedSender can answer
        w.states.released(gone, "x")
        w.states.hold(complained, "a-request")                                                   # that is counted as a request
        self.assertEqual(w.notice.waiting()["incoming"], [one])

    def test_mail_that_was_to_go_out(self):
        w = self.w
        a, b, c = w.goes(), w.goes(), w.goes()
        w.items.put((f"OUT#{a}", "END", {"state": "released"}))
        self.assertEqual(sorted(w.notice.waiting()["outgoing"]), sorted([b, c]))
        w.clock.ms += held_mail.DAYS * held_mail.DAY + 1
        self.assertEqual(w.notice.waiting()["outgoing"], [])


class When(unittest.TestCase):
    def setUp(self):
        self.w = World()

    def after(self, days):
        self.w.clock.ms += int(days * host_notice.DAY)
        return self.w.notice.run()

    def test_nothing_waits_nothing_is_sent(self):
        self.assertEqual((self.w.notice.run(), self.w.outbox), ("quiet", []))

    def test_once_a_day_for_something_new_and_once_a_week_for_something_old(self):
        self.w.goes()
        self.assertEqual([self.w.notice.run(), self.w.notice.run()], ["sent", "quiet"])
        self.w.comes()
        self.assertEqual([self.after(0.9), self.after(0.2)], ["quiet", "sent"])
        self.assertEqual([self.after(1.1), self.after(5), self.after(1), self.after(0.1)], ["quiet", "quiet", "sent", "quiet"])
        self.assertEqual(len({m["message_id"] for m in self.w.outbox}), 3)

    def test_a_failure_is_tried_again_as_the_same_message(self):
        self.w.goes()
        self.w.fail = OSError()
        for _ in range(2):
            with self.assertRaises(OSError):
                self.w.notice.run()
        self.w.fail = None
        self.assertEqual((self.w.notice.run(), self.w.outbox[0]["message_id"], self.w.made), ("sent", "message-1", 1))

    def test_it_has_numbers_and_nothing_else(self):
        w = self.w
        w.ask("sender", "RequestTask", task="call about the biopsy")
        w.goes(), w.goes(), w.comes()
        w.notice.run()
        [m] = w.outbox
        for line in ("1 request waits", "2 messages of yours wait", "1 message from a TrustedSender waits"):
            self.assertIn(line, m["text"])
        self.assertEqual((m["to"], m["filled"]), ("me@host.example", []))
        self.assertNotRegex(json.dumps(m), r"(?i)biopsy|shop\.example|https?:|www\.|ent_|[0-9a-f]{8}-")


if __name__ == "__main__":
    unittest.main()
