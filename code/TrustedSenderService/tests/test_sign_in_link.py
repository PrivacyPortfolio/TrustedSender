"""Asking for a new sign-in link: who gets one, that nobody learns anything from asking, and that it cannot be used to flood somebody."""
import json
import re
import unittest
from datetime import timedelta

import test_registration_set as pages  # it puts the code under test on the path
import registration_handler as rh
import sign_in_link
import sign_in_tickets
import stops
from test_registration_set import base, post

URL, SITE = "https://www.host.example/sign-in.html", "https://www.host.example"
ANN = "lee@shop.example"


class Asking(unittest.TestCase):
    def setUp(self):
        base.Registrations.setUp(self)
        self.now, self.outbox, self.lines = pages.vf.datetime(2026, 12, 31, tzinfo=pages.vf.timezone.utc), [], []
        self.links = sign_in_link.SignInLink(self.registry, self.outbox.append, URL, clock=lambda: self.now)
        self.tsid = self.intake.submit(base.payload("legal"))

    def accept(self):
        self.intake.accept(self.tsid)

    def ask(self, body, links=True, limits=None, method="POST"):
        event = post(body if isinstance(body, str) else json.dumps(body))
        event["requestContext"]["http"].update(sourceIp="192.0.2.1", method=method)
        out = rh.handle_link(event, self.links if links is True else links, SITE, self.lines.append, limits)
        return out["statusCode"], out["body"]

    def test_the_contact_of_an_accepted_registration_gets_one_that_works(self):
        self.accept()
        self.assertEqual(self.ask({"email": ANN.upper()}), (200, '{"ok": true}'))
        [mail] = self.outbox
        self.assertEqual((mail["to"], mail["subject"]), (ANN, "Your new sign-in link for Example Host"))
        ticket = re.search(re.escape(URL) + r"#ticket=([\w-]+)", mail["text"]).group(1)
        tickets = sign_in_tickets.Tickets(self.registry.items, lambda: self.now.timestamp())
        self.assertEqual((tickets.row(ticket)["trusted_sender_id"], tickets.row(ticket)["again"]), (self.tsid, True))
        self.now += timedelta(hours=1)
        with self.assertRaises(sign_in_tickets.Refused):
            tickets.row(ticket)
        self.assertNotIn(ticket, repr(self.registry.items.items))
        for part in ("html", "text"):
            self.assertIn("within one hour", mail[part])
            self.assertNotIn("Lee", mail[part])

    def test_everybody_else_gets_the_same_answer_and_no_mail(self):
        self.assertEqual(self.ask({"email": ANN}), (200, '{"ok": true}'))                    # pending: nobody has confirmed it
        self.accept()
        self.registry.bind("colleague@shop.example", self.tsid, added_by="contact", link_status="confirmed")
        for address in ("nobody@else.example", "colleague@shop.example", "not an address", ""):
            self.assertEqual(self.ask({"email": address}), (200, '{"ok": true}'), address)
        for status in ("suspended", "revoked"):
            self.registry.set_status(self.tsid, status)
            self.assertEqual(self.ask({"email": ANN}), (200, '{"ok": true}'))
        self.assertEqual((self.outbox, self.lines), ([], []))

    def test_one_an_hour_for_an_address_even_if_sending_fails(self):
        self.accept()
        self.assertEqual([self.links.request(ANN) for _ in range(2)], [1, 0])
        self.now += timedelta(hours=1, seconds=1)

        def fails(message):
            raise OSError
        self.links._send = fails
        with self.assertRaises(OSError):
            self.links.request(ANN)
        self.assertEqual(self.links.request(ANN), 0)

    def test_a_closed_address_gets_none_and_the_answer_is_the_same(self):
        self.accept()

        def closed(message):
            raise stops.Withheld
        self.links._send = closed
        self.assertEqual(self.ask({"email": ANN}), (200, '{"ok": true}'))

    def test_the_limits_count(self):
        self.accept()

        class Limits:
            visitors, everyone, asked = True, True, 0

            def visitor(self, ip):
                return self.visitors

            def total(self):
                self.asked += 1
                return self.everyone
        limits = Limits()
        self.ask({"email": "nobody@else.example"}, limits=limits)
        self.assertEqual(limits.asked, 0)                                                   # only what would be mailed counts
        limits.everyone = False
        self.assertEqual(self.ask({"email": ANN}, limits=limits), (200, '{"ok": true}'))
        self.assertEqual((self.outbox, [ln["msg"] for ln in self.lines]), ([], ["registration_limit_for_everyone"]))
        limits.visitors = False
        self.assertEqual(self.ask({"email": ANN}, limits=limits)[0], 429)

    def test_what_is_no_request(self):
        for body in ("", "[]", "{", "{}", '{"email": 5}', '"x"', "x" * 30_000):
            self.assertEqual(self.ask(body)[0], 400, body[:20])
        self.assertEqual((self.ask({"email": ANN}, method="GET")[0], self.ask("", method="OPTIONS")[0], self.ask({"email": ANN}, links=None)[0]), (405, 204, 503))


if __name__ == "__main__":
    unittest.main()
