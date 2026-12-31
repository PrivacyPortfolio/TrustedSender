"""A held message: a person looks at it, says that it was theirs, and it is through. Or that it was not. Whose word counts, and when it does not."""
import hashlib
import json
import re
import unittest

import boto3
from moto import mock_aws

import support as s
import carry_out
import complaints
import event_actions
import message_routes
import messages
import oauth_clients as oc
import request_desk
import test_messages
import test_request_routes as base

PATH = "/trusted-sender/messages"
RAW = b"From: ann@shop.example\r\nSubject: Order\r\nDate: today\r\n\r\nSee https://shop.example/x\r\n"


class World(test_messages.World):
    def __init__(self, s3):
        super().__init__()
        self.s3, self.clients = s3, oc.MemoryClientStore()
        self.states = messages.ms.MessageStates(self.items)
        self.deps.messages = self.mail = messages.Messages(self.service, self.store, self.states, self.org, s.rg.Directory(self.registry.items), s3=s3, clients=self.clients,
                                                           system=self.system, clock_ms=self.clock)
        self.deps.desk = self.desk = request_desk.RequestDesk(
            self.service, self.items, self.org, self.system, s.DICTIONARY["requests"]["statuses"], registry=self.registry, clock_ms=self.clock, mail=self.mail,
            carriers={"ReleaseMessage": carry_out.Releases(self.service, self.store, self.states, self.org, self.system)},
            offers=event_actions.EventActions(s.DICTIONARY, self.store, self.org, self.system), complaints=complaints.Complaints(self.store, self.states, self.registry))
        self.clients.create(oc.Client(self.sender, self.sender, "human", status="active"))
        self.agent = (self.client(), "agent", self.sender)
        self.reps.add(self.agent[0], self.sender, "manager", s.NOW - 1)

    def comes(self, action="hold", raw=RAW, whose=None, marks=None, **evidence):
        self.n += 1
        key = f"raw/{self.n}"
        self.s3.put_object(Bucket="mail", Key=key, Body=raw)
        m = self.arrives(whose=whose, **{"pointerStatus": "ok", "s3Bucket": "mail", "s3Key": key, "sha256": hashlib.sha256(raw).hexdigest(), **evidence})
        decided = self.service.process_event({"type": "MessageClassified", "idempotency_key": f"c{self.n}", "actor_type": "system", "actor": self.system, "acted_for": self.system,
                                              "evidence": {"emailReceivedEventId": m, "action": action, "reasonCode": "good-standing-unauthenticated", "senderClass": "TrustedSender"}},
                                             principal=s.tss.Principal(self.system, "system"))["event_id"]
        self.states.decided(m, 1, decided, action, "rules", "hash", True, **(marks or {}))
        return m

    def copy(self, who, m, **query):
        return self.read(who, f"{PATH}/{m}/copy", **query)

    def ours(self, who, m, **kw):
        r = self.ask(who, "ReleaseMessage", event_id=m, **kw)
        return r.body.get("status") if r.status < 300 else (r.status, r.body["code"])


class Base(unittest.TestCase):
    def setUp(self):
        aws = mock_aws()
        aws.start()
        self.addCleanup(aws.stop)
        s3 = boto3.client("s3", region_name="us-east-1")
        s3.create_bucket(Bucket="mail")
        self.w = World(s3)


class Looking(Base):
    def test_the_contact_in_person_sees_the_words(self):
        m = self.w.comes()
        got = self.w.copy("sender", m)
        self.assertEqual((got["messageEventId"], got["from"], got["subject"], got["text"]), (m, "ann@shop.example", "Order", "See hxxps://shop[.]example/x"))
        self.assertEqual(self.w.copy("owner", m, trusted_sender=self.w.ts), got)

    def test_nobody_else_does(self):
        m = self.w.comes()
        lesser = (self.w.client("manager"), "human", self.w.org)
        for who, query, want in (("sender2", {}, (404, "unknown_message")), (self.w.agent, {}, (403, "a_person_looks")), ("helper", {"trusted_sender": self.w.ts}, (403, "a_person_looks")),
                                 (lesser, {"trusted_sender": self.w.ts}, (403, "forbidden")), ("recipient", {}, (403, "forbidden")), ("owner", {"trusted_sender": self.w.ts2}, (404, "unknown_message"))):
            self.assertEqual(self.w.copy(who, m, **query), want)
        self.assertEqual(self.w.events("RecordAccessed"), [])

    def test_only_while_it_is_held(self):
        for action in ("allow", "restrict", "block"):
            self.assertEqual(self.w.copy("sender", self.w.comes(action)), (409, "not_held"))
        m = self.w.comes()
        self.w.states.released(m, "x")
        self.assertEqual(self.w.copy("sender", m), (409, "not_held"))

    def test_each_look_is_logged_where_they_see_it_or_there_is_none(self):
        m = self.w.comes()
        self.w.copy("sender", m), self.w.copy("sender", m), self.w.copy("owner", m, trusted_sender=self.w.ts)
        got = self.w.events("RecordAccessed")
        self.assertEqual([(e["evidence"]["recordKind"], e["evidence"]["access"], e["evidence"]["readerSide"], s.tss.about(e)) for e in got],
                         [("message", "body", side, self.w.sender) for side in ("self", "self", "host")])
        self.assertNotIn("Order", json.dumps(got) + json.dumps(self.w.logs))

        def fails(*a, **k):
            raise OSError
        self.w.service.process_event = fails
        self.assertEqual(self.w.copy("sender", m), (500, "server_error"))

    def test_one_that_changed_is_gone_or_is_too_large_is_not_shown(self):
        for evidence, want in (({"sha256": "0" * 64}, "copy_unavailable"), ({"s3Key": "gone"}, "copy_unavailable"), ({"pointerStatus": "missing"}, "copy_unavailable")):
            self.assertEqual(self.w.copy("sender", self.w.comes(**evidence)), (503, want))
        large, messages.MAX_COPY = messages.MAX_COPY, 20
        try:
            self.assertEqual(self.w.copy("sender", self.w.comes()), (409, "too_large"))
        finally:
            messages.MAX_COPY = large
        self.w.mail._s3 = None
        self.assertEqual(self.w.copy("sender", self.w.comes()), (503, "copy_unavailable"))


class ForTheOwnerOnly(Base):
    def all_they_see(self, m, w):
        """Everything that a TrustedSender can ask about a message, before and after they say that it was theirs, with the ids and times taken out."""
        def seen():
            said = json.dumps([w.read("sender", f"{PATH}/{m}"), w.copy("sender", m)])
            return re.sub(r"[0-9a-f]{8}-[0-9a-f-]{27}|<\d+@|\d{4}-\d\d-\d\dT[^\"]+", "", said)
        def asked():
            r = w.ask("sender", "ReleaseMessage", event_id=m)
            return r.status, {k: v for k, v in r.body.items() if k in ("status", "outcome", "code", "message")}
        return [seen(), asked(), seen(), asked(), re.sub(r"\d+", "", str(sorted(w.read("sender", f"{PATH}/{m}"))))]

    def test_they_cannot_tell_that_a_word_was_found(self):
        for action in ("hold", "allow"):
            plain = self.w.comes(action)
            marked = self.w.comes("restrict" if action == "allow" else action, marks={"owner_only": True})
            self.assertEqual(self.all_they_see(plain, self.w), self.all_they_see(marked, self.w), action)
            self.assertEqual((self.w.states.for_agents(plain), self.w.states.for_agents(marked)), (True, False))
        self.assertNotIn("ownerOnly", json.dumps(self.w.read("sender")))
        self.assertNotIn("ownerOnly", json.dumps(self.w.req("sender", "GET", "/trusted-sender/activity").body))

    def test_the_host_lets_one_in_and_it_stays_closed_to_agents(self):
        m = self.w.comes(marks={"owner_only": True, "look": True})
        self.assertEqual(self.w.ours("owner", m), "done")
        self.assertEqual((self.w.states.now(m), self.w.states.for_agents(m), self.w.read("sender", f"{PATH}/{m}")["status"]), ("released", False, "released"))

    def test_one_that_somebody_has_to_look_at_is_not_theirs_to_let_in(self):
        for verdict in ("PASS", "FAIL"):                                                     # unreadable, or a virus: the same words for both
            m = self.w.comes(marks={"look": True}, virusVerdict=verdict)
            self.assertEqual(self.w.read("sender", f"{PATH}/{m}")["reason"], "needs-a-look")
            for who in ("sender", self.w.agent):
                self.assertEqual(self.w.ours(who, m), (409, "needs_a_look"))
            self.assertEqual(self.w.states.now(m), "hold")
        self.assertEqual(self.w.ours("owner", m), (409, "virus_found"))
        with self.assertRaises(carry_out.NotDone):                                              # and if something got past the first check
            carry_out.Releases(self.w.service, self.w.store, self.w.states, self.w.org, self.w.system).run(
                "ReleaseMessage", {"event_id": self.w.comes(marks={"look": True})}, "r", s.tss.Principal(self.w.sender, "human"))


class ThatWasUs(Base):
    def test_a_signed_in_person_says_so_and_it_is_through(self):
        m = self.w.comes()
        self.assertEqual(self.w.ours("sender", m), "done")
        self.assertEqual((self.w.states.now(m), self.w.read("sender", f"{PATH}/{m}")["status"]), ("released", "released"))
        [e] = self.w.events("MessageReleased")
        self.assertEqual((e["actor"], e["acted_for"], e["actor_type"], e["evidence"]["reasonCode"]), (self.w.sender, self.w.sender, "human", "confirmed-by-sender"))
        self.assertEqual([x["evidence"]["toStatus"] for x in self.w.events("RequestStatusChanged")], ["accepted", "done"])
        self.assertEqual(self.w.events("RequestStatusChanged")[0]["evidence"]["reason"], "confirmed-by-sender")
        self.assertEqual(self.w.ours("sender", m), "done")                         # said again
        self.assertEqual(len(self.w.events("MessageReleased")), 1)

    def test_an_agent_says_so_and_the_host_decides(self):
        m = self.w.comes()
        r = self.w.ask(self.w.agent, "ReleaseMessage", event_id=m)
        self.assertEqual((r.body["status"], self.w.states.now(m)), ("open", "hold"))
        self.assertEqual(self.w.answer("owner", r.body["requestId"], "accepted").body["status"], "done")
        [e] = self.w.events("MessageReleased")
        self.assertEqual((e["acted_for"], "reasonCode" in e["evidence"], self.w.states.now(m)), (self.w.org, False, "released"))

    def test_when_a_persons_word_is_not_enough(self):
        def waits(name):
            m = self.w.comes()
            self.assertEqual((self.w.ours("sender", m), self.w.states.now(m)), ("open", "hold"), name)
        me = self.w.clients.get(self.w.sender)
        me.recovered_at_ms = self.w.clock.ms
        self.w.clients.save(me)
        waits("given again just now")
        m = self.w.comes()
        self.assertEqual([self.w.ours("sender", m, key="again") for _ in range(2)], ["open", "open"])
        self.w.clock.ms += oc.HOLD_MS
        self.assertEqual(self.w.ours("sender", self.w.comes()), "done")
        self.w.registry.set_status(self.w.ts, "suspended")
        waits("suspended")
        self.w.registry.set_status(self.w.ts, "accepted")
        somebody = (self.w.client(), "human", self.w.sender)
        self.w.reps.add(somebody[0], self.w.sender, "manager", s.NOW - 1)
        m = self.w.comes()
        self.assertEqual((self.w.ours(somebody, m), self.w.states.now(m)), ("open", "hold"))
        partner = (self.w.client(), "human", self.w.sender)                         # with every right, and still not the contact
        self.w.reps.add(partner[0], self.w.sender, "owner", s.NOW - 1)
        self.assertEqual(self.w.ours(partner, m), "open")
        self.assertFalse(self.w.mail.may_confirm(s.tss.Principal(self.w.sender, "agent"), self.w.sender))
        nobody = self.w.comes(whose=self.w.sender2)                                  # no sign-in of theirs is known here
        self.assertEqual(self.w.ours("sender2", nobody), "open")
        self.assertEqual(self.w.events("MessageReleased")[1:], [])

    def test_only_for_their_own_mail_and_nothing_is_learned_about_other(self):
        theirs, nobodys = self.w.comes(whose=self.w.sender2), s.idmint.mint_event_id()[0]
        for m in (theirs, nobodys):
            for who in ("sender", self.w.agent):
                self.assertEqual(self.w.ours(who, m), (404, "unknown_message"))
        self.assertEqual([self.w.ours("sender", self.w.comes(a)) for a in ("allow", "restrict", "block", "new-word")], [(409, "not_held")] * 4)
        for a in ("restrict", "block", "new-word"):
            self.assertEqual(self.w.ask("sender", "ReleaseMessage", event_id=self.w.comes(a)).body["message"], "this message is not held")
        self.assertEqual(self.w.ours("recipient", self.w.comes()), (403, "action_not_allowed"))
        self.assertEqual((self.w.events("RequestRecorded"), self.w.events("MessageReleased")), ([], []))

    def test_never_one_with_a_virus_or_under_a_complaint(self):
        self.assertEqual(self.w.ours("sender", self.w.comes(virusVerdict="FAIL")), (409, "virus_found"))
        m = self.w.comes()
        self.w.states.hold(m, "a-complaint")
        self.assertEqual(self.w.ours("sender", m), (409, "under_complaint"))

    def test_a_crash_is_finished_by_the_same_request(self):
        for target, name in ((self.w.states, "released"), (self.w.service, "process_event")):
            for n in range(1, 6):
                m, count, real = self.w.comes(), [0], getattr(target, name)

                def fails(*a, **k):
                    count[0] += 1
                    if count[0] == n:
                        raise OSError
                    return real(*a, **k)
                setattr(target, name, fails)
                first = self.w.ours("sender", m, key=f"{name}{n}")
                setattr(target, name, real)
                if first != "done":
                    self.assertEqual(self.w.ours("sender", m, key=f"{name}{n}"), "done", (name, n))
                self.assertEqual(self.w.states.now(m), "released")
                self.assertEqual(sum(1 for e in self.w.events("MessageReleased") if e["evidence"]["emailReceivedEventId"] == m), 1)

    def test_the_part_that_releases_does_not_take_the_desks_word_for_it(self):
        m = self.w.comes()
        run = self.w.desk._carriers["ReleaseMessage"].run
        for principal in (s.tss.Principal(self.w.sender2, "human"), s.tss.Principal(self.w.agent[0], "agent"), s.tss.Principal(self.w.sender, "agent")):
            with self.assertRaises(carry_out.NotDone):
                run("ReleaseMessage", {"event_id": m}, "r", principal)
        self.assertEqual(self.w.states.now(m), "hold")


class ThatWasNotUs(Base):
    def complain(self, who, m):
        return self.w.ask(who, "FileComplaint", about="message", event_id=m, complaint="phishing")

    def test_only_that_message_closes_and_never_their_address(self):
        forged, real = self.w.comes(), self.w.comes("allow")
        r = self.complain("sender", forged)
        self.assertEqual(r.body["status"], "open")
        self.assertEqual(self.w.read("sender", f"{PATH}/{forged}")["reason"], "under-complaint")
        self.assertEqual(self.w.ours("sender", forged), (409, "under_complaint"))
        self.assertEqual(self.w.answer("owner", r.body["requestId"], "done").body["status"], "done")
        self.assertEqual([self.w.read("sender", f"{PATH}/{m}")["status"] for m in (forged, real)], ["closed", "received"])
        self.assertEqual(self.w.read("sender", f"{PATH}/{self.w.comes('allow')}")["status"], "received")

    def test_nobody_complains_about_the_mail_of_somebody_else(self):
        self.assertEqual(self.complain("sender2", self.w.comes()).status, 404)


if __name__ == "__main__":
    unittest.main()
