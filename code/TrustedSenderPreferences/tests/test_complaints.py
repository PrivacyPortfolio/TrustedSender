"""A phishing complaint holds mail from that address until a person ends it. Any other complaint is recorded and answered."""
import json
import unittest

import support as s
import complaints
import event_actions
import message_state
import registry as rg
import test_request_routes as base

try:
    import boto3
    from moto import mock_aws
except ImportError:  # pragma: no cover
    boto3 = None

BAD, OTHER, MINE = "k1#bad", "k1#other", "k1#mine"          # what registry.sender_key gives for three addresses


class World(base.Desk):
    def __init__(self, dictionary=s.DICTIONARY):
        super().__init__()
        self.states = message_state.MessageStates(self.items)
        self.desk._offers = event_actions.EventActions(dictionary, self.store, self.org, self.system)
        self.desk._complaints = complaints.Complaints(self.store, self.states, self.registry)

    def log(self, kind, entity=None, **evidence):
        self.n += 1
        who = entity or self.system
        return self.service.process_event({"type": kind, "idempotency_key": f"m{self.n}", "actor_type": "system", "actor": who, "acted_for": who,
                                           "evidence": evidence}, principal=s.tss.Principal(who, "system"))["event_id"]

    def arrives(self, sender=BAD, action="allow", tsid=None, entity=None):
        """tsid: the address is that TrustedSender's, in good standing. The EmailReceived. self.decision: its MessageClassified."""
        received = self.log("EmailReceived", entity)
        if action:
            self.decision = self.log("MessageClassified", entity, emailReceivedEventId=received, action=action, **({"trustedSenderId": tsid} if tsid else {}))
            self.states.decided(received, 1, self.decision, action, "r", sender, bool(tsid))
        return received

    def complain(self, who, event_id, complaint="phishing", about="message", **kw):
        return self.ask(who, "FileComplaint", about=about, event_id=event_id, complaint=complaint, **kw)

    def open(self, *received):
        return [self.states.for_agents(r) for r in received]


class Holding(unittest.TestCase):
    def setUp(self):
        self.w = World()

    def test_it_holds_what_came_before_that_message_and_what_comes_next(self):
        before, it, other = self.w.arrives(), self.w.arrives(), self.w.arrives(OTHER)
        self.assertEqual(self.w.open(before, it, other), [True, True, True])
        r = self.w.complain("recipient", it)
        self.assertEqual((r.status, r.body["status"]), (202, "open"))
        self.assertEqual(self.w.open(before, it, self.w.arrives(), other), [False, False, False, True])
        self.assertEqual(self.w.states.now(it), "hold")

    def test_whoever_complains_the_owner_has_it_and_the_log_points_at_the_message(self):
        for who in ("recipient", "helper"):
            it = self.w.arrives()
            r = self.w.complain(who, it)
            self.assertEqual((r.body["status"], self.w.get("owner", r.body["requestId"]).body["waitingOn"]), ("open", "owner"), who)
            e = self.w.store.get(r.body["requestId"])["evidence"]
            self.assertEqual((e["kind"], e["reason"], e["sourceEventId"], e["waitingOn"]), ("FileComplaint", "phishing", it, "owner"))

    def test_the_owners_own_is_accepted_and_still_theirs_to_finish(self):
        it = self.w.arrives()
        r = self.w.complain("owner", it)
        self.assertEqual((r.body["status"], self.w.open(it)), ("accepted", [False]))
        self.assertEqual(self.w.list("owner", waiting_on="owner"), [r.body["requestId"]])
        self.assertEqual(self.w.answer("owner", r.body["requestId"], "done").body["status"], "done")

    def test_done_closes_it_to_everyone_whoever_complained(self):
        for who in ("recipient", "helper", "owner"):
            address = f"k1#{who}"
            it, held, kept, other = (self.w.arrives(address), self.w.arrives(address, "hold"), self.w.arrives(address, "restrict"), self.w.arrives(OTHER))
            asked = self.w.complain(who, it).body["requestId"]
            self.assertEqual(self.w.states.now(kept), "restrict")                                  # the owner may still look while it waits
            self.assertEqual(self.w.answer("owner", asked, "done").body["status"], "done", who)
            self.assertEqual([self.w.states.now(m) for m in (it, held, kept, self.w.arrives(address), other)], ["block"] * 4 + ["allow"], who)

    def test_nothing_opens_a_closed_address(self):
        import carry_out
        self.w.desk._carriers["ReleaseMessage"] = carry_out.Releases(self.w.service, self.w.store, self.w.states, self.w.org, self.w.system)
        it = self.w.arrives(action="hold")
        self.w.ask("owner", "ReleaseMessage", event_id=it)
        one, two = (self.w.complain(who, it).body["requestId"] for who in ("recipient", "helper"))
        self.w.answer("owner", one, "done")
        self.w.answer("owner", two, "refused", reason="r")                                         # another complaint about it, refused
        self.assertEqual(self.w.answer("recipient", one, "withdrawn").status, 409)
        self.assertEqual(self.w.ask("owner", "ReleaseMessage", event_id=it).body["code"], "not_held")
        self.assertEqual(self.w.states.now(it), "block")

    def test_agreeing_does_not_open_it_and_refusing_or_taking_it_back_does(self):
        for status, who in (("refused", "owner"), ("withdrawn", "recipient")):
            it = self.w.arrives()
            asked = self.w.complain("recipient", it).body["requestId"]
            if status != "refused":
                for step in ("acknowledged", "accepted"):
                    self.assertEqual(self.w.answer("owner", asked, step).status, 200)
                    self.assertEqual(self.w.open(it), [False], step)
            self.assertEqual(self.w.answer(who, asked, status, reason="r").body["status"], status)
            self.assertEqual(self.w.open(it), [True], status)

    def test_no_agent_of_the_host_ends_it_not_even_its_own(self):
        it = self.w.arrives()
        own, theirs = self.w.complain("helper", it).body["requestId"], self.w.complain("recipient", it).body["requestId"]
        for agent in ("helper", (self.w.client("owner"), "agent", self.w.org)):
            for asked in (own, theirs):
                for status in complaints.FINAL:
                    self.assertEqual(self.w.answer(agent, asked, status, reason="r").status, 403)
        self.assertEqual(self.w.open(it), [False])

    def test_what_another_complaint_holds_too_stays_held(self):
        it = self.w.arrives()
        one, two = (self.w.complain(who, it).body["requestId"] for who in ("recipient", "helper"))
        self.w.answer("owner", one, "refused", reason="r")
        self.assertEqual(self.w.open(it), [False])
        self.w.answer("owner", two, "refused", reason="r")
        self.assertEqual(self.w.open(it), [True])

    def test_it_opens_nothing_that_was_closed(self):
        kept = [self.w.arrives(action=a) for a in ("hold", "block", "restrict")]
        asked = self.w.complain("recipient", kept[1]).body["requestId"]
        self.assertEqual([self.w.states.now(r) for r in kept], ["hold", "block", "restrict"])
        self.w.answer("owner", asked, "refused", reason="r")
        self.assertEqual(self.w.open(*kept), [False] * 3)

    def test_a_release_does_not_get_past_it(self):
        import carry_out
        self.w.desk._carriers["ReleaseMessage"] = carry_out.Releases(self.w.service, self.w.store, self.w.states, self.w.org, self.w.system)
        released, held = self.w.arrives(action="hold"), self.w.arrives(action="hold")
        self.w.ask("owner", "ReleaseMessage", event_id=released)
        self.assertEqual(self.w.open(released), [True])
        asked = self.w.complain("recipient", held).body["requestId"]
        self.assertEqual(self.w.open(released), [False])
        for it in (released, held):
            self.assertEqual(self.w.ask("owner", "ReleaseMessage", event_id=it).body["code"], "under_complaint")
        self.w.answer("owner", asked, "refused", reason="r")
        self.assertEqual(self.w.open(released, held), [True, False])

    def test_any_other_complaint_changes_nothing(self):
        it = self.w.arrives()
        for complaint in ("spam", "inappropriate", "other"):
            self.assertEqual(self.w.complain("recipient", it, complaint).status, 202)
        for complaint in ("false-positive", "missed-threat", "other"):
            self.assertEqual(self.w.complain("recipient", self.w.decision, complaint, "decision").status, 202)
        self.assertEqual(self.w.open(it), [True])

    def test_mail_without_a_usable_sender_does_not_hold_everybodys(self):
        nobody, another, it = self.w.arrives("", "hold"), self.w.arrives("", "hold"), self.w.arrives()
        self.w.states.released(another, self.w.decision)
        asked = self.w.complain("recipient", nobody).body["requestId"]
        self.assertEqual(self.w.open(it, another), [True, True])
        self.w.answer("owner", asked, "done")
        self.assertEqual(self.w.open(it, another), [True, True])

    def test_an_old_retry_does_not_bring_it_back(self):
        it = self.w.arrives()
        asked = self.w.complain("recipient", it, key="k").body["requestId"]
        self.w.answer("owner", asked, "refused", reason="r")
        self.assertEqual(self.w.complain("recipient", it, key="k").body["requestId"], asked)
        self.assertEqual(self.w.open(it), [True])


class TrustedSenders(unittest.TestCase):
    def setUp(self):
        self.w = World()

    def test_they_complain_about_mail_from_their_own_address_and_hold_only_that(self):
        forged, theirs = self.w.arrives(MINE, tsid=self.w.ts), self.w.arrives(OTHER, tsid=self.w.ts2)
        self.assertEqual(self.w.complain("sender", forged).body["status"], "open")
        self.assertEqual(self.w.open(forged, theirs), [False, True])
        self.assertEqual(self.w.complain("sender", self.w.decision, "false-positive", "decision").status, 404)      # that decision is about the other one
        self.assertEqual(self.w.complain("sender2", self.w.decision, "false-positive", "decision").status, 202)

    def test_anything_else_gets_the_same_answer_as_nothing_at_all(self):
        bodies = [{k: v for k, v in self.w.complain("sender", e).body.items() if k != "request_id"}
                  for e in (self.w.arrives(OTHER, tsid=self.w.ts2), self.w.arrives(BAD), self.w.arrives(action=None), base.WORKFLOW)]
        self.assertEqual([b["code"] for b in bodies], ["unknown_event"] * 4)
        self.assertEqual(len({json.dumps(b, sort_keys=True) for b in bodies}), 1)
        self.assertEqual(self.w.events("RequestRecorded"), [])

    def test_a_phishing_complaint_is_never_theirs_to_answer(self):
        it = self.w.arrives(MINE, tsid=self.w.ts)
        self.assertEqual(self.w.complain("owner", it, to=self.w.ts).status, 400)
        spam = self.w.complain("owner", it, "spam", to=self.w.ts).body["requestId"]
        self.assertEqual(self.w.get("sender", spam).body["waitingOn"], "counterparty")                               # another complaint can be put to them
        self.assertEqual(self.w.open(it), [True])


class NeverLockedOut(unittest.TestCase):
    """The address of a TrustedSender in good standing: whatever is said about one message, the others get through."""

    def setUp(self):
        self.w = World()

    def mine(self, action="allow"):
        return self.w.arrives(MINE, action, tsid=self.w.ts)

    def test_no_complaint_by_anybody_touches_their_other_mail(self):
        before = self.mine()
        for who in ("recipient", "helper", "owner", "sender"):
            for action in ("allow", "hold"):                                                       # really theirs, and forged
                it = self.mine(action)
                asked = self.w.complain(who, it).body["requestId"]
                self.assertEqual([self.w.states.now(m) for m in (it, before, self.mine())], ["hold", "allow", "allow"], who)
                self.assertEqual(self.w.answer("owner", asked, "done").body["status"], "done")
                self.assertEqual([self.w.states.now(m) for m in (it, before, self.mine())], ["block", "allow", "allow"], who)

    def test_refused_opens_the_one_message_again(self):
        it = self.mine()
        self.w.answer("owner", self.w.complain("recipient", it).body["requestId"], "refused", reason="r")
        self.assertEqual(self.w.states.now(it), "allow")

    def decide_again(self, received, standing):
        self.w.states.decided(received, 2, self.w.decision, "allow", "r2", MINE, standing)

    def test_coming_into_good_standing_while_a_complaint_waits_frees_the_address_and_not_the_message(self):
        for status, want in (("done", "block"), ("refused", "allow")):
            w = self.w = World()
            it, old = w.arrives(MINE), w.arrives(MINE)
            asked = w.complain("recipient", it).body["requestId"]
            self.assertEqual(w.open(it, old), [False, False])
            self.decide_again(it, True)
            self.assertEqual((w.states.now(it), w.states.now(self.mine())), ("hold", "allow"))
            w.answer("owner", asked, status, reason="r")
            self.assertEqual((w.states.now(it), w.states.now(old), w.states.closed(MINE)), (want, "allow", None))


class Refusing(unittest.TestCase):
    """What could not be kept is turned away, and nothing is recorded."""

    def refused(self, w, code, *args, **kw):
        r = w.complain("recipient", *args, **kw)
        self.assertEqual((r.body.get("code"), w.events("RequestRecorded")), (code, []))

    def test_the_event_has_to_be_the_kind_that_offers_it_and_from_here(self):
        w = World()
        elsewhere, it = w.arrives(entity=s.idmint.mint_entity_id()), w.arrives()
        self.refused(w, "unknown_event", elsewhere)
        self.refused(w, "unknown_event", w.decision)                                # a decision is not a message
        self.refused(w, "unknown_event", it, "false-positive", "decision")          # and the other way round
        self.refused(w, "unknown_event", w.log("EmailSent"))
        self.refused(w, "unknown_event", base.WORKFLOW)

    def test_a_message_whose_sender_is_not_known_yet(self):
        w = World()
        self.refused(w, "undecided", w.arrives(action=None))
        self.refused(w, "undecided", w.arrives(sender=None))                        # decided by code that did not note who sent it

    def test_a_preference_that_cannot_be_asked_is_not_skipped(self):
        d = json.loads(json.dumps(s.DICTIONARY))
        for row in d["eventActions"]["EmailReceived"]:
            row["preference"] = "agents-read-body"
        w = World(d)
        self.refused(w, "preference_not_asked", w.arrives())


class Crashes(unittest.TestCase):
    def setUp(self):
        self.w = World()
        self.it = self.w.arrives()

    def broken(self, name):
        real = getattr(self.w.states, name)

        def crash(*a):
            setattr(self.w.states, name, real)
            raise ConnectionError
        setattr(self.w.states, name, crash)

    def test_before_it_is_held_the_same_request_finishes_it(self):
        self.broken("hold")
        self.assertEqual(self.w.complain("recipient", self.it, key="k").status, 500)
        self.assertEqual(self.w.complain("recipient", self.it, key="k").status, 202)
        self.assertEqual((self.w.open(self.it), len(self.w.events("RequestRecorded"))), ([False], 1))

    def test_while_it_ends_the_mail_stays_held_and_saying_it_again_ends_it(self):
        asked = self.w.complain("recipient", self.it).body["requestId"]
        self.broken("end_hold")
        self.assertEqual(self.w.answer("owner", asked, "refused", reason="r").status, 500)
        self.assertEqual(self.w.open(self.it), [False])
        self.assertEqual(self.w.answer("owner", asked, "refused", reason="r").status, 409)          # it was refused already
        self.assertEqual(self.w.open(self.it), [True])


    def test_while_it_is_closed_the_mail_stays_held_and_saying_it_again_closes_it(self):
        asked = self.w.complain("recipient", self.it).body["requestId"]
        self.broken("close")
        self.assertEqual(self.w.answer("owner", asked, "done").status, 500)
        self.assertEqual(self.w.states.now(self.it), "hold")
        self.assertEqual(self.w.answer("owner", asked, "done").status, 409)
        self.assertEqual(self.w.states.now(self.it), "block")


class HoldingOnDynamoDB(base.OnDynamoDB, Holding):
    pass


class TrustedSendersOnDynamoDB(base.OnDynamoDB, TrustedSenders):
    pass


class NeverLockedOutOnDynamoDB(base.OnDynamoDB, NeverLockedOut):
    pass


class CrashesOnDynamoDB(base.OnDynamoDB, Crashes):
    pass


class Deployed(unittest.TestCase):
    @unittest.skipUnless(boto3, "needs boto3 and moto")
    def test_the_api_as_it_is_put_together_takes_complaints(self):
        import app
        with mock_aws():
            ddb = boto3.client("dynamodb", region_name="us-east-1")
            desk = app.build_deps(ddb=ddb, s3=None, events_table="e", state_table="s", bucket="b", dictionary=s.DICTIONARY, requests_table="r",
                                  owner="ent_" + "0" * 26, system="ent_" + "1" * 26, registry_table="g").desk
        self.assertEqual(desk.carried_out, {"AllowAddress", "BlockAddress", "ReleaseMessage", "LimitProcessing", "FileComplaint"})
        self.assertIsInstance(desk._complaints._directory, rg.Directory)          # it can find a TrustedSender and not an address
        self.assertEqual(desk._offers._ours, ("ent_" + "0" * 26, "ent_" + "1" * 26))
        self.assertIs(desk._complaints._states, desk._carriers["ReleaseMessage"]._states)


if __name__ == "__main__":
    unittest.main()
