"""The browser's half: passkey_sign_in.js, and the two screens that use it, against the real server's code. The device is made up."""
import json
import unittest

import test_registration_set as pages  # it puts the code under test on the path
import test_sign_in as base
import sign_in

API, SITE, ASK = "https://api.host.example", base.SITE, "https://register.host.example/registrations/sign-in-link"
SCRIPT = pages.read("code", "TransFormeR", "passkey_sign_in.js")


def made(name):
    page = pages.vf.template_render.render(*pages.vf.template_render.load(pages.os.path.join(pages.MANIFESTS, f"page-{name}@1.0.0.manifest.json")), host=pages.vf.MADE_UP_HOST)
    page = pages.vf.template_render.with_endpoint(page, API, "data-sign-in")
    return pages.vf.template_render.with_endpoint(page, ASK, "data-ask-link") if name == "sign-in" else page


def ok(body, status=200):
    return {"status": status, "body": json.dumps(body)}


def as_event(sent):
    return {"requestContext": {"http": {"method": sent["method"], "path": sent["url"].removeprefix(API)}}, "body": sent["body"]}


class Pages(base.Base):
    def confirm(self, answers, device=None, script=SCRIPT, click=("#go", "#setup"), page=None):
        page = page or pages.vf.template_render.with_endpoint(made("registration-confirm"), API + "/registrations/confirm")
        return pages.browse(html=page, url=SITE + "/registration-confirm.html#token=t", script=script, click=list(click), answers=answers, device=device or {})

    def page(self, answers, device=None, click=("#in",)):
        return pages.browse(html=made("sign-in"), url=SITE + "/sign-in.html", script=SCRIPT, click=list(click), answers=answers, device=device or {})

    def test_from_the_confirmation_to_a_passkey_the_server_keeps_and_back_in(self):
        ticket, device = self.s.tickets.make(self.ts), base.Device()
        options = self.post("/sign-in/setup/start", ticket=ticket)[1]
        seen = self.confirm([ok({"ok": True, "signIn": ticket}), ok(options), ok({"ok": True})], {"create": device.make(options)})
        self.assertIn("Done. This device can sign you in from now on.", seen["shown"])
        self.assertEqual([s["url"].removeprefix(API) for s in seen["sent"]], ["/registrations/confirm", "/sign-in/setup/start", "/sign-in/setup/finish"])
        self.assertEqual(seen["asked"], [{**{k: v for k, v in options.items() if k != "excludeCredentials"}, "challenge": "bytes:" + options["challenge"],
                                          "user": {**options["user"], "id": "bytes:" + options["user"]["id"]}}])
        self.assertEqual(sign_in.handle(as_event(seen["sent"][2]), self.s)["statusCode"], 200)           # what the page sent, to the real code

        begin = self.post("/sign-in/start")[1]
        addresses = {"trustedSender": self.ts, "addresses": [{"address": "<b>ann</b>@shop.example", "use": "sent-from", "linkStatus": "confirmed", "addedBy": "contact", "since": "2026-12-31T00:00:00Z"}]}
        activity = {"items": [{"type": "RecordAccessed", "recorded_at": "2026-12-31T00:00:00Z", "evidence": {"recordKind": "registered-addresses", "readerType": "agent", "readerSide": "host"}},
                              {"type": "RegistrationStatusChanged", "recorded_at": "2026-12-31T00:00:00Z", "evidence": {"toStatus": "accepted"}}]}
        token = ok({"access_token": "THE-TOKEN", "expires_in": 600})
        got = self.page([ok(begin), token, ok(addresses), ok(activity), ok({"items": []})], {"get": device.answer(begin)})
        real = json.loads(sign_in.handle(as_event(got["sent"][1]), self.s)["body"])
        self.assertEqual(self.allowed(real["access_token"])[1], "ok")
        self.assertEqual([s["headers"].get("Authorization") for s in got["sent"]], [None, None, *["Bearer THE-TOKEN"] * 3])
        self.assertEqual({s["credentials"] for s in got["sent"]}, {"omit"})
        self.assertIn("Example Host read your addresses, by an agent", self.lines(got))
        self.assertIn("Registration Status Changed: accepted", self.lines(got))
        self.assertNotIn("THE-TOKEN", json.dumps({**got, "sent": None}))
        self.assertEqual(got["kept"], {})

    def lines(self, seen):
        return " | ".join(seen["lines"])

    def test_from_a_lost_device_to_a_new_one(self):
        old, new = base.Device(), base.Device()
        self.set_up(old)
        asked = pages.browse(html=made("sign-in"), url=SITE + "/sign-in.html", script=SCRIPT, set={"email": " ann@shop.example "}, submit="#lost", answers=[ok({"ok": True})], device={})
        self.assertEqual([(s["url"], json.loads(s["body"])) for s in asked["sent"]], [(ASK, {"email": "ann@shop.example"})])
        self.assertIn("If this address is registered, a link is on its way. It works for one hour.", asked["shown"])
        ticket = self.s.tickets.make(self.ts, again=True)
        link = {"html": made("sign-in"), "url": f"{SITE}/sign-in.html#ticket={ticket}", "script": SCRIPT}
        opened = pages.browse(**link, answers=[], device={})
        self.assertEqual(opened["sent"], [])                                       # a mail scanner opens it, and nothing happens
        self.assertNotIn("ticket", opened["address"])
        self.assertNotIn("Sign in", opened["shown"])
        options = self.post("/sign-in/setup/start", ticket=ticket)[1]
        seen = pages.browse(**link, click="#setup", answers=[ok(options), ok({"ok": True})], device={"create": new.make(options)})
        self.assertIn("Done. You can sign in with this device now.", seen["shown"])
        self.assertEqual(sign_in.handle(as_event(seen["sent"][1]), self.s)["statusCode"], 200)
        self.assertEqual((self.sign_in(old), self.sign_in(new)[0]), (self.REFUSED, 200))
        late = pages.browse(**link, click="#setup", answers=[ok({"error": "sign_in_failed"}, 401)], device={})
        self.assertIn("This link has expired or was already used. Ask for a new one.", late["shown"])
        self.assertIn("Send me a link", late["shown"])

    def test_what_somebody_typed_is_shown_as_text(self):
        device = base.Device()
        self.set_up(device)
        begin = self.post("/sign-in/start")[1]
        bad = "<img src=x onerror=alert(1)>@shop.example"
        got = self.page([ok(begin), ok({"access_token": "T", "expires_in": 600}), ok({"addresses": [{"address": bad, "linkStatus": "confirmed", "since": "2026-12-31T00:00:00Z"}]}),
                         ok({"items": []}), ok({"items": []})], {"get": device.answer(begin)})
        self.assertIn(bad, self.lines(got))
        got = self.page([ok(begin), ok({"access_token": "T", "expires_in": 600}), ok({"addresses": [{"address": bad, "linkStatus": "confirmed", "since": "2026-12-31T00:00:00Z"}]}),
                         ok({"items": []}), ok({"items": []})], {"get": device.answer(begin)}, click=("#in", "#out"))
        self.assertNotIn(bad, self.lines(got))                                     # nothing stays behind on a shared screen

    def test_a_held_message_is_looked_at_and_answered(self):
        begin, device = self.post("/sign-in/start")[1], base.Device()
        device.user = "AAAA"
        held = {"messageEventId": "01a2c000-0000-7000-8000-000000000001", "messageId": "<i>@shop.example>", "receivedAt": "2026-12-31T00:00:00Z", "status": "held", "reason": "not-confirmed"}
        copy = {"from": "<b>x</b>", "subject": "s", "date": "d", "text": "<script>words</script>", "truncated": False, "attachments": 2}
        start = [ok(begin), ok({"access_token": "T", "expires_in": 600}), ok({"addresses": []}), ok({"items": []}), ok({"items": [held, {**held, "status": "received"}]})]
        for n, answer, says, sent in ((2, {"status": "done"}, "Thank you. It was let in.", {"action": "ReleaseMessage", "parameters": {"event_id": held["messageEventId"]}}),
                                      (2, {"status": "open"}, "We have asked Example Host to let it in.", None),
                                      (3, {"status": "open"}, "Thank you. It stays closed while Example Host looks at it.",
                                       {"action": "FileComplaint", "parameters": {"about": "message", "event_id": held["messageEventId"], "complaint": "phishing"}})):
            got = self.page([*start, ok(copy), ok(answer), ok({"items": [{**held, "status": "released"}]})], {"get": device.answer(begin)},
                            click=("#in", "#messages button", f"#messages button:nth-of-type({n})"))
            self.assertIn(says, got["shown"])
            self.assertEqual(got["sent"][5]["url"], f"{API}/trusted-sender/messages/{held['messageEventId']}/copy")
            if sent:
                self.assertEqual((json.loads(got["sent"][6]["body"]), got["sent"][6]["headers"]["Idempotency-Key"]), (sent, f"{sent['action']}-{held['messageEventId']}"))
            self.assertIn("Held, then let in", self.lines(got))
        got = self.page([*start, ok(copy)], {"get": device.answer(begin)}, click=("#in", "#messages button"))
        self.assertTrue(any("<script>words</script>" in w and "Attachments: 2" in w for w in got["shown"]))
        self.assertEqual(self.lines(got).count("That was us"), 1)

    def test_one_that_the_host_has_to_look_at_has_no_answer_to_give(self):
        begin, device = self.post("/sign-in/start")[1], base.Device()
        device.user = "AAAA"
        held = {"messageEventId": "01a2c000-0000-7000-8000-000000000001", "receivedAt": "2026-12-31T00:00:00Z", "status": "held", "reason": "needs-a-look"}
        got = self.page([ok(begin), ok({"access_token": "T", "expires_in": 600}), ok({"addresses": []}), ok({"items": []}), ok({"items": [held]})], {"get": device.answer(begin)})
        self.assertIn("Held: somebody has to look at it", self.lines(got))
        self.assertNotIn("That was us", self.lines(got))

    def test_a_correction_is_asked_for(self):
        begin, device = self.post("/sign-in/start")[1], base.Device()
        device.user = "AAAA"
        start = [ok(begin), ok({"access_token": "T", "expires_in": 600}), ok({"addresses": []}), ok({"items": []}), ok({"items": []})]
        got = pages.browse(html=made("sign-in"), url=SITE + "/sign-in.html", script=SCRIPT, set={"record-name": " my name ", "correction": "Ann"}, click=["#in", "#wrong button"],
                           answers=[*start, ok({"status": "open"}, 202)], device={"get": device.answer(begin)})
        last = got["sent"][-1]
        self.assertEqual((last["url"], json.loads(last["body"])), (API + "/trusted-sender/action", {"action": "CorrectRecord", "parameters": {"record": "my name", "correction": "Ann"}}))
        self.assertRegex(last["headers"]["Idempotency-Key"], r"^correct-\d+$")
        self.assertIn("Thank you. Example Host decides about it and answers here.", got["shown"])

    def test_a_person_who_says_no_a_refusal_and_no_answer(self):
        begin = self.post("/sign-in/start")[1]
        answer = base.Device()
        answer.user = "AAAA"
        for answers, device, words in (([ok(begin)], {"get": None}, "Try again when you are ready"),
                                       ([ok(begin), ok({"error": "sign_in_failed"}, 401)], {"get": answer.answer(begin)}, "That did not work"),
                                       ([], {}, "could not reach the server"),
                                       ([ok(begin), ok({"access_token": "T", "expires_in": 600}), ok({"code": "unauthorized"}, 401), ok({"items": []}), ok({"items": []})], {"get": answer.answer(begin)}, "You are signed out")):
            self.assertIn(words, " ".join(self.page(answers, device)["shown"]))

    def test_the_registration_is_confirmed_whether_or_not_a_sign_in_can_be_offered(self):
        ticket = self.s.tickets.make(self.ts)
        plain = pages.host_page("registration-confirm", "/registrations/confirm")
        for name, kw in (("no script", {"script": ""}), ("no ticket", {"answers": [ok({"ok": True})]}), ("no API yet", {"page": plain}), ("an answer that is no JSON", {"answers": [{"status": 200, "body": "<"}]})):
            seen = self.confirm(**{"answers": [ok({"ok": True, "signIn": ticket})], "click": ("#go",), **kw})
            self.assertIn("Confirmed. Your registration is accepted.", seen["shown"], name)
            self.assertNotIn("Set up sign-in", seen["shown"], name)
        seen = self.confirm([ok({"ok": True, "signIn": ticket}), ok(self.post("/sign-in/setup/start", ticket=ticket)[1])], {"create": None})
        self.assertIn("Nothing was set up. You can try again.", seen["shown"])
        self.assertIn("Confirmed. Your registration is accepted.", seen["shown"])

    def test_the_script_belongs_to_no_page(self):
        for word in ("document", "getElement", "querySelector", "innerHTML", "localStorage", "sessionStorage", "cookie", "console"):
            self.assertNotRegex(SCRIPT, rf"\b{word}\b")
        page = '<!DOCTYPE html><main><button id="b">x</button><p id="p"></p></main>'       # a screen of somebody else's
        begin, device = self.post("/sign-in/start")[1], base.Device()
        device.user = "AAAA"
        use = SCRIPT + """
          const api = TrustedSenderSignIn('https://api.host.example/');
          document.getElementById('b').onclick = () => api.call('GET', '/x').catch(e => e.code)
            .then(first => api.signIn().then(() => api.call('PUT', '/trusted-sender/preferences/replies', {value: 'any'}, {'X-A': '1', Authorization: 'mine'})).then(() => api.signOut())
            .then(() => { document.getElementById('p').textContent = first + ' ' + api.signedIn(); }));"""
        seen = pages.browse(html=page, url=SITE, script=use, click="#b", answers=[ok(begin), ok({"access_token": "T", "expires_in": 600}), ok({})], device={"get": device.answer(begin)})
        self.assertIn("signed_out false", seen["shown"])
        last = seen["sent"][-1]
        self.assertEqual((last["method"], last["url"], last["headers"]["Authorization"], last["headers"]["X-A"]), ("PUT", API + "/trusted-sender/preferences/replies", "Bearer T", "1"))

    def test_the_words_on_the_pages_have_no_placeholder_left(self):
        for name in ("sign-in", "registration-confirm"):
            self.assertNotIn("{{", made(name))


if __name__ == "__main__":
    unittest.main()
