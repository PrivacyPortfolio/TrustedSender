#!/usr/bin/env python3
"""Example: the three ways to unsubscribe, and the way back. Everything is in memory and made up.

    python example.py

Sam, who is not registered, follows the one-click link in a message. Ann, who is not registered either, fills in the general page.
Pat, a registered TrustedSender, uses the general page too, and stays registered; then ends the registration with the universal
unsubscribe; then registers again. After each step the Host tries to send everybody a message.

Real code from the repo: registration, the unsubscribe endpoints, the check before sending and the event service.
Stand-ins: the stores (in memory) and Amazon SES (messages are kept in a list, never sent).
"""
import json
import os
import re
import sys

CODE = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(CODE, "TrustedSenderService"))
sys.path.insert(1, os.path.join(CODE, "EmailAnalysis", "intake"))
import held_mail
import idmint
import limits
import message_state
import registration_intake
import registry
import stop_words
import transport_adapter
import trusted_sender_service as tss
import unsubscribe
import unsubscribe_handler
import verification

SAM, ANN, PAT = "sam@elsewhere.example", "ann@somewhere.example", "pat@shop.example"
SITE = "https://host.example"


class Ses:
    def __init__(self):
        self.sent = []

    def send_email(self, **message):
        self.sent.append(message)
        return {"MessageId": f"made-up-{len(self.sent)}"}


class Host:
    def __init__(self):
        with open(os.path.join(CODE, "data-dictionary", "dictionary.source.json"), encoding="utf-8") as f:
            dictionary = json.load(f)
        self.log, system = tss.MemoryStore(), idmint.mint_entity_id()
        service = tss.TrustedSenderService(dictionary, self.log, None)
        self.registry, self.mail, self.ses = registry.Registry(registry.MemoryItems(), b"demo-key"), [], Ses()
        self.intake = registration_intake.Intake(self.registry, service, system)
        self.checks = verification.Verification(self.intake, self.mail.append, url=f"{SITE}/confirm")
        self.leave = unsubscribe.Unsubscribe(self.registry, service, system, self.mail.append, host=verification.MADE_UP_HOST,
                                             one_click_url="https://api.host.example/unsubscribe/one-click", confirm_url=f"{SITE}/leave",
                                             limits=limits.Limits(service, registry.MemoryItems(), idmint.mint_entity_id(), system),
                                             states=message_state.MessageStates(registry.MemoryItems()),
                                             stop_words=lambda: stop_words.parse("biopsy"), held=held_mail.HeldMail(registry.MemoryItems(), None, "none"))          # no message here has that word
        self.adapter = transport_adapter.SesAdapter("us-east-1", "tls-required", transport_adapter.InMemoryStore(), client=self.ses,
                                                    capture_bcc="capture@host.example")

    def _link(self):
        return re.search(r"#token=(\S+)", self.mail[-1]["text"]).group(1)

    def register(self, address):
        tsid = self.intake.submit({"formType": "trusted-sender-registration", "artifactId": "01a2bef5-bba6-7f7e-a42c-00de76918ce7",
                                   "contactName": "Pat Example", "contactEmail": address, "entityRepresented": "person"})
        self.checks.request(tsid)
        return self.checks.confirm(self._link())

    def post(self, path, body=None, token=None):
        return unsubscribe_handler.handle(
            {"rawPath": "/unsubscribe" + path, "queryStringParameters": {"token": token} if token else None, "body": json.dumps(body),
             "requestContext": {"http": {"method": "POST", "sourceIp": "192.0.2.1"}}}, self.leave, SITE, f"{SITE}/general")["statusCode"]

    def general(self, address):
        return self.post("/general", {"formVersion": "1.0.0", "submitterEmail": address})

    def universal(self, address):
        self.post("/universal", {"formType": "universal-unsubscribe", "contactEmail": address})
        return self.post("/universal/confirm", {"token": self._link()})

    def send(self, address, program=False):
        """The one-click token of the message that went out, True if it had none, or False if it was withheld."""
        message_id = idmint.mint_event_id()[0]
        request = transport_adapter.SendRequest(task_id=message_id, message_id=message_id, idempotency_key=message_id, sender="host@host.example",
                                                to=[address], subject="News", text="Some news.")
        if not self.leave.send(self.adapter, request, region="us-east-1", program=program):
            return False
        headers = {h["Name"]: h["Value"] for h in self.ses.sent[-1]["Content"]["Simple"]["Headers"]}
        found = re.search(r"token=([\w-]+)", headers.get("List-Unsubscribe", ""))
        return found.group(1) if found else True

    def reached(self):
        """{who: what still reaches them}"""
        return {name: [kind for kind, program in (("news", False), ("Program messages", True)) if self.send(address, program)]
                for name, address in (("Sam", SAM), ("Ann", ANN), ("Pat", PAT))}


def story(host):
    """(what happened, who is reached after it)"""
    host.register(PAT)
    yield "Pat is registered.", host.reached()
    host.post("/one-click", token=host.send(SAM))
    yield "Sam follows the one-click link.", host.reached()
    host.general(ANN)
    yield "Ann fills in the general page.", host.reached()
    host.general(PAT)
    yield "Pat fills in the general page.", host.reached()
    host.universal(PAT)
    yield "Pat uses the universal unsubscribe.", host.reached()
    host.register(PAT)
    yield "Pat registers again.", host.reached()


def main():
    host = Host()
    for what, reached in story(host):
        print(what)
        for name, kinds in reached.items():
            print(f"   {name}: {' and '.join(kinds) or 'nothing'}")
    print("\nWhat the event log says about it:")
    for e in host.log._events.values():
        if e["type"] in ("UnsubscribeTokenPosted", "FormSubmitted", "RegistrationStatusChanged", "SuppressionChanged"):
            print(f"   {e['type']:26} {({k: v for k, v in e['evidence'].items() if k in ('change', 'toStatus', 'reason')})}")


if __name__ == "__main__":
    main()
