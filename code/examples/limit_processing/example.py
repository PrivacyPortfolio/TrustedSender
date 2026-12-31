#!/usr/bin/env python3
"""Example: a data processing agreement is written by a lawyer, and this is the part of it that a program can keep. All made up.

    python example.py

The clauses below are invented, to have something to work from; they are not terms to use. For each one the example does what the
clause is about and shows what happened. What the System does not do about such an agreement is listed at the end.

Real code from the repo: the API's router and routes, the request desk, the limits, the stops, the registry and the event service.
Stand-ins: the stores (in memory), the sign-in (the caller is stated here) and the mail provider (it only remembers who it was given).
"""
import json
import os
import sys

CODE = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
for folder in ("TrustedSenderPreferences", "TrustedSenderService", os.path.join("EmailAnalysis", "intake")):
    sys.path.insert(0, os.path.join(CODE, folder))
import held_mail
import idmint
import limit_routes
import limits
import message_state
import registration_intake
import registry
import request_desk
import request_routes
import stop_words
import transport_adapter
import trusted_sender_service as tss
import unsubscribe
from api_router import Deps, Router

PAT, COLLEAGUE = "pat@partner.example", "lee@partner.example"
CLAUSES = {
    "2.1": "Upon Partner's instruction, Host shall cease to contact Partner by any means of communication so specified.",
    "2.2": "Host shall neither refuse such instruction nor make its effect conditional upon Host's approval.",
    "3.1": "Host shall not engage, for its communications to Partner, any sub-processor to which Partner has objected.",
    "3.2": "An objection shall identify a sub-processor appearing in Host's published list.",
    "4.1": "Clauses 2 and 3 do not extend to other personnel of Partner, nor to notices concerning the Program itself.",
    "4.2": "Partner alone may revoke any such instruction, at any time and without giving reasons.",
    "5.1": "Host shall, upon request, make available the information necessary to demonstrate compliance herewith."}
NOT_COVERED = ("what the data may be used for, apart from sensitive information (see limit_sensitive_information)", "how long it is kept, and its deletion", "telling Partner before a sub-processor is added",
               "what a sub-processor does by itself", "audits")


class MailProvider:
    def __init__(self):
        self.given = []

    def send_email(self, **message):
        self.given.append(message)
        return {"MessageId": f"made-up-{len(self.given)}"}


class Installation:
    def __init__(self):
        with open(os.path.join(CODE, "data-dictionary", "dictionary.source.json"), encoding="utf-8") as f:
            dictionary = json.load(f)
        self.host, self.owner, self.agent, self.system = (idmint.mint_entity_id() for _ in range(4))
        roles, self.log = tss.MemoryRepresentations(), tss.MemoryStore()
        roles.add(self.owner, self.host, "owner", 0)
        roles.add(self.agent, self.host, "manager", 0)
        service = tss.TrustedSenderService(dictionary, self.log, None, roles)
        people = registry.Registry(registry.MemoryItems(), b"demo-key")
        intake = registration_intake.Intake(people, service, self.system)
        self.tsid = intake.submit({"formType": "trusted-sender-registration", "artifactId": idmint.mint_event_id()[0], "contactName": "Pat",
                                   "contactEmail": PAT, "entityRepresented": "organization"})
        intake.accept(self.tsid)                                      # as if Pat had submitted the confirm form
        people.bind(COLLEAGUE, self.tsid, added_by="contact")
        self.pat, items = people.entity_of(self.tsid), registry.MemoryItems()
        kept = limits.Limits(service, items, self.host, self.system, {"Example Mail Service": "ses"}, people)
        desk = request_desk.RequestDesk(service, items, self.host, self.system, dictionary["requests"]["statuses"], registry=people,
                                        limits=kept, clock_ms=service._clock)
        self.api = Router([*request_routes.OPERATIONS, *limit_routes.OPERATIONS], Deps(service, None, None, desk=desk, limits=kept))
        self.sending, self.provider, self.calls = unsubscribe.Unsubscribe(people, service, self.system, limits=kept, states=message_state.MessageStates(items),
                                                                            stop_words=lambda: stop_words.parse("biopsy"), held=held_mail.HeldMail(registry.MemoryItems(), None, "none")), MailProvider(), 0
        self.adapter = transport_adapter.SesAdapter("us-east-1", "tls", transport_adapter.InMemoryStore(), client=self.provider,
                                                    capture_bcc="capture@host.example")

    def call(self, who, method, path, body=None, query=None):
        """What API Gateway would pass on. The authorizer has already worked out who is calling."""
        self.calls += 1
        out = self.api.handle({
            "version": "2.0", "rawPath": path, "body": json.dumps(body) if body else None, "isBase64Encoded": False, "queryStringParameters": query,
            "headers": {"Content-Type": "application/json", "Idempotency-Key": f"call-{self.calls}"},
            "requestContext": {"requestId": str(self.calls), "http": {"method": method, "path": path}, "authorizer": {"lambda": {
                "entity_id": who, "actor_type": "agent" if who == self.agent else "human",
                "acted_for": self.host if who in (self.owner, self.agent) else who, "scopes": "preferences:read preferences:write"}}}})
        return out["statusCode"], json.loads(out["body"])

    def instruct(self, **what):
        return self.call(self.pat, "POST", "/trusted-sender/action", {"action": "LimitProcessing", "parameters": what})

    def look_up(self):
        """What the Host's agent reads before it texts or calls: this System sends neither."""
        return self.call(self.agent, "GET", "/trusted-sender/limits", query={"trusted_sender": self.tsid})[1]

    def mail(self, address, program=False):
        """Whether the mail provider was given the message."""
        message = idmint.mint_event_id()[0]
        return self.sending.send(self.adapter, transport_adapter.SendRequest(
            task_id="t", message_id=message, idempotency_key=message, sender="host@host.example", to=[address], subject="s", text="t"),
            region="us-east-1", program=program) is not None


def main():
    here = Installation()

    def clause(number):
        print(f"\n{number}  \"{CLAUSES[number]}\"")

    def sent(yes):
        return "sent" if yes else "not sent"

    clause("2.1")
    _, told = here.instruct(channels=["sms", "voice"])
    print(f"     Pat: no texts, no calls. The answer: {told['status']}, {told['outcome']}.")
    print(f"     The Host's agent looks before it texts: limited are {', '.join(here.look_up()['channels'])}.")
    clause("2.2")
    status, answer = here.call(here.owner, "POST", f"/trusted-sender/requests/{told['requestId']}/status", {"status": "refused", "reason": "we like calling"})
    print(f"     The Host's owner tries to refuse: {status} {answer['code']}. And it was in force before anybody there saw it.")
    clause("3.1")
    print(f"     Mail to Pat before the objection: {sent(here.mail(PAT))}.")
    _, objected = here.instruct(intermediaries=["Example Mail Service"])
    print(f"     Pat objects to Example Mail Service: {objected['outcome']}. Mail to Pat through it: {sent(here.mail(PAT))}.")
    clause("3.2")
    status, answer = here.instruct(intermediaries=["Somebody Else"])
    print(f"     Pat objects to Somebody Else: {status} {answer['code']}. {answer['message']}.")
    clause("4.1")
    print(f"     Mail to a colleague: {sent(here.mail(COLLEAGUE))}. A notice to Pat about the Program: {sent(here.mail(PAT, program=True))}.")
    clause("4.2")
    path = f"/trusted-sender/requests/{objected['requestId']}/status"
    status, answer = here.call(here.owner, "POST", path, {"status": "withdrawn"})
    print(f"     The Host's owner tries to end Pat's objection: {status} {answer['code']}.")
    _, answer = here.call(here.pat, "POST", path, {"status": "withdrawn"})
    print(f"     Pat ends it: {answer['status']}. Mail to Pat through Example Mail Service: {sent(here.mail(PAT))}. No texts and calls still holds.")
    clause("5.1")
    _, mine = here.call(here.pat, "GET", "/trusted-sender/limits")
    print(f"     Pat reads the same as the Host: {mine == here.look_up()}. The log:")
    for e in here.log._events.values():
        if e["type"] in ("RequestRecorded", "RequestStatusChanged", "SendWithheld"):
            ev = e["evidence"]
            print("       " + " ".join([e["type"], *(str(ev[k]) for k in ("kind", "fromStatus", "toStatus", "reason") if k in ev)]))
    print("\nNot covered by the System: " + "; ".join(NOT_COVERED) + ".")


if __name__ == "__main__":
    main()
