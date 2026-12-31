#!/usr/bin/env python3
"""Example: a TrustedSender limits what its sensitive information is used for. Everything is in memory and made up.

    python example.py

The model is the request to limit that California gives consumers (Civil Code 1798.121; 11 CCR 7027). The Host does more than that law
asks: it cannot tell which message holds something sensitive, so after such a request its agents get none of that TrustedSender's
messages. The System goes on checking mail for forgery and harm, which the law allows too.

Ann is a registered TrustedSender and makes the request through the API. Sam is not registered and uses the public page, which asks for
an address and nothing else. Taking it back needs the link that is sent to that address.

Real code from the repo: the API's router and routes, the request desk, the limits, the preferences, the registry, the message states,
the reader that agents get messages from, and the event service. Stand-ins: the stores and the message bucket (in memory), the
sign-in (the caller is stated here) and the classifier's decision (every message here is allowed).
"""
import hashlib
import io
import json
import os
import re
import sys

CODE = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
for folder in ("TrustedSenderPreferences", "TrustedSenderService", "EmailAnalysis", os.path.join("EmailAnalysis", "intake")):
    sys.path.insert(0, os.path.join(CODE, folder))
import idmint
import limit_form
import limit_form_handler
import limit_routes
import limits
import message_reader
import message_state
import preference_routes
import preferences
import registry
import request_desk
import request_routes
import stop_words
import trusted_sender_service as tss
import verification
from api_router import Deps, Router

ANN, SAM = "ann@clinic.example", "sam@elsewhere.example"


class Bucket:
    def __init__(self):
        self.objects = {}

    def get_object(self, Bucket, Key):
        return {"Body": io.BytesIO(self.objects[Key]), "ContentLength": len(self.objects[Key])}


class Installation:
    def __init__(self):
        with open(os.path.join(CODE, "data-dictionary", "dictionary.source.json"), encoding="utf-8") as f:
            dictionary = json.load(f)
        self.host, self.owner, self.agent, self.system = (idmint.mint_entity_id() for _ in range(4))
        roles, self.log, self.bucket, items = tss.MemoryRepresentations(), tss.MemoryStore(), Bucket(), registry.MemoryItems()
        roles.add(self.owner, self.host, "owner", 0)
        roles.add(self.agent, self.host, "manager", 0)
        self.service = tss.TrustedSenderService(dictionary, self.log, None, roles)
        people = registry.Registry(registry.MemoryItems(), b"demo-key")
        tsid = people.add_trusted_sender("accepted")
        people.bind(ANN, tsid, added_by="contact")
        self.ann, self.states, self.calls = people.entity_of(tsid), message_state.MessageStates(items), 0
        chosen = preferences.Preferences(self.service, items, dictionary, self.host, people)
        kept = limits.Limits(self.service, items, self.host, self.system, directory=people)
        desk = request_desk.RequestDesk(self.service, items, self.host, self.system, dictionary["requests"]["statuses"], registry=people,
                                        limits=kept, clock_ms=self.service._clock)
        self.api = Router([*request_routes.OPERATIONS, *limit_routes.OPERATIONS, *preference_routes.OPERATIONS],
                          Deps(self.service, None, None, desk=desk, limits=kept, preferences=chosen))
        self.mail = []
        self.form = limit_form.LimitForm(people, self.service, desk, self.system, self.mail.append, host=verification.MADE_UP_HOST)
        self.reader = message_reader.MessageReader(self.service, self.log, self.bucket, people, self.states, chosen, kept, self.host, self.system,
                                                   stop_words=lambda: stop_words.parse("biopsy"))

    def call(self, who, method, path, body=None):
        """What API Gateway would pass on. The authorizer has already worked out who is calling."""
        self.calls += 1
        out = self.api.handle({
            "version": "2.0", "rawPath": path, "body": json.dumps(body) if body else None, "isBase64Encoded": False,
            "headers": {"Content-Type": "application/json", "Idempotency-Key": f"call-{self.calls}"},
            "requestContext": {"requestId": str(self.calls), "http": {"method": method, "path": path}, "authorizer": {"lambda": {
                "entity_id": who, "actor_type": "agent" if who == self.agent else "human",
                "acted_for": self.host if who in (self.owner, self.agent) else who, "scopes": "preferences:read preferences:write"}}}})
        return out["statusCode"], json.loads(out["body"])

    def agents_may_read(self, who):
        return self.call(who, "PUT", "/trusted-sender/preferences/agents-read-body", {"value": "yes"})

    def limit(self):
        return self.call(self.ann, "POST", "/trusted-sender/action", {"action": "LimitProcessing", "parameters": {"sensitiveInformation": True}})[1]

    def withdraw(self, who, request_id):
        return self.call(who, "POST", f"/trusted-sender/requests/{request_id}/status", {"status": "withdrawn"})[0]

    def page(self, choice):
        """What the public page sends."""
        return self.post("/limit", {"formType": "limit-sensitive-information", "choice": choice, "email": SAM})

    def press_the_link(self):
        return self.post("/limit/confirm", {"token": re.search(r"#token=(\S+)", self.mail[-1]["text"]).group(1)})

    def post(self, path, body):
        return limit_form_handler.handle({"rawPath": path, "body": json.dumps(body), "requestContext": {"http": {"method": "POST"}}},
                                         self.form, "https://host.example")["statusCode"]

    def arrives(self, text, sender=ANN):
        raw = f"From: {sender}\r\nTo: me@host.example\r\nSubject: Appointment\r\n\r\n{text}\r\n".encode()
        key = hashlib.sha256(raw).hexdigest()
        self.bucket.objects[key] = raw
        received = self.service.process_event({
            "type": "EmailReceived", "idempotency_key": key, "actor_type": "system", "actor": self.system, "acted_for": self.system,
            "evidence": {"s3Bucket": "made-up", "s3Key": key, "sha256": key, "pointerStatus": "ok"}},
            principal=tss.Principal(self.system, "system"))["event_id"]
        self.states.decided(received, 1, idmint.mint_event_id()[0], "allow", "made-up")
        return received

    def agent_opens(self, message):
        try:
            self.reader.read(tss.Principal(self.agent, "agent"), message)
            return "yes"
        except message_reader.NotForYou as no:
            return f"no ({no.code})"


def main():
    here = Installation()
    message = here.arrives("My next appointment is on Monday.")
    print(f"A message arrives from Ann and is allowed. The Host's agent opens it: {here.agent_opens(message)}.")
    here.agents_may_read(here.owner)
    print(f"The Host's owner lets agents read. The agent tries again: {here.agent_opens(message)}.")
    here.agents_may_read(here.ann)
    print(f"Ann lets them too. Now: {here.agent_opens(message)}.")
    asked = here.limit()
    print(f"\nAnn limits the use of her sensitive information: {asked['outcome']}. She did not have to say why, and nobody was asked.")
    print(f"The same message: {here.agent_opens(message)}. Her earlier yes does not count while this is in force.")
    print(f"The owner tries to end it: {here.withdraw(here.owner, asked['requestId'])}.")
    here.withdraw(here.ann, asked["requestId"])
    print(f"Ann takes it back. The same message: {here.agent_opens(message)}.")
    other = here.arrives("I will be in hospital next week.", SAM)
    print(f"\nA message arrives from Sam, who is not registered. The agent opens it: {here.agent_opens(other)}.")
    print(f"Sam fills in the public page: {here.page('limit')}. The same message: {here.agent_opens(other)}.")
    here.page("withdraw")
    print(f"Somebody asks to take it back: a link goes to Sam's address, and until it is used: {here.agent_opens(other)}.")
    here.press_the_link()
    print(f"Sam presses the button behind the link: {here.agent_opens(other)}.")
    print("\nThe event log:")
    for e in here.log._events.values():
        ev = e["evidence"]
        print("   " + " ".join([e["type"], *(str(ev[k]) for k in ("kind", "preference", "toValue", "toStatus", "recordKind", "access", "readerType", "readerSide") if k in ev)]))


if __name__ == "__main__":
    main()
