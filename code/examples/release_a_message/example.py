#!/usr/bin/env python3
"""Example: a held message is released. Everything is in memory and made up.

    python example.py

A message arrives from an address on no list, so it is held and no agent may read it. An agent that needs it for its work makes a request.
It cannot approve that itself. A second agent, to which the Host gave the authority, does. The message is let through, and only that one:
the next message from the same address is held again.

Real code from the repo: the classify step, the API's router and routes, the request desk, what carries a request out and the event
service. Stand-ins: the stores and the message bucket (in memory), and the sign-in (the caller is stated here, where the API would work
it out from a token).
"""
import hashlib
import io
import json
import os
import sys

CODE = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
for folder in ("TrustedSenderPreferences", "TrustedSenderService", "EmailAnalysis", os.path.join("EmailAnalysis", "intake")):
    sys.path.insert(0, os.path.join(CODE, folder))
import carry_out
import classify_step
import idmint
import message_state
import registry
import request_desk
import request_routes
import stop_words
import trust_classifier
import trusted_sender_service as tss
from api_router import Deps, Router

SENDER = "ann@supplier.example"


class Bucket:
    def __init__(self):
        self.objects = {}

    def get_object(self, Bucket, Key):
        return {"Body": io.BytesIO(self.objects[Key]), "ContentLength": len(self.objects[Key])}


class Installation:
    def __init__(self):
        with open(os.path.join(CODE, "data-dictionary", "dictionary.source.json"), encoding="utf-8") as f:
            dictionary = json.load(f)
        self.owner, self.system = idmint.mint_entity_id(), idmint.mint_entity_id()
        self.worker, self.approver = idmint.mint_entity_id(), idmint.mint_entity_id()       # two agents, each with its own sign-in
        roles = tss.MemoryRepresentations()
        roles.add(self.worker, self.owner, "manager", 0)
        roles.add(self.approver, self.owner, "owner", 0)
        self.log, self.bucket, items = tss.MemoryStore(), Bucket(), registry.MemoryItems()
        self.service = tss.TrustedSenderService(dictionary, self.log, None, roles)
        self.states = message_state.MessageStates(items)
        self.classify = classify_step.ClassifyStep(self.service, self.log, self.bucket, registry.Registry(registry.MemoryItems(), b"demo-key"),
                                                   trust_classifier.TrustLists, ["host.example"], self.system, lambda sha, rules: None,
                                                   log=lambda line: None, states=self.states, stop_words=lambda: stop_words.parse("biopsy"))
        releases = carry_out.Releases(self.service, self.log, self.states, self.owner, self.system)
        desk = request_desk.RequestDesk(self.service, items, self.owner, self.system, dictionary["requests"]["statuses"],
                                        carriers={"ReleaseMessage": releases}, clock_ms=self.service._clock)
        self.api, self.calls = Router(request_routes.OPERATIONS, Deps(self.service, None, None, desk=desk)), 0

    def arrives(self, text):
        """What the intake does with a message: keep it, log that it came, have it classified. Returns the EmailReceived event-id."""
        raw = f"From: {SENDER}\r\nTo: me@host.example\r\nSubject: Order\r\n\r\n{text}\r\n".encode()
        key = hashlib.sha256(raw).hexdigest()
        self.bucket.objects[key] = raw
        received = self.service.process_event({
            "type": "EmailReceived", "idempotency_key": key, "actor_type": "system", "actor": self.system, "acted_for": self.system,
            "evidence": {"s3Bucket": "made-up", "s3Key": key, "sha256": key, "pointerStatus": "ok", "virusVerdict": "PASS"}},
            principal=tss.Principal(self.system, "system"))["event_id"]
        self.classify.process(received)
        return received

    def call(self, who, path, body):
        self.calls += 1
        out = self.api.handle({
            "version": "2.0", "rawPath": path, "body": json.dumps(body), "isBase64Encoded": False,
            "headers": {"Content-Type": "application/json", "Idempotency-Key": f"call-{self.calls}"},
            "requestContext": {"requestId": str(self.calls), "http": {"method": "POST", "path": path}, "authorizer": {"lambda": {
                "entity_id": who, "actor_type": "agent", "acted_for": self.owner, "scopes": "preferences:read preferences:write"}}}})
        return out["statusCode"], json.loads(out["body"])

    def ask(self, who, message):
        return self.call(who, "/trusted-sender/action", {"action": "ReleaseMessage", "parameters": {"event_id": message}})

    def accept(self, who, request_id):
        return self.call(who, f"/trusted-sender/requests/{request_id}/status", {"status": "accepted"})


def main():
    host = Installation()
    first = host.arrives("Is the delivery on Monday?")

    def show(what, message):
        print(f"{what}\n   the message is {host.states.now(message)}; an agent may read it: {'yes' if host.states.for_agents(message) else 'no'}")

    show("A message arrives.", first)
    _, asked = host.ask(host.worker, first)
    show(f"An agent asks for it: the request is {asked['status']}.", first)
    status, _ = host.accept(host.worker, asked["requestId"])
    show(f"It tries to approve that itself: {status}.", first)
    _, answer = host.accept(host.approver, asked["requestId"])
    show(f"The authorized agent approves: the request is {answer['status']}.", first)
    show("Another message arrives from the same address.", host.arrives("And the invoice?"))
    print("\nThe event log:")
    names = {host.system: "the system", host.worker: "the agent", host.approver: "the authorized agent"}
    for e in host.log._events.values():
        said = {k: v for k, v in e["evidence"].items() if k in ("action", "kind", "toStatus", "decidedBy", "reasonCode") and e["type"] != "EmailReceived"}
        print(f"   {e['type']:21} by {names[e['actor']]:21} {said}")


if __name__ == "__main__":
    main()
