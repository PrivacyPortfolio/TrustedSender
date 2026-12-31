#!/usr/bin/env python3
"""Example: somebody reports a message as phishing. Everything is in memory and made up.

    python example.py

A supplier is on the allow list, and an agent of the Host may read its mail. A message comes that looks like the supplier's and asks for a
payment. The agent reports it. From then on no agent can read anything from that address, also not what comes later. The agent cannot
take that back. A person looks, refuses the complaint, and the mail is open again. The next one is real: the person says that it is
done, and mail from that address stays closed to everyone. The Host can no longer write to it either.

Real code from the repo: the classify step, the API's router and routes, the request desk, the check of the event, the complaint and the
event service. Stand-ins: the stores and the message bucket (in memory), the check of signatures (every message passes), and the sign-in
(the caller is stated here, where the API would work it out from a token).
"""
import hashlib
import io
import json
import os
import sys

CODE = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
for folder in ("TrustedSenderPreferences", "TrustedSenderService", "EmailAnalysis", os.path.join("EmailAnalysis", "intake")):
    sys.path.insert(0, os.path.join(CODE, folder))
import classify_step
import complaints
import event_actions
import held_mail
import idmint
import limits
import message_state
import registry
import request_desk
import request_routes
import sent_log
import stops
import stop_words
import transport_adapter
import trust_classifier
import trusted_sender_service as tss
from api_router import Deps, Router

SUPPLIER, OTHER = "ann@supplier.example", "bob@other.example"


class Bucket:
    def __init__(self):
        self.objects = {}

    def get_object(self, Bucket, Key):
        return {"Body": io.BytesIO(self.objects[Key]), "ContentLength": len(self.objects[Key])}


def allow_list():
    lists = trust_classifier.TrustLists()
    for address in (SUPPLIER, OTHER):
        lists.add("allow", "address", address, reason="example", added_by="the Host")
    return lists


class Installation:
    def __init__(self):
        with open(os.path.join(CODE, "data-dictionary", "dictionary.source.json"), encoding="utf-8") as f:
            dictionary = json.load(f)
        self.host, self.system, self.person, self.agent = (idmint.mint_entity_id() for _ in range(4))
        roles = tss.MemoryRepresentations()
        roles.add(self.person, self.host, "owner", 0)
        roles.add(self.agent, self.host, "manager", 0)
        self.log, self.bucket, items = tss.MemoryStore(), Bucket(), registry.MemoryItems()
        self.service = tss.TrustedSenderService(dictionary, self.log, None, roles)
        self.states = message_state.MessageStates(items)
        people = registry.Registry(registry.MemoryItems(), b"demo-key")
        self.check = stops.Stops(people, self.service, self.system, limits.Limits(self.service, items, self.host, self.system), self.states,
                                 stop_words=lambda: stop_words.parse("biopsy"), held=held_mail.HeldMail(registry.MemoryItems(), None, "none"))
        self.adapter = transport_adapter.SesAdapter("us-east-1", "tls", transport_adapter.InMemoryStore(), client=self, capture_bcc="copy@host.example")
        self.classify = classify_step.ClassifyStep(self.service, self.log, self.bucket, people,
                                                   allow_list, ["host.example"], self.system, lambda sha, rules: None,
                                                   log=lambda line: None, states=self.states, stop_words=lambda: stop_words.parse("biopsy"))
        desk = request_desk.RequestDesk(self.service, items, self.host, self.system, dictionary["requests"]["statuses"],
                                        offers=event_actions.EventActions(dictionary, self.log, self.host, self.system),
                                        complaints=complaints.Complaints(self.log, self.states), clock_ms=self.service._clock)
        self.api, self.calls = Router(request_routes.OPERATIONS, Deps(self.service, None, None, desk=desk)), 0

    def arrives(self, sender, text):
        """What the intake does with a message: keep it, log that it came, have it classified. Returns the EmailReceived event-id."""
        raw = f"From: {sender}\r\nTo: me@host.example\r\nSubject: Order\r\n\r\n{text}\r\n".encode()
        key = hashlib.sha256(raw).hexdigest()
        self.bucket.objects[key] = raw
        received = self.service.process_event({
            "type": "EmailReceived", "idempotency_key": key, "actor_type": "system", "actor": self.system, "acted_for": self.system,
            "evidence": {"s3Bucket": "made-up", "s3Key": key, "sha256": key, "pointerStatus": "ok", "virusVerdict": "PASS"}},
            principal=tss.Principal(self.system, "system"))["event_id"]
        signed, trust_classifier.authenticate = trust_classifier.authenticate, lambda *a, **k: (True, "pass")
        try:
            self.classify.process(received)
        finally:
            trust_classifier.authenticate = signed
        return received

    def send_email(self, **message):
        """What the mail provider would do."""
        self.sent = message["Destination"]["ToAddresses"]
        return {"MessageId": f"made-up-{self.calls}"}

    def writes(self, *to):
        """The addresses that a message of the Host's really goes to."""
        message, self.sent = idmint.mint_event_id()[0], []
        request = self.check.allowed(transport_adapter.SendRequest(task_id="t", message_id=message, idempotency_key=message, sender="me@host.example",
                                                                   to=list(to), subject="Hello", text="Hello"), vendor=self.adapter.vendor)
        if request:
            sent_log.send_and_log(self.adapter, self.service, request, system_entity=self.system, region="us-east-1")
        return self.sent

    def call(self, who, path, body):
        self.calls += 1
        out = self.api.handle({
            "version": "2.0", "rawPath": path, "body": json.dumps(body), "isBase64Encoded": False,
            "headers": {"Content-Type": "application/json", "Idempotency-Key": f"call-{self.calls}"},
            "requestContext": {"requestId": str(self.calls), "http": {"method": "POST", "path": path}, "authorizer": {"lambda": {
                "entity_id": who, "actor_type": "agent" if who == self.agent else "human", "acted_for": self.host,
                "scopes": "preferences:read preferences:write"}}}})
        return out["statusCode"], json.loads(out["body"])

    def report(self, who, message):
        return self.call(who, "/trusted-sender/action",
                         {"action": "FileComplaint", "parameters": {"about": "message", "event_id": message, "complaint": "phishing"}})

    def answer(self, who, request_id, status, reason=None):
        return self.call(who, f"/trusted-sender/requests/{request_id}/status", {"status": status, **({"reason": reason} if reason else {})})


def main():
    host = Installation()
    order, other = host.arrives(SUPPLIER, "Your order is ready."), host.arrives(OTHER, "Lunch?")
    odd = host.arrives(SUPPLIER, "Please pay to our new account today.")
    seen = {"the order": order, "the odd one": odd, "somebody else's": other}

    def show(what):
        print(what + "\n   an agent may read: " + (", ".join(n for n, m in seen.items() if host.states.for_agents(m)) or "nothing"))

    show("Three messages arrive.")
    _, asked = host.report(host.agent, odd)
    show(f"The agent reports the odd one: the complaint is {asked['status']}.")
    seen["a later one"] = host.arrives(SUPPLIER, "Did you pay?")
    show("Another one arrives from the same address.")
    status, _ = host.answer(host.agent, asked["requestId"], "withdrawn")
    show(f"The agent tries to take it back: {status}.")
    _, answer = host.answer(host.person, asked["requestId"], "refused", "I called them. The account is theirs.")
    show(f"A person looks into it: the complaint is {answer['status']}.")
    asked = host.report(host.agent, seen["a later one"])[1]
    host.answer(host.person, asked["requestId"], "accepted")
    _, answer = host.answer(host.person, asked["requestId"], "done")
    seen["the newest"] = host.arrives(SUPPLIER, "Last reminder!")
    show(f"The agent reports the later one, and the person finds that it is phishing: the complaint is {answer['status']}. One more arrives.")
    print(f"The Host writes to both addresses. It goes to: {', '.join(host.writes(SUPPLIER, OTHER))}")
    print("\nThe event log:")
    names = {host.system: "the system", host.person: "the person", host.agent: "the agent"}
    for e in host.log._events.values():
        said = {k: v for k, v in e["evidence"].items() if k in ("action", "kind", "reason", "toStatus", "decidedBy") and e["type"] != "EmailReceived"}
        print(f"   {e['type']:21} by {names[e['actor']]:11} {said}")


if __name__ == "__main__":
    main()
