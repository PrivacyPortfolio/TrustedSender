#!/usr/bin/env python3
"""Example: one sender's address, held, then allowed, then blocked, by requests to the API. Everything is in memory and made up.

    python example.py

A message arrives from an address on no list: held. An agent of the Host asks to allow the address. The Host
accepts: the next message is allowed. The Host blocks the address: the next one is blocked. Then the event log is printed.

Real code from the repo: the API's router and routes, the request desk, what carries a request out, the event service and the
classifier, with a real DKIM signature. Stand-ins: the stores (in memory), the sign-in (the caller is stated here, where the
API would work it out from a token) and DNS.
"""
import base64
import json
import os
import sys

CODE = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
for folder in ("TrustedSenderPreferences", "TrustedSenderService", "EmailAnalysis", os.path.join("EmailAnalysis", "intake")):
    sys.path.insert(0, os.path.join(CODE, folder))
import dkim
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

import carry_out
import idmint
import policy_adapter
import policy_lists
import policy_stores
import registry
import request_desk
import request_routes
import trust_classifier
import trusted_sender_service as tss
from api_router import Deps, Router

SENDER = "news@shop.example"


class Installation:
    def __init__(self):
        with open(os.path.join(CODE, "data-dictionary", "dictionary.source.json"), encoding="utf-8") as f:
            dictionary = json.load(f)
        self.owner, system = idmint.mint_entity_id(), idmint.mint_entity_id()
        self.host, self.agent = idmint.mint_entity_id(), idmint.mint_entity_id()       # the Host in person, and an agent of theirs
        roles = tss.MemoryRepresentations()
        roles.add(self.host, self.owner, "owner", 0)
        roles.add(self.agent, self.owner, "manager", 0)
        self.log = tss.MemoryStore()
        service = tss.TrustedSenderService(dictionary, self.log, None, roles)
        heads, specs = policy_stores.MemoryPolicyHeads(), policy_adapter.MemorySpecStore()
        people = registry.Registry(registry.MemoryItems(), b"demo-key")
        lists = carry_out.AddressLists(service, heads, specs, self.owner, people)
        desk = request_desk.RequestDesk(service, registry.MemoryItems(), self.owner, system, dictionary["requests"]["statuses"],
                                        carriers=dict.fromkeys(lists.ACTIONS, lists), clock_ms=service._clock)
        self.api = Router(request_routes.OPERATIONS, Deps(service, specs, heads, desk=desk))
        self.read_lists = policy_lists.PolicyLists(heads, specs, self.owner, people.list_value)
        self.calls = 0

    def call(self, who, method, path, body=None):
        """What API Gateway would pass on. The authorizer has already worked out who is calling."""
        self.calls += 1
        out = self.api.handle({
            "version": "2.0", "rawPath": path, "body": json.dumps(body) if body else None, "isBase64Encoded": False,
            "headers": {"Content-Type": "application/json", "Idempotency-Key": f"call-{self.calls}"},
            "requestContext": {"requestId": str(self.calls), "http": {"method": method, "path": path}, "authorizer": {"lambda": {
                "entity_id": who, "actor_type": "human" if who == self.host else "agent", "acted_for": self.owner,
                "scopes": "preferences:read preferences:write"}}}})
        return out["statusCode"], json.loads(out["body"])

    def ask(self, who, action, address):
        return self.call(who, "POST", "/trusted-sender/action", {"action": action, "parameters": {"address": address}})

    def accept(self, request_id):
        return self.call(self.host, "POST", f"/trusted-sender/requests/{request_id}/status", {"status": "accepted"})

    def arrives(self, message, dns):
        return trust_classifier.classify(message, self.read_lists(), dnsfunc=dns)


def signed_message(sender):
    """A message with a DKIM signature that verifies, and the DNS answer that holds its key."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    private = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption())
    public = key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    raw = f"From: {sender}\r\nTo: me@host.example\r\nSubject: Weekly update\r\n\r\nThe update is ready.\r\n".encode()
    signature = dkim.sign(raw, b"key", sender.rpartition("@")[2].encode(), private, include_headers=[b"from", b"to", b"subject"])
    record = b"v=DKIM1; k=rsa; p=" + base64.b64encode(public)
    return signature + raw, lambda name, timeout=5: record


def main():
    host, (message, dns) = Installation(), signed_message(SENDER)

    def show(what):
        d = host.arrives(message, dns)
        print(f"{what}\n   a message from {SENDER}: {d.action} ({d.reason_code})")

    show("Nothing decided yet.")
    _, asked = host.ask(host.agent, "AllowAddress", SENDER)
    show(f"The agent asks to allow it: the request is {asked['status']}.")
    _, answer = host.accept(asked["requestId"])
    show(f"The Host accepts: the request is {answer['status']}.")
    _, blocked = host.ask(host.host, "BlockAddress", SENDER)
    show(f"The Host blocks it: the request is {blocked['status']}.")
    print("\nThe event log:")
    for e in sorted(host.log._events.values(), key=lambda e: e["recorded_at"]):
        said = {k: v for k, v in e["evidence"].items() if k in ("kind", "toStatus", "decidedBy", "summary")}
        print(f"   {e['type']:22} {said}")


if __name__ == "__main__":
    main()
