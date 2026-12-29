#!/usr/bin/env python3
"""Example: the Host's agent asks a TrustedSender to stop texting. Everything is in memory and made up.

    python example.py

The agent sends the request to the API, and the service logs it as an event. The TrustedSender sees it, accepts it, and says when it is
done. Another TrustedSender sees nothing of it. No phone provider is involved: how a request reaches a sender that does not look
here is up to the Host's agents.

Real code from the repo: the API's router and routes, the request desk, the event service and the registry's lookup.
Stand-ins: the stores (in memory) and the sign-in (the caller is stated here, where the API would work it out from a token).
"""
import json
import os
import sys

CODE = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
for folder in ("TrustedSenderPreferences", "TrustedSenderService"):
    sys.path.insert(0, os.path.join(CODE, folder))
import idmint
import registry
import request_desk
import request_routes
import trusted_sender_service as tss
from api_router import Deps, Router


class Installation:
    def __init__(self):
        with open(os.path.join(CODE, "data-dictionary", "dictionary.source.json"), encoding="utf-8") as f:
            dictionary = json.load(f)
        self.owner, self.system, self.agent = (idmint.mint_entity_id() for _ in range(3))
        roles, self.log = tss.MemoryRepresentations(), tss.MemoryStore()
        roles.add(self.agent, self.owner, "manager", 0)
        service = tss.TrustedSenderService(dictionary, self.log, None, roles)
        people = registry.Registry(registry.MemoryItems(), b"demo-key")
        self.shop, self.other = (people.add_trusted_sender("accepted") for _ in range(2))       # trusted-sender-ids
        self.entity = people.entity_of
        desk = request_desk.RequestDesk(service, registry.MemoryItems(), self.owner, self.system, dictionary["requests"]["statuses"],
                                        registry=registry.Directory(people.items), answer_days={"LimitProcessing": 10}, clock_ms=service._clock)
        self.api, self.calls = Router(request_routes.OPERATIONS, Deps(service, None, None, desk=desk)), 0

    def call(self, who, method, path, body=None):
        """What API Gateway would pass on. The authorizer has already worked out who is calling."""
        self.calls += 1
        out = self.api.handle({
            "version": "2.0", "rawPath": path, "body": json.dumps(body) if body else None, "isBase64Encoded": False,
            "headers": {"Content-Type": "application/json", "Idempotency-Key": f"call-{self.calls}"},
            "requestContext": {"requestId": str(self.calls), "http": {"method": method, "path": path}, "authorizer": {"lambda": {
                "entity_id": who, "actor_type": "agent" if who == self.agent else "human",
                "acted_for": self.owner if who == self.agent else who, "scopes": "preferences:read preferences:write"}}}})
        return out["statusCode"], json.loads(out["body"])

    def stop_texting(self, to):
        return self.call(self.agent, "POST", "/trusted-sender/action", {"action": "LimitProcessing", "to": to, "parameters": {"channels": ["sms"]}})

    def waiting_for(self, trusted_sender):
        """The list has no details, so each request is read as well."""
        me = self.entity(trusted_sender)
        return [self.call(me, "GET", f"/trusted-sender/requests/{r['requestId']}")[1] for r in self.call(me, "GET", "/trusted-sender/requests")[1]["items"]]

    def answer(self, trusted_sender, request_id, status):
        return self.call(self.entity(trusted_sender), "POST", f"/trusted-sender/requests/{request_id}/status", {"status": status})


def main():
    host = Installation()
    _, asked = host.stop_texting(host.shop)
    print(f"The agent asks the shop to stop texting: the request is {asked['status']}.")
    [seen] = host.waiting_for(host.shop)
    print(f"The shop sees: {seen['action']} {seen['parameters']}, due {seen['dueAt'][:10]}. The other sender sees {len(host.waiting_for(host.other))} requests.")
    for status in ("accepted", "done"):
        _, now = host.answer(host.shop, asked["requestId"], status)
        print(f"The shop answers: {now['status']}.")
    print("\nThe event log:")
    for e in host.log._events.values():
        print(f"   {e['type']:21} {({k: v for k, v in e['evidence'].items() if k in ('kind', 'direction', 'toStatus', 'decidedBy')})}")


if __name__ == "__main__":
    main()
