#!/usr/bin/env python3
"""Example: a TrustedSender reads what was logged about it. Everything is in memory and made up.

    python example.py

A TrustedSender's registration is accepted, it chooses a preference, and it asks the Host for something, which the Host does. Then it reads
its activity, a page at a time. Another TrustedSender finds nothing of it. The Host looks at it too, and that is logged as well.

Real code from the repo: the API's router and routes, the request desk, the preferences, the activity and the event service.
Stand-ins: the stores (in memory), a clock on which a moment passes between any two things, and the sign-in (the caller is stated here, where the API would work it out from a token).
"""
import json
import os
import sys
import time

CODE = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
for folder in ("TrustedSenderPreferences", "TrustedSenderService"):
    sys.path.insert(0, os.path.join(CODE, folder))
import activity
import activity_routes
import idmint
import preference_routes
import preferences
import registry
import request_desk
import request_routes
import trusted_sender_service as tss
from api_router import Deps, Router


class Clock:
    def __init__(self):
        self.ms = time.time_ns() // 1_000_000

    def __call__(self):
        self.ms += 1
        return self.ms


class Installation:
    def __init__(self):
        with open(os.path.join(CODE, "data-dictionary", "dictionary.source.json"), encoding="utf-8") as f:
            dictionary = json.load(f)
        self.host, self.system, self.log = idmint.mint_entity_id(), idmint.mint_entity_id(), tss.MemoryStore()
        clock = Clock()
        self.service = tss.TrustedSenderService(dictionary, self.log, None, tss.MemoryRepresentations(), clock=clock)
        people, items = registry.Registry(registry.MemoryItems(), b"demo-key"), registry.MemoryItems()
        self.shop, self.other = (people.add_trusted_sender("accepted") for _ in range(2))       # trusted-sender-ids
        self.entity, directory = people.entity_of, registry.Directory(people.items)
        desk = request_desk.RequestDesk(self.service, items, self.host, self.system, dictionary["requests"]["statuses"], registry=directory, clock_ms=clock)
        self.api = Router([*activity_routes.OPERATIONS, *preference_routes.OPERATIONS, *request_routes.OPERATIONS], Deps(
            self.service, None, None, desk=desk, preferences=preferences.Preferences(self.service, items, dictionary, self.host, directory, clock_ms=clock),
            activity=activity.Activity(self.service, self.log, dictionary, self.host, self.system, clock, directory, desk)))
        self.calls = 0

    def call(self, who, method, path, body=None, query=None):
        """What API Gateway would pass on. The authorizer has already worked out who is calling."""
        self.calls += 1
        out = self.api.handle({
            "version": "2.0", "rawPath": path, "body": json.dumps(body) if body else None, "isBase64Encoded": False, "queryStringParameters": query,
            "headers": {"Content-Type": "application/json", "Idempotency-Key": f"call-{self.calls}"},
            "requestContext": {"requestId": str(self.calls), "http": {"method": method, "path": path}, "authorizer": {"lambda": {
                "entity_id": who, "actor_type": "human", "acted_for": who, "scopes": "preferences:read preferences:write"}}}})
        return json.loads(out["body"])

    def happens(self):
        shop = self.entity(self.shop)
        self.service.process_event({"type": "RegistrationStatusChanged", "idempotency_key": "1", "actor_type": "system", "actor": self.system,
                                    "acted_for": self.system, "program": self.shop, "evidence": {"fromStatus": "pending", "toStatus": "accepted"}},
                                   principal=tss.Principal(self.system, "system"))
        self.call(shop, "PUT", "/trusted-sender/preferences/forwarding", {"value": "none"})
        asked = self.call(shop, "POST", "/trusted-sender/action", {"action": "RequestTask", "parameters": {"task": "Send us the summary."}})
        self.call(self.host, "POST", f"/trusted-sender/requests/{asked['requestId']}/status", {"status": "done"})

    def activity(self, who, **query):
        return self.call(who, "GET", "/trusted-sender/activity", query=query)


def main():
    host = Installation()
    host.happens()
    shop, page, n = host.entity(host.shop), {}, 0
    while n == 0 or "next" in page:
        page, n = host.activity(shop, limit="3", **({"before": page["next"]} if page else {})), n + 1
        print(f"The shop's activity, page {n}:")
        for e in page["items"]:
            print(f"   {e['type']:26} {e.get('evidence', '')}")
    print(f"Another TrustedSender finds {len(host.activity(host.entity(host.other))['items']) - 1} events besides its own reading.")
    host.activity(host.host, trusted_sender=host.shop)
    print(f"The Host looks at the shop's activity. The newest event there is now: {host.activity(shop)['items'][0]['type']}.")


if __name__ == "__main__":
    main()
