#!/usr/bin/env python3
"""Example: a TrustedSender chooses, and the Host's agent looks before it acts. Everything is in memory and made up.

    python example.py

The Host's agent looks up whether agents may read a TrustedSender's messages. Nothing was chosen, so the answer is no. The TrustedSender
chooses yes. The agent looks again. Then the agent tries to open the Host's own mail to agents, and is refused: only a person can.

Real code from the repo: the API's router and routes, the preferences, the event service and the registry's lookup.
Stand-ins: the stores (in memory) and the sign-in (the caller is stated here, where the API would work it out from a token).
"""
import json
import os
import sys

CODE = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
for folder in ("TrustedSenderPreferences", "TrustedSenderService"):
    sys.path.insert(0, os.path.join(CODE, folder))
import idmint
import preference_routes
import preferences
import registry
import trusted_sender_service as tss
from api_router import Deps, Router


class Installation:
    def __init__(self):
        with open(os.path.join(CODE, "data-dictionary", "dictionary.source.json"), encoding="utf-8") as f:
            dictionary = json.load(f)
        self.host, self.agent = idmint.mint_entity_id(), idmint.mint_entity_id()
        roles, self.log = tss.MemoryRepresentations(), tss.MemoryStore()
        roles.add(self.agent, self.host, "manager", 0)
        service = tss.TrustedSenderService(dictionary, self.log, None, roles)
        people = registry.Registry(registry.MemoryItems(), b"demo-key")
        self.trusted_sender = people.add_trusted_sender("accepted")
        self.sender = people.entity_of(self.trusted_sender)
        kept = preferences.Preferences(service, registry.MemoryItems(), dictionary, self.host, registry.Directory(people.items))
        self.api = Router(preference_routes.OPERATIONS, Deps(service, None, None, preferences=kept))

    def call(self, who, method, path, body=None, query=None):
        """What API Gateway would pass on. The authorizer has already worked out who is calling."""
        out = self.api.handle({
            "version": "2.0", "rawPath": path, "body": json.dumps(body) if body else None, "isBase64Encoded": False, "queryStringParameters": query,
            "headers": {"Content-Type": "application/json"},
            "requestContext": {"requestId": "1", "http": {"method": method, "path": path}, "authorizer": {"lambda": {
                "entity_id": who, "actor_type": "agent" if who == self.agent else "human",
                "acted_for": self.host if who == self.agent else who, "scopes": "preferences:read preferences:write"}}}})
        return out["statusCode"], json.loads(out["body"])

    def look_up(self, name):
        return self.call(self.agent, "GET", "/trusted-sender/preferences", query={"trusted_sender": self.trusted_sender})[1]["preferences"][name]

    def choose(self, who, name, value):
        return self.call(who, "PUT", f"/trusted-sender/preferences/{name}", {"value": value})


def main():
    host, name = Installation(), "agents-read-body"
    p = host.look_up(name)
    print(f"The Host's agent looks up {name}: {p['value']} ({'chosen' if p['set'] else 'nothing chosen yet'}).")
    host.choose(host.sender, name, "yes")
    p = host.look_up(name)
    print(f"The TrustedSender chooses, and the agent looks again: {p['value']} ({'chosen' if p['set'] else 'nothing chosen yet'}).")
    status, answer = host.choose(host.agent, name, "yes")
    print(f"The agent tries to choose yes for the Host's own mail: {status} {answer['code']}.")
    print("\nThe event log:")
    for e in host.log._events.values():
        print(f"   {e['type']} {e['evidence']}")


if __name__ == "__main__":
    main()
