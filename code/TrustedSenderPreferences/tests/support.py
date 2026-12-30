"""Shared fixtures: a whole in-memory API (real processor, real dictionary, real router) and a way to call it."""
import base64
import json
import os
import sys
from collections import namedtuple

HERE = os.path.dirname(os.path.abspath(__file__))
for path in (os.path.join(HERE, "..", "..", "TrustedSenderService"), os.path.join(HERE, "..")):
    if path not in sys.path:
        sys.path.insert(0, path)

import idmint  # noqa: E402
import policy_adapter as pa  # noqa: E402
import policy_routes  # noqa: E402
import policy_stores as ps  # noqa: E402
import registry as rg  # noqa: E402
import trusted_sender_service as tss  # noqa: E402
from api_router import Deps, Router  # noqa: E402

DICT_PATH = os.path.join(HERE, "..", "..", "data-dictionary", "dictionary.source.json")
with open(DICT_PATH, encoding="utf-8") as f:
    DICTIONARY = json.load(f)
NOW = 1_796_000_000_000
Resp = namedtuple("Resp", "status headers body")


class Clock:
    def __init__(self):
        self.ms = NOW

    def __call__(self):
        return self.ms


def api_event(method, path, *, entity, actor_type="agent", scopes="policy:read policy:write", headers=None,
              query=None, body=None, raw=None, content_type="application/json", base64_body=False, request_id="req-1",
              authorizer=True):
    event = {"version": "2.0", "rawPath": path, "headers": dict(headers or {}), "queryStringParameters": query or None,
             "requestContext": {"requestId": request_id, "http": {"method": method, "path": path}}}
    if authorizer:
        event["requestContext"]["authorizer"] = {"lambda": {"entity_id": entity, "actor_type": actor_type, "scopes": scopes,
                                                            "acted_for": entity}}
    text = raw if raw is not None else (json.dumps(body) if body is not None else None)
    if text is not None:
        event["body"] = base64.b64encode(text.encode()).decode() if base64_body else text
        event["isBase64Encoded"] = base64_body
        if content_type:
            event["headers"]["Content-Type"] = content_type
    return event


class World:
    """One Entity (self.org), a processor with the real dictionary, memory stores, and the policy router."""

    def __init__(self, extra_operations=()):
        self.clock = Clock()
        self.reps, self.store = tss.MemoryRepresentations(), tss.MemoryStore()
        self.service = tss.TrustedSenderService(DICTIONARY, self.store, None, self.reps, clock=self.clock)
        self.specs, self.heads, self.logs = pa.MemorySpecStore(), ps.MemoryPolicyHeads(), []
        self.registry = rg.Registry(rg.MemoryItems(), b"k")
        self.deps = Deps(self.service, self.specs, self.heads, log=self.logs.append, registry=self.registry)
        self.router = Router([*policy_routes.OPERATIONS, *extra_operations], self.deps)
        self.org = idmint.mint_entity_id()
        self.deps.owner = self.org
        self._keys = 0

    def client(self, role=None):
        """A new client Entity, holding `role` for self.org (or none)."""
        entity = idmint.mint_entity_id()
        if role:
            self.reps.add(entity, self.org, role, NOW - 1)
        return entity

    def call(self, method, path, *, client, **kw) -> Resp:
        self.clock.ms += 10          # requests arrive at different milliseconds, as they do: event ids order by time
        out = self.router.handle(api_event(method, path, entity=client, **kw))
        return Resp(out["statusCode"], out["headers"], json.loads(out["body"]) if out["body"] else None)

    def put(self, client, kind, spec, *, key=None, if_none_match=True, if_match=None, headers=None, acted_for=None, **kw) -> Resp:
        self._keys += 1
        h = {"Idempotency-Key": key or f"k{self._keys}"}
        if if_match is not None:
            h["If-Match"] = if_match
        elif if_none_match:
            h["If-None-Match"] = "*"
        h.update(headers or {})
        if kind == "addresses":                                     # only a person replaces the address lists; an agent makes a request
            kw.setdefault("actor_type", "human")
        return self.call("PUT", f"/trusted-sender/policy/{kind}", client=client, headers=h,
                         body={"acted_for": acted_for or self.org, "policy": spec}, **kw)

    def get(self, client, kind, **kw) -> Resp:
        return self.call("GET", f"/trusted-sender/policy/{kind}", client=client, query={"acted_for": self.org}, **kw)

    def listed(self, *values):
        """How the lists write these."""
        return sorted(self.registry.list_value(v) for v in values)

    def events(self, event_type):
        return sorted((e for e in self.store._events.values() if e["type"] == event_type), key=lambda e: e["event_id"])


HANDLING = {"onBlock": "discard"}
ADDRESSES = {"block": ["spam@example.net"]}
CONNECTION = {"recipients": ["ops@example.com"], "minTls": "1.2"}
