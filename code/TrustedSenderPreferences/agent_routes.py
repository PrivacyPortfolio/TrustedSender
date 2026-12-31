"""agent_routes.py -- the agents that act for whoever is signed in.

    GET /trusted-sender/agents               scope preferences:read     yours, or with ?trusted_sender= those of one of them, for the Host's side
    POST /trusted-sender/agents              scope preferences:write    {"key": a public JWK, "access": "read" | "manage", "name": ...}
    PUT /trusted-sender/agents/{agent_id}    scope preferences:write    {"access": "read" | "manage" | "none"}

The rules are in agents.py. Approving the same key twice is one approval, so no Idempotency-Key is needed."""
from __future__ import annotations

import re

import agents
import trusted_sender_service as tss
from api_router import ApiError, Deps, Operation, Request, Response


def _with_agents(handler):
    def run(req: Request, deps: Deps) -> Response:
        if deps.agents is None:
            raise ApiError(503, "agents_unavailable", "this deployment does not keep agents")
        try:
            return handler(req, deps.agents, req.acted_for or req.principal.entity_id)
        except agents.Refused as r:
            raise ApiError(r.status, r.code, r.message) from None
    return run


@_with_agents
def list_agents(req, kept, entity) -> Response:
    if set(req.query) - {"trusted_sender"}:
        raise ApiError(400, "invalid_request", "the only parameter is trusted_sender")
    whose = req.query.get("trusted_sender")
    if whose is not None and not re.fullmatch(tss.FORMATS["trusted-sender-id"], whose):
        raise ApiError(400, "invalid_request", "trusted_sender must be a trusted-sender-id")
    return Response(200, kept.read(req.principal, entity, whose))


@_with_agents
def approve_agent(req, kept, entity) -> Response:
    if req.body is None or "key" not in req.body or set(req.body) - {"key", "access", "name"}:
        raise ApiError(400, "invalid_request", "the body must be an object with key, and access and name if you like")
    return Response(200, kept.approve(req.principal, entity, **req.body))


@_with_agents
def change_agent(req, kept, entity) -> Response:
    if req.body is None or set(req.body) != {"access"}:
        raise ApiError(400, "invalid_request", "the body must be an object with exactly: access")
    if not re.fullmatch(tss.FORMATS["entity-id"], req.params["agent_id"]):
        raise ApiError(404, "unknown_agent", "no such agent")
    return Response(200, kept.change(req.principal, entity, req.params["agent_id"], req.body["access"]))


OPERATIONS = [
    Operation("listAgents", "GET", "/trusted-sender/agents", "preferences:read", list_agents),
    Operation("approveAgent", "POST", "/trusted-sender/agents", "preferences:write", approve_agent),
    Operation("changeAgent", "PUT", "/trusted-sender/agents/{agent_id}", "preferences:write", change_agent),
]
