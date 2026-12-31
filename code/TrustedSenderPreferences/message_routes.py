"""message_routes.py -- what became of the messages sent from a TrustedSender's address.

    GET /trusted-sender/messages               scope preferences:read    yours, newest first; or with ?trusted_sender= for the Host's side
    GET /trusted-sender/messages/{event_id}    scope preferences:read    one of them
    GET /trusted-sender/messages/{event_id}/copy    the same             its words, while it is held, for a person

To say "that was us" is POST /trusted-sender/action, ReleaseMessage; "that was not us" is FileComplaint about phishing in the message.

The rules are in messages.py."""
from __future__ import annotations

import re

import messages
import trusted_sender_service as tss
from api_router import ApiError, Deps, Operation, Request, Response


def _asked(req: Request, deps: Deps, allowed: set):
    if deps.messages is None:
        raise ApiError(503, "messages_unavailable", "this deployment does not list messages")
    if set(req.query) - allowed:
        raise ApiError(400, "invalid_request", f"the only parameters are {', '.join(sorted(allowed))}")
    whose = req.query.get("trusted_sender")
    if whose is not None and not re.fullmatch(tss.FORMATS["trusted-sender-id"], whose):
        raise ApiError(400, "invalid_request", "trusted_sender must be a trusted-sender-id")
    return req.principal, req.acted_for or req.principal.entity_id, whose


def list_messages(req: Request, deps: Deps) -> Response:
    principal, entity, whose = _asked(req, deps, {"trusted_sender", "before", "limit"})
    before, limit = req.query.get("before"), req.query.get("limit", "50")
    if before is not None and not re.fullmatch(tss.FORMATS["event-id"], before):
        raise ApiError(400, "invalid_request", "before must be the next of the page before")
    if not re.fullmatch(r"[1-9][0-9]{0,2}", limit) or int(limit) > messages.MAX:
        raise ApiError(400, "invalid_request", f"limit must be 1 to {messages.MAX}")
    try:
        return Response(200, deps.messages.read(principal, entity, whose, before, int(limit)))
    except messages.Refused as r:
        raise ApiError(r.status, r.code, r.message) from None


def _one(read):
    def run(req: Request, deps: Deps) -> Response:
        return _about_one(req, deps, read)
    return run


def _about_one(req: Request, deps: Deps, read: str) -> Response:
    principal, entity, whose = _asked(req, deps, {"trusted_sender"})
    if not re.fullmatch(tss.FORMATS["event-id"], req.params["event_id"]):
        raise ApiError(404, "unknown_message", "the path must end with a messageEventId")
    try:
        return Response(200, getattr(deps.messages, read)(principal, entity, req.params["event_id"], whose))
    except messages.Refused as r:
        raise ApiError(r.status, r.code, r.message) from None


OPERATIONS = [Operation("listMessages", "GET", "/trusted-sender/messages", "preferences:read", list_messages),
              Operation("getMessage", "GET", "/trusted-sender/messages/{event_id}", "preferences:read", _one("one")),
              Operation("getMessageCopy", "GET", "/trusted-sender/messages/{event_id}/copy", "preferences:read", _one("copy"))]
