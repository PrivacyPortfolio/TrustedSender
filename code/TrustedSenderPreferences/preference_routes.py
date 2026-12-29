"""preference_routes.py -- read and set the preferences in the dictionary's registration.preferences.

    GET /trusted-sender/preferences                 scope preferences:read     yours, or with ?trusted_sender= what one of them chose
    PUT /trusted-sender/preferences/{preference}    scope preferences:write    {"value": ...}

Whose preferences: those of the Entity that the caller signed in to act for. The rules are in preferences.py. Setting a value that is
already set changes and logs nothing, so a retry is safe and no Idempotency-Key is needed."""
from __future__ import annotations

import re

import preferences
import trusted_sender_service as tss
from api_router import ApiError, Deps, Operation, Request, Response


def _with_preferences(handler):
    def run(req: Request, deps: Deps) -> Response:
        if deps.preferences is None:
            raise ApiError(503, "preferences_unavailable", "this deployment does not keep preferences")
        try:
            return handler(req, deps.preferences, req.acted_for or req.principal.entity_id)
        except preferences.Refused as r:
            raise ApiError(r.status, r.code, r.message) from None
    return run


@_with_preferences
def get_preferences(req, kept, entity) -> Response:
    if set(req.query) - {"trusted_sender"}:
        raise ApiError(400, "invalid_request", "the only parameter is trusted_sender")
    whose = req.query.get("trusted_sender")
    if whose is not None and not re.fullmatch(tss.FORMATS["trusted-sender-id"], whose):
        raise ApiError(400, "invalid_request", "trusted_sender must be a trusted-sender-id")
    return Response(200, {"preferences": kept.read(req.principal, entity, whose)})


@_with_preferences
def put_preference(req, kept, entity) -> Response:
    if req.body is None or set(req.body) != {"value"}:
        raise ApiError(400, "invalid_request", "the body must be an object with exactly: value")
    return Response(200, kept.set(req.principal, entity, req.params["preference"], req.body["value"]))


OPERATIONS = [
    Operation("getPreferences", "GET", "/trusted-sender/preferences", "preferences:read", get_preferences),
    Operation("setPreference", "PUT", "/trusted-sender/preferences/{preference}", "preferences:write", put_preference),
]
