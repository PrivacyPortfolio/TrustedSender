"""activity_routes.py -- read the logged events about yourself.

    GET /trusted-sender/activity    scope preferences:read    ?limit=, ?before= (the `next` of the page before), ?trusted_sender=

The rules, and what is shown, are in activity.py. An event can take a moment to appear: the index it is found by is updated after it
was logged."""
from __future__ import annotations

import re

import activity
import trusted_sender_service as tss
from api_router import ApiError, Deps, Operation, Request, Response

_QUERY = {"limit", "before", "trusted_sender"}


def get_activity(req: Request, deps: Deps) -> Response:
    if deps.activity is None:
        raise ApiError(503, "activity_unavailable", "this deployment does not show activity")
    if set(req.query) - _QUERY:
        raise ApiError(400, "invalid_request", f"the parameters are: {', '.join(sorted(_QUERY))}")
    limit, before, whose = req.query.get("limit", "50"), req.query.get("before"), req.query.get("trusted_sender")
    if not re.fullmatch(r"[0-9]{1,3}", limit) or not 1 <= int(limit) <= activity.MAX:
        raise ApiError(400, "invalid_request", f"limit must be 1 to {activity.MAX}")
    for name, value, kind in (("before", before, "event-id"), ("trusted_sender", whose, "trusted-sender-id")):
        if value is not None and not re.fullmatch(tss.FORMATS[kind], value):
            raise ApiError(400, "invalid_request", f"{name} must be: {kind}")
    try:
        return Response(200, deps.activity.read(req.principal, req.acted_for or req.principal.entity_id, whose, before, int(limit)))
    except activity.Refused as r:
        raise ApiError(r.status, r.code, r.message) from None


OPERATIONS = [Operation("getActivity", "GET", "/trusted-sender/activity", "preferences:read", get_activity)]
