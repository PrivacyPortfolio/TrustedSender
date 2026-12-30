"""limit_routes.py -- read which limits are in force.

    GET /trusted-sender/limits    scope preferences:read    yours, or with ?trusted_sender= those that one of them gave

A limit is given with POST /trusted-sender/action, LimitProcessing. The rules are in limits.py. Whoever is about to reach a
TrustedSender on a channel that this System does not send on, such as a text, has to look here first."""
from __future__ import annotations

import re

import limits
import trusted_sender_service as tss
from api_router import ApiError, Deps, Operation, Request, Response


def get_limits(req: Request, deps: Deps) -> Response:
    if deps.limits is None:
        raise ApiError(503, "limits_unavailable", "this deployment does not keep limits")
    if set(req.query) - {"trusted_sender"}:
        raise ApiError(400, "invalid_request", "the only parameter is trusted_sender")
    whose = req.query.get("trusted_sender")
    if whose is not None and not re.fullmatch(tss.FORMATS["trusted-sender-id"], whose):
        raise ApiError(400, "invalid_request", "trusted_sender must be a trusted-sender-id")
    try:
        return Response(200, deps.limits.read(req.principal, req.acted_for or req.principal.entity_id, whose))
    except limits.Refused as r:
        raise ApiError(r.status, r.code, r.message) from None


OPERATIONS = [Operation("getLimits", "GET", "/trusted-sender/limits", "preferences:read", get_limits)]
