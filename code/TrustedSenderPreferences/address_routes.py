"""address_routes.py -- read the addresses that a TrustedSender registered.

    GET /trusted-sender/addresses    scope preferences:read    yours, or with ?trusted_sender= those of one of them, for the Host's side

The rules are in registered_addresses.py. These are not the allow and block lists, which keep no address that can be read."""
from __future__ import annotations

import re

import registered_addresses
import trusted_sender_service as tss
from api_router import ApiError, Deps, Operation, Request, Response


def get_addresses(req: Request, deps: Deps) -> Response:
    if deps.addresses is None:
        raise ApiError(503, "addresses_unavailable", "this deployment cannot show registered addresses")
    if set(req.query) - {"trusted_sender"}:
        raise ApiError(400, "invalid_request", "the only parameter is trusted_sender")
    whose = req.query.get("trusted_sender")
    if whose is not None and not re.fullmatch(tss.FORMATS["trusted-sender-id"], whose):
        raise ApiError(400, "invalid_request", "trusted_sender must be a trusted-sender-id")
    try:
        return Response(200, deps.addresses.read(req.principal, req.acted_for or req.principal.entity_id, whose))
    except registered_addresses.Refused as r:
        raise ApiError(r.status, r.code, r.message) from None


OPERATIONS = [Operation("getAddresses", "GET", "/trusted-sender/addresses", "preferences:read", get_addresses)]
