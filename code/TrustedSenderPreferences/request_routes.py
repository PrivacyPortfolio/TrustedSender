"""request_routes.py -- ask for something, see what became of it, and answer what you were asked.

    POST /trusted-sender/action                          scope preferences:write   ask for one of the dictionary's actions
    GET  /trusted-sender/requests                        scope preferences:read    your requests, and those waiting on you
    GET  /trusted-sender/requests/{request_id}           scope preferences:read    one request, its parameters and history
    POST /trusted-sender/requests/{request_id}/status    scope preferences:write   accept, refuse, finish or withdraw

The rules are in request_desk.py: who may ask for what, and who may answer. Here a message is checked against
trustedsender-request-response.schema.json and turned into a call. Idempotency-Key is needed to ask, so that a retry does
not ask twice. X-Context-Id, if sent, names the workflow the request belongs to."""
from __future__ import annotations

import datetime
import json
import os
import re

import request_desk
import schema_check
import trusted_sender_service as tss
from api_router import ApiError, Deps, Operation, Request, Response

_HERE = os.path.dirname(os.path.abspath(__file__))
_NAME = "trustedsender-request-response.schema.json"
_PATHS = (os.path.join(_HERE, _NAME), os.path.join(_HERE, "..", "..", "artifacts", "forms", _NAME))   # packaged, or in the repo
with open(next(p for p in _PATHS if os.path.exists(p)), encoding="utf-8") as _f:
    DEFS = json.load(_f)["$defs"]
_KEY = re.compile(r"^[\x21-\x7e]{1,200}$")
_ANSWER_KEYS = {"status", "reason", "validUntil"}
_FILTERS = {"waiting_on": None, "status": DEFS["response"]["properties"]["status"]["enum"], "action": DEFS["action"]["enum"]}
_WAITING = ("owner", "counterparty", "agent", "nobody")


def _with_desk(handler):
    def run(req: Request, deps: Deps) -> Response:
        if deps.desk is None:
            raise ApiError(503, "requests_unavailable", "this deployment does not take requests")
        try:
            return handler(req, deps.desk, deps.desk.caller(req.principal, req.acted_for))
        except request_desk.Refused as r:
            raise ApiError(r.status, r.code, r.message) from None
    return run


def _request_id(req):
    value = req.params.get("request_id", "")
    if not re.fullmatch(tss.FORMATS["event-id"], value):
        raise ApiError(404, "not_found", "no such request")
    return value


@_with_desk
def post_action(req, desk, caller) -> Response:
    if req.body is None:
        raise ApiError(400, "invalid_request", "send a request as a JSON object")
    wrong = schema_check.errors(DEFS["request"], req.body, DEFS)
    if wrong:
        raise ApiError(400, "invalid_request", "; ".join(wrong)[:500])
    key = req.headers.get("idempotency-key", "")
    if not _KEY.match(key):
        raise ApiError(400, "invalid_idempotency_key", "send Idempotency-Key: 1 to 200 printable ASCII characters")
    workflow = req.headers.get("x-context-id")
    if workflow is not None and not re.fullmatch(tss.FORMATS["correlation-id"], workflow):
        raise ApiError(400, "invalid_request", "X-Context-Id must be a UUIDv7")
    view = desk.make(caller, req.body, key, workflow)
    final = view["status"] in ("refused", "done", "withdrawn", "expired") or view.get("outcome") == "applied"
    body = {k: view[k] for k in ("requestId", "action", "status", "outcome", "reason", "events") if k in view}
    return Response(200 if final else 202, body, {"Location": f"/trusted-sender/requests/{view['requestId']}"})


@_with_desk
def list_requests(req, desk, caller) -> Response:
    unknown = set(req.query) - set(_FILTERS)
    if unknown:
        raise ApiError(400, "invalid_request", f"filter by: {', '.join(_FILTERS)}")
    for name, allowed in (("waiting_on", _WAITING), ("status", _FILTERS["status"]), ("action", _FILTERS["action"])):
        if name in req.query and req.query[name] not in allowed:
            raise ApiError(400, "invalid_request", f"{name} must be one of: {', '.join(allowed)}")
    return Response(200, desk.list(caller, **req.query))


@_with_desk
def get_request(req, desk, caller) -> Response:
    return Response(200, desk.get(caller, _request_id(req)))


@_with_desk
def post_status(req, desk, caller) -> Response:
    body, request_id = req.body, _request_id(req)
    if body is None or not {"status"} <= set(body) <= _ANSWER_KEYS or not all(isinstance(v, str) and len(v) <= 1000 for v in body.values()):
        raise ApiError(400, "invalid_request", "the body must be an object with status, and optionally reason and validUntil, as text")
    if body["status"] not in _FILTERS["status"]:
        raise ApiError(400, "invalid_request", f"status must be one of: {', '.join(_FILTERS['status'])}")
    if "validUntil" in body:
        try:
            if datetime.datetime.fromisoformat(body["validUntil"].replace("Z", "+00:00")).tzinfo is None:
                raise ValueError
        except ValueError:
            raise ApiError(400, "invalid_request", "validUntil must be an ISO 8601 time with a zone") from None
    return Response(200, desk.answer(caller, request_id, body["status"], body.get("reason"), body.get("validUntil")))


OPERATIONS = [
    Operation("submitAction", "POST", "/trusted-sender/action", "preferences:write", post_action, while_suspended=True),
    Operation("listRequests", "GET", "/trusted-sender/requests", "preferences:read", list_requests),
    Operation("getRequest", "GET", "/trusted-sender/requests/{request_id}", "preferences:read", get_request),
    Operation("answerRequest", "POST", "/trusted-sender/requests/{request_id}/status", "preferences:write", post_status, while_suspended=True),
]
