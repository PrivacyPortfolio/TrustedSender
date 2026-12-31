"""api_router.py -- one Lambda behind API Gateway (HTTP API, payload format 2.0), many operations.

The API will be much bigger than one route, so the rules live here once and an operation is only a table row:

    Operation(operation_id, method, path template, required scope, handler)

For every request the router, in this order:
  1. takes the caller from the authorizer's context (authorizer.principal_from_request). No caller: 401. It never
     trusts anything in the request for identity.
  2. finds the operation: 404 for an unknown path, 405 (with Allow) for a known path and the wrong method
  3. checks the scope the operation declares: 403 insufficient_scope. Scopes say which FAMILY of operations a client
     may call; what it may decide for a given Entity is the role check, made by the operation (held_decisions) or by
     the processor (process_event).
  4. reads the body (JSON object, at most 64 KiB, application/json): 400, 413, 415
  5. calls the handler, and turns what it raises into a response.
Errors use the contract's ErrorResponse: {"status": "error", "code": code, "message": text, "request_id": id}
(the one exception is /oauth/token, which must use RFC 6749's {"error": ...}). Messages never carry a stack trace or an internal id,
and the router never logs a request body (a policy holds addresses).

The handler gets a Request and the shared Deps and returns a Response. To add an operation: write the handler, add one
row to OPERATIONS in the module that owns it, add it to the OpenAPI file. test_router_contract.py fails if the two
disagree on path, method, operationId or scope."""
from __future__ import annotations

import base64
import json
import re
from dataclasses import dataclass, field
from typing import Callable

import trusted_sender_service as tss

MAX_BODY_BYTES = 64 * 1024
WRITE_METHODS = ("POST", "PUT", "PATCH")
_NO_STORE = {"Content-Type": "application/json", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"}


class ApiError(Exception):
    def __init__(self, status: int, code: str, message: str = "", headers: dict | None = None):
        super().__init__(code)
        self.status, self.code, self.message, self.headers = status, code, message, headers or {}


@dataclass
class Request:
    method: str
    path: str
    params: dict
    query: dict
    headers: dict               # lower-case names
    body: dict | None
    principal: tss.Principal
    scopes: set
    request_id: str
    acted_for: str | None = None   # the Entity the client was onboarded for, from the authorizer


@dataclass
class Response:
    status: int
    body: dict | None = None
    headers: dict = field(default_factory=dict)


@dataclass
class Deps:
    service: tss.TrustedSenderService
    specs: object               # policy_adapter.SpecStore
    heads: object               # policy_stores.PolicyHeads
    log: Callable[[dict], None] = lambda line: None
    reclassify: Callable[[str, str], None] | None = None    # (event_id, entity): queue a request; None = not configured
    desk: object | None = None  # request_desk.RequestDesk; None = not configured
    preferences: object | None = None  # preferences.Preferences; None = not configured
    activity: object | None = None     # activity.Activity; None = not configured
    limits: object | None = None       # limits.Limits; None = not configured
    registry: object | None = None     # registry.Registry, with the key that hashes addresses; None = not configured
    owner: str | None = None           # whose installation this is: the only Entity with a mail policy here; None = not configured
    agents: object | None = None       # agents.Agents; None = not configured
    messages: object | None = None     # messages.Messages; None = not configured
    addresses: object | None = None    # registered_addresses.RegisteredAddresses; None = not configured


def only_the_owners(deps: Deps, entity: str) -> None:
    """For what concerns the installation's own mail. A TrustedSender holds every decision for its own Entity, and this is not about it."""
    if deps.owner is None:
        raise ApiError(503, "owner_unavailable", "this deployment does not say whose installation it is")
    if entity != deps.owner:
        raise ApiError(403, "not_your_installation", "this is about the Host's own mail. To control yours, run a TrustedSender System of your own")


@dataclass(frozen=True)
class Operation:
    operation_id: str
    method: str
    template: str               # '/trusted-sender/policy/{kind}'
    scope: str
    handler: Callable[[Request, Deps], Response]
    while_suspended: bool = False           # a TrustedSender whose registration is suspended can read everything, and do what says so here

    def pattern(self):
        return re.compile("^" + re.sub(r"\{([a-z_]+)\}", r"(?P<\1>[^/]+)", self.template) + "/?$")


class Router:
    def __init__(self, operations: list[Operation], deps: Deps, *, base_path: str = ""):
        ids = [o.operation_id for o in operations]
        routes = [(o.method, o.template) for o in operations]
        if len(set(ids)) != len(ids) or len(set(routes)) != len(routes):
            raise ValueError("duplicate operation id or route")
        self._ops = [(o, o.pattern()) for o in operations]
        self._deps, self._base = deps, base_path.rstrip("/")

    @property
    def operations(self) -> list[Operation]:
        return [o for o, _ in self._ops]

    def handle(self, event: dict, context=None) -> dict:
        rid = (event.get("requestContext") or {}).get("requestId", "")
        op_id, principal_id = None, None
        try:
            principal, scopes = self._caller(event)
            principal_id = principal.entity_id
            method, path = self._method_and_path(event)
            op, params = self._match(method, path)
            op_id = op.operation_id
            if op.scope not in scopes:
                raise ApiError(403, "insufficient_scope", "this client was not granted the scope this operation needs",
                               {"WWW-Authenticate": f'Bearer error="insufficient_scope", scope="{op.scope}"'})
            if event["requestContext"]["authorizer"]["lambda"].get("standing") == "suspended" and op.method != "GET" and not op.while_suspended:
                raise ApiError(403, "registration_suspended", "while your registration is suspended you can read, and ask the Host")
            req = Request(method, path, params, self._query(event), self._headers(event),
                          self._body(event, method), principal, scopes, rid,
                          event["requestContext"]["authorizer"]["lambda"].get("acted_for"))
            response = op.handler(req, self._deps)
        except ApiError as err:
            response = self._error(err.status, err.code, err.message, rid, err.headers)
        except tss.EventValidationError as err:
            response = self._error(400, "invalid_request", str(err)[:500], rid)
        except tss.NotAuthorized:
            response = self._error(403, "forbidden", "no role held for this Entity allows this", rid)
        except tss.IdempotencyConflict:
            response = self._error(409, "idempotency_conflict", "this Idempotency-Key was already used for a different request", rid)
        except Exception as exc:  # never leak internals
            self._deps.log({"level": "error", "msg": "unhandled", "request_id": rid, "operation": op_id, "error": type(exc).__name__})
            response = self._error(500, "server_error", "something went wrong", rid)
        self._deps.log({"level": "info", "msg": "request", "request_id": rid, "operation": op_id,
                        "principal": principal_id, "status": response.status})
        return self._wire(response)

    # ------------------------------------------------------------------ request parsing
    @staticmethod
    def _caller(event):
        try:
            ctx = event["requestContext"]["authorizer"]["lambda"]
            return tss.Principal(ctx["entity_id"], ctx["actor_type"]), set(str(ctx.get("scopes", "")).split())
        except (KeyError, TypeError):
            raise ApiError(401, "unauthorized", "authentication is required", {"WWW-Authenticate": "Bearer"})

    def _method_and_path(self, event):
        http = (event.get("requestContext") or {}).get("http") or {}
        method = str(http.get("method") or event.get("httpMethod") or "").upper()
        path = str(event.get("rawPath") or http.get("path") or "")
        if self._base and path.startswith(self._base):
            path = path[len(self._base):] or "/"
        return method, path

    def _match(self, method, path):
        allowed = []
        for op, pattern in self._ops:
            m = pattern.match(path)
            if not m:
                continue
            if op.method == method:
                return op, m.groupdict()
            allowed.append(op.method)
        if allowed:
            raise ApiError(405, "method_not_allowed", "", {"Allow": ", ".join(sorted(set(allowed)))})
        raise ApiError(404, "not_found", "no such operation")

    @staticmethod
    def _headers(event):
        return {str(k).lower(): str(v) for k, v in (event.get("headers") or {}).items()}

    @staticmethod
    def _query(event):
        return {str(k): str(v) for k, v in (event.get("queryStringParameters") or {}).items()}

    def _body(self, event, method):
        raw = event.get("body")
        if method not in WRITE_METHODS:
            return None
        if raw in (None, ""):
            return None
        if event.get("isBase64Encoded"):
            try:
                raw = base64.b64decode(raw, validate=True).decode("utf-8")
            except Exception:
                raise ApiError(400, "invalid_body", "the body is not valid base64 text")
        if len(raw.encode("utf-8")) > MAX_BODY_BYTES:
            raise ApiError(413, "body_too_large", f"the body may be at most {MAX_BODY_BYTES} bytes")
        if self._headers(event).get("content-type", "").split(";")[0].strip().lower() != "application/json":
            raise ApiError(415, "unsupported_media_type", "send Content-Type: application/json")
        try:
            body = json.loads(raw)
        except ValueError:
            raise ApiError(400, "invalid_json", "the body is not valid JSON")
        if not isinstance(body, dict):
            raise ApiError(400, "invalid_body", "the body must be a JSON object")
        return body

    # ------------------------------------------------------------------ responses
    @staticmethod
    def _error(status, code, message, rid, headers=None) -> Response:
        body = {"status": "error", "code": code, **({"message": message} if message else {}),
                **({"request_id": rid} if rid else {})}
        return Response(status, body, headers or {})

    @staticmethod
    def _wire(response: Response) -> dict:
        return {"statusCode": response.status, "headers": {**_NO_STORE, **response.headers},
                "body": json.dumps(response.body, separators=(",", ":")) if response.body is not None else ""}
