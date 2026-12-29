"""unsubscribe_handler: the endpoints behind the three ways to unsubscribe (unsubscribe.py).

    POST <base>/one-click?token=...    RFC 8058. 200, or 400 for a token that is not one. No limit: mail providers send these for many people.
    GET  <base>/one-click?token=...    A person opened the link in a browser. Changes nothing: goes to the general page, with the token filled in.
    POST <base>/general                The general page's JSON.
    POST <base>/universal              The universal page's JSON: ask for the link.
    POST <base>/universal/confirm      {"token": "...", "artifactId": "..."} from the button behind the link.

The pages get {"ok": true}, {"ok": false} with 400, or 429 when there were too many. The answer never shows whether an address is known.
Not deployed yet: handle() is what a Lambda will call."""
import base64
import json
from urllib.parse import quote

import unsubscribe
from confirm_handler import _reply

MAX_BODY = 20_000


def _json(event):
    raw = event.get("body") or ""
    if event.get("isBase64Encoded"):
        raw = base64.b64decode(raw).decode("utf-8")
    if len(raw) > MAX_BODY:
        raise ValueError("too long")
    payload = json.loads(raw)
    if not isinstance(payload, dict):
        raise ValueError("not an object")
    return payload


def handle(event, leave, origin: str, general_page: str, limits=None, log=lambda line: print(json.dumps(line))):
    http = event.get("requestContext", {}).get("http", {})
    method, path = http.get("method"), (event.get("rawPath") or "").rstrip("/")
    token = (event.get("queryStringParameters") or {}).get("token", "")
    if path.endswith("/one-click"):
        if method == "GET":
            return {"statusCode": 302, "headers": {"Location": f"{general_page}?token={quote(token, safe='')}", "Cache-Control": "no-store",
                                                   "Referrer-Policy": "no-referrer"}, "body": ""}
        if method != "POST":
            return _reply(405, origin, False)
        done = leave.one_click(token)
        if not done:
            log({"level": "warning", "msg": "one_click_with_an_unknown_token"})
        return _reply(200 if done else 400, origin, done)
    route = next((r for r in ("/universal/confirm", "/universal", "/general") if path.endswith(r)), None)
    if route is None:
        return _reply(404, origin, False)
    if method == "OPTIONS":
        return _reply(204, origin)
    if method != "POST":
        return _reply(405, origin, False)
    if limits and not limits.visitor(http.get("sourceIp", "")):
        log({"level": "info", "msg": "unsubscribe_limit_for_one_visitor"})
        return _reply(429, origin, False)
    try:
        payload = _json(event)
        if route == "/universal/confirm":
            done = leave.universal_confirm(payload.get("token", ""), payload.get("artifactId"))
            return _reply(200 if done else 400, origin, done)
        if route == "/universal":
            if limits and not limits.total():                         # it can send an email
                log({"level": "error", "msg": "unsubscribe_limit_for_everyone"})
                return _reply(429, origin, False)
            leave.universal(payload)
        else:
            leave.general(payload)
    except (ValueError, TypeError) as e:                              # Rejected is a ValueError
        log({"level": "info", "msg": "unsubscribe_refused", "why": str(e) if isinstance(e, unsubscribe.Rejected) else "unreadable"})
        return _reply(400, origin, False)
    return _reply(200, origin, True)
