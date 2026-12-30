"""limit_form_handler: the endpoints behind the page that limits the use of sensitive information (limit_form.py).

    POST <base>/limit            The page's JSON: give a limit, or ask for the link that takes one back.
    POST <base>/limit/confirm    {"token": "...", "artifactId": "..."} from the button behind the link.

The pages get {"ok": true}, {"ok": false} with 400, or 429 when there were too many. The answer never shows whether an address is known.
Not deployed yet: handle() is what a Lambda will call."""
import json

from confirm_handler import _reply
from unsubscribe import Rejected
from unsubscribe_handler import _json


def handle(event, form, origin: str, limits=None, log=lambda line: print(json.dumps(line))):
    """form: a limit_form.LimitForm. limits: a registration_handler.Limits, which counts visitors and emails."""
    http = event.get("requestContext", {}).get("http", {})
    method, path = http.get("method"), (event.get("rawPath") or "").rstrip("/")
    if not path.endswith(("/limit", "/limit/confirm")):
        return _reply(404, origin, False)
    if method == "OPTIONS":
        return _reply(204, origin)
    if method != "POST":
        return _reply(405, origin, False)
    if limits and not limits.visitor(http.get("sourceIp", "")):
        log({"level": "info", "msg": "limit_form_limit_for_one_visitor"})
        return _reply(429, origin, False)
    try:
        payload = _json(event)
        if path.endswith("/confirm"):
            done = form.confirm(payload.get("token", ""), payload.get("artifactId"))
            return _reply(200 if done else 400, origin, done)
        if payload.get("choice") == "withdraw" and limits and not limits.total():      # it can send an email. Giving a limit is never turned away for this
            log({"level": "error", "msg": "limit_form_limit_for_everyone"})
            return _reply(429, origin, False)
        form.submit(payload)
    except (ValueError, TypeError) as e:                              # Rejected is a ValueError
        log({"level": "info", "msg": "limit_form_refused", "why": str(e) if isinstance(e, Rejected) else "unreadable"})
        return _reply(400, origin, False)
    return _reply(200, origin, True)
