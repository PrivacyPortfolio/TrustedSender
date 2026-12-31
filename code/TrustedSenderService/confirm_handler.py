"""confirm_handler: the endpoint behind the confirm page.

API Gateway (HTTP API) -> lambda_handler. POST {"token": "...", "artifactId": "..."} answers 200 {"ok": true, "signIn": a ticket}
or 400 {"ok": false}. The ticket lets the page set up a passkey (sign_in.py). Without one the registration is accepted all the same.
A GET never confirms anything.

Environment: DICTIONARY_PATH, REGISTRY_TABLE, EVENTS_TABLE, SYSTEM_ENTITY_ID, ALLOWED_ORIGIN, and HASH_KEY_SECRET
(the ARN of the secret that holds the registry's address-hash key; HASH_KEY holds the key itself in tests).
The writer publishes nothing: the event table's stream and the forwarder do that.
"""
import base64
import json
import os

from registry import hash_key

MAX_BODY = 1024


def _reply(status, origin, ok=None, **more):
    headers = {"Access-Control-Allow-Origin": origin, "Access-Control-Allow-Methods": "POST",
               "Access-Control-Allow-Headers": "content-type", "Cache-Control": "no-store"}
    body = "" if ok is None else json.dumps({"ok": ok, **more})
    return {"statusCode": status, "headers": headers, "body": body}


def handle(event, verification, origin):
    method = event.get("requestContext", {}).get("http", {}).get("method")
    if method == "OPTIONS":
        return _reply(204, origin)
    if method != "POST":
        return _reply(405, origin, False)
    try:
        raw = event.get("body") or ""
        if event.get("isBase64Encoded"):
            raw = base64.b64decode(raw).decode("utf-8")
        payload = json.loads(raw) if len(raw) <= MAX_BODY else {}
        token, artifact = payload["token"], payload.get("artifactId")
    except (ValueError, KeyError, TypeError, AttributeError):
        token = None
    if not isinstance(token, str):
        return _reply(400, origin, False)
    whose = verification.confirm(token, artifact)
    if not whose:
        return _reply(400, origin, False)
    try:
        return _reply(200, origin, True, signIn=verification.ticket(whose))
    except Exception:                                                  # it is accepted. Failing now would tell them that it is not
        return _reply(200, origin, True)


_verification = None


def _build():
    import boto3

    import registration_intake
    import registry
    import trusted_sender_service as tss
    import verification
    from dynamodb_store import DynamoDBStore

    with open(os.environ.get("DICTIONARY_PATH", "dictionary.source.json"), encoding="utf-8") as f:
        dictionary = json.load(f)
    client = boto3.client("dynamodb")
    items = registry.DynamoItems(client, os.environ["REGISTRY_TABLE"])
    service = tss.TrustedSenderService(dictionary, DynamoDBStore(client, os.environ["EVENTS_TABLE"]), None)
    intake = registration_intake.Intake(registry.Registry(items, hash_key(os.environ)), service,
                                        os.environ["SYSTEM_ENTITY_ID"])

    def no_send(*_):
        raise RuntimeError("this function only confirms; it sends nothing")

    return verification.Verification(intake, no_send)


def lambda_handler(event, context):
    global _verification
    _verification = _verification or _build()
    return handle(event, _verification, os.environ["ALLOWED_ORIGIN"])
