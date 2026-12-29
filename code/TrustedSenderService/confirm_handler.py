"""confirm_handler: the endpoint behind the confirm page.

API Gateway (HTTP API) -> lambda_handler. POST {"token": "...", "artifactId": "..."} answers 200 {"ok": true} or 400 {"ok": false}.
A GET never confirms anything.

Environment: DICTIONARY_PATH, REGISTRY_TABLE, EVENTS_TABLE, SYSTEM_ENTITY_ID, ALLOWED_ORIGIN, and HASH_KEY_SECRET
(the ARN of the secret that holds the registry's address-hash key; HASH_KEY holds the key itself in tests).
The writer publishes nothing: the event table's stream and the forwarder do that.
"""
import base64
import json
import os

MAX_BODY = 1024


def _reply(status, origin, ok=None):
    headers = {"Access-Control-Allow-Origin": origin, "Access-Control-Allow-Methods": "POST",
               "Access-Control-Allow-Headers": "content-type", "Cache-Control": "no-store"}
    body = "" if ok is None else json.dumps({"ok": ok})
    return {"statusCode": status, "headers": headers, "body": body}


def hash_key(env, client=None) -> bytes:
    """The key addresses are hashed with in the registry. Every part that reads the registry needs the same one."""
    if env.get("HASH_KEY"):
        return env["HASH_KEY"].encode()
    if client is None:
        import boto3
        client = boto3.client("secretsmanager")
    key = client.get_secret_value(SecretId=env["HASH_KEY_SECRET"])["SecretString"]
    if len(key) < 32:
        raise ValueError("the address-hash key is too short")
    return key.encode()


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
    return _reply(200, origin, True) if verification.confirm(token, artifact) else _reply(400, origin, False)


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
