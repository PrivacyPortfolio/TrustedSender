"""registration_handler: the endpoint behind the registration page. NOT DEPLOYED.

API Gateway (HTTP API) -> lambda_handler. POST the page's JSON; the answer is 200 {"ok": true} or 400 {"ok": false}. The
submission is stored as pending, and a link to confirm goes to the contact address. Nothing is accepted here.

The answer never says more than that: not whether an address is registered already, and not that a hidden field gave a robot
away. A submission from a page that this Host did not publish is taken all the same, and logged as such.

Environment: DICTIONARY_PATH, REGISTRY_TABLE, EVENTS_TABLE, SYSTEM_ENTITY_ID, ALLOWED_ORIGIN, HASH_KEY (as for confirm_handler),
CONFIRM_URL (the confirm page), KNOWN_ARTIFACTS (the ids of the pages this Host publishes, comma-separated), HOST_VALUES (JSON for
the email template), MANIFESTS_PATH, and for sending SENDER, CAPTURE_BCC, CONFIG_SET and SEND_STORE_TABLE (as for send_one)."""
import base64
import json
import os
import uuid

import registration_intake
from confirm_handler import _reply

MAX_BODY = 20_000


def handle(event, intake, verification, origin, known=frozenset(), log=lambda line: print(json.dumps(line))):
    method = event.get("requestContext", {}).get("http", {}).get("method")
    if method == "OPTIONS":
        return _reply(204, origin)
    if method != "POST":
        return _reply(405, origin, False)
    try:
        raw = event.get("body") or ""
        if event.get("isBase64Encoded"):
            raw = base64.b64decode(raw).decode("utf-8")
        if len(raw) > MAX_BODY:
            raise ValueError("too long")
        payload = json.loads(raw)
        if not isinstance(payload, dict):
            raise ValueError("not an object")
        tsid = intake.submit(payload)
    except (ValueError, TypeError) as e:                 # Rejected is a ValueError
        log({"level": "info", "msg": "registration_refused", "why": str(e) if isinstance(e, registration_intake.Rejected) else "unreadable"})
        return _reply(400, origin, False)
    if tsid is None:
        log({"level": "info", "msg": "registration_from_a_robot"})
        return _reply(200, origin, True)
    if known and payload["artifactId"] not in known:
        log({"level": "warning", "msg": "registration_from_a_page_we_did_not_publish", "artifactId": payload["artifactId"]})
    verification.request(tsid)
    return _reply(200, origin, True)


def ses_send(adapter, service, sender, system_entity, region):
    """send(message) for verification.py: through SES, with the capture copy, logged with the template it was made from."""
    import sent_log
    import transport_adapter as ta

    def send(m):
        request = ta.SendRequest(task_id=str(uuid.uuid4()), message_id=m["message_id"], idempotency_key=f"registration|{m['message_id']}",
                                 sender=sender, to=[m["to"]], subject=m["subject"], text=m["text"], html=m["html"])
        sent_log.send_and_log(adapter, service, request, system_entity=system_entity, region=region, template=m["template"])
    return send


_parts = None


def _build():
    import boto3

    import dynamodb_send_store as dss
    import registry
    import transport_adapter as ta
    import trusted_sender_service as tss
    import verification
    from dynamodb_store import DynamoDBStore

    env = os.environ
    with open(env.get("DICTIONARY_PATH", "dictionary.source.json"), encoding="utf-8") as f:
        dictionary = json.load(f)
    client, region = boto3.client("dynamodb"), boto3.session.Session().region_name
    service = tss.TrustedSenderService(dictionary, DynamoDBStore(client, env["EVENTS_TABLE"]), None)
    intake = registration_intake.Intake(registry.Registry(registry.DynamoItems(client, env["REGISTRY_TABLE"]), env["HASH_KEY"].encode()),
                                        service, env["SYSTEM_ENTITY_ID"])
    adapter = ta.SesAdapter(region, env["CONFIG_SET"], dss.DynamoMappingStore(client, env["SEND_STORE_TABLE"]), capture_bcc=env["CAPTURE_BCC"],
                            is_suppressed=lambda address: False)
    send = ses_send(adapter, service, env["SENDER"], env["SYSTEM_ENTITY_ID"], region)
    checks = verification.Verification(intake, send, url=env["CONFIRM_URL"], host=json.loads(env["HOST_VALUES"]), manifests=env["MANIFESTS_PATH"])
    return intake, checks, frozenset(filter(None, env.get("KNOWN_ARTIFACTS", "").split(",")))


def lambda_handler(event, context):
    global _parts
    _parts = _parts or _build()
    intake, checks, known = _parts
    return handle(event, intake, checks, os.environ["ALLOWED_ORIGIN"], known)
