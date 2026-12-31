"""registration_handler: the endpoint behind the registration page.

API Gateway (HTTP API) -> lambda_handler. POST the page's JSON; the answer is 200 {"ok": true} or 400 {"ok": false}, and
429 when there were too many. The submission is stored as pending, and a link to confirm goes to the contact address. Nothing is accepted here.

POST {"email": ...} to .../sign-in-link asks for a link to set up a sign-in again: handle_link.

The answer never says more than that: not whether an address is registered already, and not that a hidden field gave a robot
away. A submission from a page that this Host did not publish is taken all the same, and logged as such.

Two limits, because anyone can type anyone's address into the form: so many posts an hour from one visitor, and so many emails a
day in all. A visitor is counted by a keyed hash of the network address, which is deleted a day later; the address is not kept.

Environment: DICTIONARY_PATH, REGISTRY_TABLE, EVENTS_TABLE, SYSTEM_ENTITY_ID, ALLOWED_ORIGIN, HASH_KEY_SECRET (as for confirm_handler),
LIMITS_TABLE, VISITOR_HOURLY, TOTAL_DAILY,
CONFIRM_URL (the confirm page), SIGN_IN_URL (a screen that takes a ticket; empty where nobody signs in), KNOWN_ARTIFACTS (the ids of the pages this Host publishes, comma-separated), HOST_VALUES (JSON for
the email template), MANIFESTS_PATH, and for sending SENDER, CAPTURE_BCC, CONFIG_SET and SEND_STORE_TABLE (as for send_one)."""
import base64
import hashlib
import hmac
import ipaddress
import json
import os
import time
import uuid

import registration_intake
from confirm_handler import _reply, hash_key

MAX_BODY = 20_000


class Limits:
    """Counters in a table whose items expire. more(...) counts one and says whether it is still within the limit."""

    def __init__(self, client, table: str, key: bytes, visitor_hourly: int, total_daily: int, clock=time.time):
        self._db, self._table, self._key, self._clock = client, table, key, clock
        self._hourly, self._daily = visitor_hourly, total_daily

    def _count(self, name: str, seconds: int) -> int:
        now = int(self._clock())
        r = self._db.update_item(TableName=self._table, Key={"pk": {"S": f"{name}#{now // seconds}"}},
                                 UpdateExpression="ADD n :one SET expires_at = :end", ReturnValues="UPDATED_NEW",
                                 ExpressionAttributeValues={":one": {"N": "1"}, ":end": {"N": str(now + 2 * seconds if seconds > 3600 else now + 86_400)}})
        return int(r["Attributes"]["n"]["N"])

    def visitor(self, address: str) -> bool:
        try:
            ip = ipaddress.ip_address(address)
            place = str(ipaddress.ip_network(f"{ip}/64", strict=False)) if ip.version == 6 else str(ip)     # one home has a whole /64
        except ValueError:
            place = "unknown"
        mark = hmac.new(self._key, b"visitor\0" + place.encode(), hashlib.sha256).hexdigest()
        return self._count("visitor#" + mark, 3600) <= self._hourly

    def total(self) -> bool:
        return self._count("all", 86_400) <= self._daily


def handle(event, intake, verification, origin, known=frozenset(), log=lambda line: print(json.dumps(line)), limits=None):
    method = event.get("requestContext", {}).get("http", {}).get("method")
    if method == "OPTIONS":
        return _reply(204, origin)
    if method != "POST":
        return _reply(405, origin, False)
    if limits and not limits.visitor(event.get("requestContext", {}).get("http", {}).get("sourceIp", "")):
        log({"level": "info", "msg": "registration_limit_for_one_visitor"})
        return _reply(429, origin, False)
    try:
        raw = event.get("body") or ""
        if event.get("isBase64Encoded"):
            raw = base64.b64decode(raw).decode("utf-8")
        if len(raw) > MAX_BODY:
            raise ValueError("too long")
        payload = json.loads(raw)
        if not isinstance(payload, dict):
            raise ValueError("not an object")
        if not payload.get("website"):
            registration_intake.validate(payload)
            if limits and not limits.total():            # only what would be mailed counts here
                log({"level": "error", "msg": "registration_limit_for_everyone"})
                return _reply(429, origin, False)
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


def handle_link(event, links, origin, log=lambda line: print(json.dumps(line)), limits=None):
    """POST {"email": ...}: a link to set up a sign-in again (sign_in_link.py). links: None where nobody signs in. The answer never says
    whether the address is known."""
    http = event.get("requestContext", {}).get("http", {})
    if http.get("method") == "OPTIONS":
        return _reply(204, origin)
    if http.get("method") != "POST":
        return _reply(405, origin, False)
    if links is None:
        return _reply(503, origin, False)
    if limits and not limits.visitor(http.get("sourceIp", "")):
        log({"level": "info", "msg": "registration_limit_for_one_visitor"})
        return _reply(429, origin, False)
    try:
        raw = event.get("body") or ""
        raw = base64.b64decode(raw).decode("utf-8") if event.get("isBase64Encoded") else raw
        address = json.loads(raw)["email"] if len(raw) <= MAX_BODY else None
        if not isinstance(address, str):
            raise ValueError
    except (ValueError, TypeError, KeyError):
        return _reply(400, origin, False)
    if links.due(address):
        if limits and not limits.total():                # the answer stays the same: only a known address gets this far
            log({"level": "error", "msg": "registration_limit_for_everyone"})
        else:
            links.request(address)
    return _reply(200, origin, True)


def ses_send(adapter, service, sender, system_entity, region, check, program=False):
    """send(message) for verification.py: through SES, with the capture copy, logged with the template it was made from. check: a stops.Stops.
    Raises stops.Withheld if the address is closed. program: nobody asked for this one, so a stop counts, and whether they are registered."""
    import sent_log
    import stops
    import transport_adapter as ta

    def send(m):
        request = ta.SendRequest(task_id=str(uuid.uuid4()), message_id=m["message_id"], idempotency_key=f"registration|{m['message_id']}",
                                 sender=sender, to=[m["to"]], subject=m["subject"], text=m["text"], html=m["html"])
        request = check.allowed(request, asked=not program, program=program, template=m["template"], filled=m.get("filled"), channel=adapter.channel, vendor=adapter.vendor)
        if request is None:
            raise stops.Withheld()
        sent, _ = sent_log.send_and_log(adapter, service, request, system_entity=system_entity, region=region, template=m["template"])
        return sent_log.rfc_message_id(sent.external_ref, region)
    return send


_parts = None


def _build():
    import boto3

    import dynamodb_send_store as dss
    import message_state
    import registered_addresses
    import registry
    import sign_in_link
    import stops
    import transport_adapter as ta
    import trusted_sender_service as tss
    import verification
    from dynamodb_store import DynamoDBStore

    env = os.environ
    with open(env.get("DICTIONARY_PATH", "dictionary.source.json"), encoding="utf-8") as f:
        dictionary = json.load(f)
    key = hash_key(env)
    client, region = boto3.client("dynamodb"), boto3.session.Session().region_name
    service = tss.TrustedSenderService(dictionary, DynamoDBStore(client, env["EVENTS_TABLE"]), None)
    intake = registration_intake.Intake(registry.Registry(registry.DynamoItems(client, env["REGISTRY_TABLE"]), key,
                                                          seal=registered_addresses.KmsSeal(boto3.client("kms"), env["ADDRESS_COPY_KEY"])),
                                        service, env["SYSTEM_ENTITY_ID"])
    adapter = ta.SesAdapter(region, env["CONFIG_SET"], dss.DynamoMappingStore(client, env["SEND_STORE_TABLE"]), capture_bcc=env["CAPTURE_BCC"])
    # the closed addresses are kept where the API and the classify step keep them
    states = message_state.MessageStates(registry.DynamoItems(client, env["REQUESTS_TABLE"]))
    check = stops.Stops(intake.registry, service, env["SYSTEM_ENTITY_ID"], states=states)
    send = ses_send(adapter, service, env["SENDER"], env["SYSTEM_ENTITY_ID"], region, check)
    checks = verification.Verification(intake, send, url=env["CONFIRM_URL"], host=json.loads(env["HOST_VALUES"]), manifests=env["MANIFESTS_PATH"])
    limits = Limits(client, env["LIMITS_TABLE"], key, int(env["VISITOR_HOURLY"]), int(env["TOTAL_DAILY"]))
    links = sign_in_link.SignInLink(intake.registry, send, env["SIGN_IN_URL"], host=json.loads(env["HOST_VALUES"]), manifests=env["MANIFESTS_PATH"]) if env.get("SIGN_IN_URL") else None
    return intake, checks, frozenset(filter(None, env.get("KNOWN_ARTIFACTS", "").split(","))), limits, links


def lambda_handler(event, context):
    global _parts
    _parts = _parts or _build()
    intake, checks, known, limits, links = _parts
    if (event.get("rawPath") or "").endswith("/sign-in-link"):
        return handle_link(event, links, os.environ["ALLOWED_ORIGIN"], limits=limits)
    return handle(event, intake, checks, os.environ["ALLOWED_ORIGIN"], known, limits=limits)
