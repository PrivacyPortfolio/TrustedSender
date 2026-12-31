#!/usr/bin/env python3
"""classify_chain.py -- the intake Lambda that also classifies. (BACKLOG 19)

    (Lambda)  handler  <- the SQS queue that the gate's SNS topic feeds

For each notification: log EmailReceived (sns_intake), then classify the message it points to (classify_step), reading
the owner's lists from their current `addresses` policy (policy_lists) and keeping the rules under their hash
(rules_archive). Either step failing leaves the notification in the queue; after the queue's maximum receives it moves
to the dead-letter queue. Both steps are safe to repeat.

The same queue also takes requests to classify a message again, which POST /trusted-sender/classify/{event_id} puts there
(classify_routes.request_message): {"type":"reclassify","emailReceivedEventId":...,"actedFor":...}. A request is refused,
and so ends in the dead-letter queue, unless actedFor is this deployment's owner and the fields are exactly those.

Environment: TABLE_NAME (events), SYSTEM_ENTITY_ID, OWNER_ENTITY_ID (whose policy decides), RAW_BUCKET, RAW_PREFIX,
STATE_TABLE and POLICY_BUCKET (and POLICY_KMS_KEY_ARN) as the Preferences API uses them, REGISTRY_TABLE, REQUESTS_TABLE (the API's, where decisions are noted), HASH_KEY,
OWN_DOMAINS (comma separated), RULES_BUCKET, RULES_PREFIX (default rules/), DICTIONARY_PATH.
The list of stop words is read from POLICY_BUCKET (stop_words.py put). While there is none, no message is for agents.
HASH_KEY follows confirm_handler: load it from Secrets Manager or KMS before real use.
"""
from __future__ import annotations

import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import json  # noqa: E402
import re  # noqa: E402

import classify_step as cs  # noqa: E402
import policy_lists as pl  # noqa: E402
import rules_archive as ra  # noqa: E402
import sns_intake as si  # noqa: E402
import stop_words as sw  # noqa: E402
import trusted_sender_service as tss  # noqa: E402

_chain = None


def reclassify_request(body):
    """(event_id, entity) if the queue message asks to classify again, None if it is anything else (an SNS notice),
    ValueError if it claims to be a request and is not well formed."""
    try:
        data = json.loads(body) if isinstance(body, str) else body
    except ValueError:
        return None
    if not isinstance(data, dict) or data.get("type") != "reclassify":
        return None
    if set(data) != {"type", "emailReceivedEventId", "actedFor"}:
        raise ValueError("a request to classify again has exactly: type, emailReceivedEventId, actedFor")
    event_id, entity = data["emailReceivedEventId"], data["actedFor"]
    if not (isinstance(event_id, str) and re.fullmatch(tss.FORMATS["event-id"], event_id)
            and isinstance(entity, str) and re.fullmatch(tss.FORMATS["entity-id"], entity)):
        raise ValueError("a request to classify again names an event id and an entity id")
    return event_id, entity


class ChainIntake(si.Intake):
    """Intake that also takes requests to classify a message again."""

    def reclassify_with(self, process, owner_entity_id: str):
        self._reclassify, self._owner = process, owner_entity_id
        return self

    def process_body(self, body):
        request = reclassify_request(body)
        if request is None:
            return super().process_body(body)
        event_id, entity = request
        if entity != self._owner:
            raise ValueError("a request to classify again names an entity this deployment does not serve")
        return self._reclassify(event_id)


def build(service, store, s3, registry, heads, specs, env: dict, *, log=None, dnsfunc=None, states=None, stop_words=lambda: None) -> si.Intake:
    """The wiring, apart from AWS clients, so a test can supply fakes."""
    own = [d.strip() for d in env["OWN_DOMAINS"].split(",") if d.strip()]
    step = cs.ClassifyStep(
        service, store, s3, registry, pl.PolicyLists(heads, specs, env["OWNER_ENTITY_ID"], registry.list_value, log=log), own,
        env["SYSTEM_ENTITY_ID"], ra.S3RulesArchive(s3, env["RULES_BUCKET"], env.get("RULES_PREFIX", "rules/")),
        log=log, dnsfunc=dnsfunc, states=states, stop_words=stop_words)
    return ChainIntake(service, s3, env["RAW_BUCKET"], env.get("RAW_PREFIX", "raw/inbound/"), env["SYSTEM_ENTITY_ID"],
                       log=log, then=step.process).reclassify_with(step.process, env["OWNER_ENTITY_ID"])


def build_from_env() -> si.Intake:
    import boto3

    import dynamodb_store as ds
    import message_state
    import policy_stores as ps
    import registry
    import trusted_sender_service as tss
    ddb, s3 = boto3.client("dynamodb"), boto3.client("s3")
    store = ds.DynamoDBStore(ddb, os.environ["TABLE_NAME"])
    service = tss.TrustedSenderService(si._dictionary(), store, None)
    reg = registry.Registry(registry.DynamoItems(ddb, os.environ["REGISTRY_TABLE"]), os.environ["HASH_KEY"].encode())
    heads = ps.DynamoPolicyHeads(ddb, os.environ["STATE_TABLE"])
    specs = ps.S3SpecStore(s3, os.environ["POLICY_BUCKET"], os.environ.get("POLICY_KMS_KEY_ARN"))
    states = message_state.MessageStates(registry.DynamoItems(ddb, os.environ["REQUESTS_TABLE"]))     # the table the API keeps requests in
    return build(service, store, s3, reg, heads, specs, dict(os.environ), states=states, stop_words=sw.S3StopWords(s3, os.environ["POLICY_BUCKET"]))


def handler(event, context=None):
    global _chain
    if _chain is None:
        _chain = build_from_env()
    return _chain.handler(event)
