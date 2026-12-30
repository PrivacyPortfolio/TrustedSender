"""applier_app.py -- Lambda entry for the mail-policy applier: wires policy_adapter.PolicyApplier to DynamoDB, S3 and the
SES Mail Manager adapter, and is what the events table's stream calls for each MailPolicyChanged.

    PUT /trusted-sender/policy/{kind}  ->  MailPolicyChanged in the events table (202, decided, not applied)
    events table stream (filtered)     ->  handler()
    handler()                          ->  read the spec from S3 by hash, check it, change Mail Manager,
                                           log MailPolicyApplied as the system, remember what was applied

Environment (every name is checked at start; a missing one is reported by name):
  EVENTS_TABLE, STATE_TABLE   the tables the API uses (STATE_TABLE holds what the gateway last applied)
  POLICY_BUCKET               where the API stored policy specs; POLICY_KMS_KEY_ARN optional, as for the API
  SYSTEM_ENTITY_ID            the 'ent_...' id every system event is logged under; the same one sns_intake.py uses
  OWNER_ENTITY_ID             whose gateway this is: nobody else's policy is applied
  GATE_TRAFFIC_POLICY_ID, GATE_RULE_SET_ID, GATE_ROLE_ARN, GATE_KMS_ARN   from `gate_mailmanager.py up` (.gate_state.json)
  MAIL_BUCKET                 the mail bucket the rules write to (not POLICY_BUCKET)
  NOTIFICATION_TOPIC_ARN      the SNS topic the rules publish to
  INBOUND_PREFIX, BLOCK_LIST_NAME, BOUNCE_SENDER   optional; see mailmanager_policy_adapter.AwsConfig

Not run against AWS yet.
"""
from __future__ import annotations

import json
import logging
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "..", "..", "code", "TrustedSenderService"))   # a no-op in the Lambda package
import mailmanager_policy_adapter as mm  # noqa: E402
import policy_adapter as pa  # noqa: E402
import trusted_sender_service as tss  # noqa: E402
from dynamodb_store import DynamoDBStore  # noqa: E402
from policy_stores import DynamoAppliedStore, S3SpecStore  # noqa: E402
from representation_store import DynamoRepresentations  # noqa: E402

_log = logging.getLogger("applier")
_log.setLevel(logging.INFO)          # the Lambda runtime leaves the root logger at WARNING, which would hide every info line
_cached: tuple | None = None

REQUIRED = {"traffic_policy_id": "GATE_TRAFFIC_POLICY_ID", "rule_set_id": "GATE_RULE_SET_ID", "role_arn": "GATE_ROLE_ARN",
            "kms_arn": "GATE_KMS_ARN", "bucket": "MAIL_BUCKET", "topic_arn": "NOTIFICATION_TOPIC_ARN"}
OPTIONAL = {"inbound_prefix": "INBOUND_PREFIX", "block_list_name": "BLOCK_LIST_NAME", "bounce_sender": "BOUNCE_SENDER"}


def _emit(line: dict) -> None:
    _log.info(json.dumps(line, separators=(",", ":"), sort_keys=True))


def config_from_env(env=None) -> mm.AwsConfig:
    """The adapter's settings. A blank optional value counts as unset, because a template parameter cannot be absent."""
    env = os.environ if env is None else env
    missing = [name for name in REQUIRED.values() if not env.get(name)]
    if missing:
        raise RuntimeError("missing environment: " + ", ".join(missing))
    values = {field: env[name] for field, name in REQUIRED.items()}
    values.update({field: env[name] for field, name in OPTIONAL.items() if env.get(name)})
    return mm.AwsConfig(**values)


def build_applier(*, ddb, s3, mailmanager, events_table: str, state_table: str, policy_bucket: str, dictionary: dict,
                  config: mm.AwsConfig, system_entity_id: str, owner: str, policy_kms_key_id: str | None = None, clock=None,
                  log=_emit) -> tuple[pa.PolicyApplier, DynamoDBStore]:
    """From explicit clients, as the tests and an IaC test do. Returns the applier and the event store it reads from."""
    events = DynamoDBStore(ddb, events_table)
    service = tss.TrustedSenderService(dictionary, events, None, DynamoRepresentations(ddb, state_table), clock=clock)
    applier = pa.PolicyApplier(service, mm.AwsMailManagerAdapter(mailmanager, config),
                               S3SpecStore(s3, policy_bucket, policy_kms_key_id), DynamoAppliedStore(ddb, state_table),
                               system_entity_id, owner, log=log)
    return applier, events


def from_env() -> tuple[pa.PolicyApplier, DynamoDBStore]:  # pragma: no cover - needs AWS
    import boto3
    env = os.environ
    path = env.get("DICTIONARY_PATH") or os.path.join(HERE, "dictionary.source.json")
    with open(path, encoding="utf-8") as f:
        dictionary = json.load(f)
    return build_applier(ddb=boto3.client("dynamodb"), s3=boto3.client("s3"), mailmanager=boto3.client("mailmanager"),
                         events_table=env["EVENTS_TABLE"], state_table=env["STATE_TABLE"], policy_bucket=env["POLICY_BUCKET"],
                         dictionary=dictionary, config=config_from_env(env), system_entity_id=env["SYSTEM_ENTITY_ID"], owner=env["OWNER_ENTITY_ID"],
                         policy_kms_key_id=env.get("POLICY_KMS_KEY_ARN") or None)


def handler(event, context=None, *, applier: pa.PolicyApplier | None = None, store=None) -> dict:
    """Stream entry. Returns {'batchItemFailures': [...]} for the stream mapping's partial-batch reporting."""
    global _cached
    if applier is None or store is None:
        if _cached is None:
            _cached = from_env()
        applier, store = _cached
    return applier.handle_stream(event, store)
