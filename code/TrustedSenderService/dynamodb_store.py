"""dynamodb_store: the production EventStore for trusted_sender_service, on one DynamoDB table.

Table layout (partition key `pk`, no sort key):
  EVENT#<event_id>   the internal event record, one top-level attribute per field. `kind` = "event".
                     `about` = whose activity it belongs to (trusted_sender_service.about), the key of about-index.
                     `unpublished` = "1" exists only until the event is published (a sparse index key).
  IDEM#<key>         the retry binding actor|idempotency_key -> event_id + fingerprint. `kind` = "idem".
                     `expires_at` (epoch seconds) is the TTL attribute.

record_event is ONE TransactWriteItems: Put IDEM# (attribute_not_exists) and Put EVENT# (attribute_not_exists).
Both happen or neither does, so there is no half-written state. If the IDEM# put fails the key is already bound,
and the bound event is returned without writing anything.

Stream: create_table enables a NEW_IMAGE stream. The forwarder's event source mapping should keep only inserts of
event items, with this filter, so retry bindings and the later `published` update never reach it:
  {"eventName": ["INSERT"], "dynamodb": {"NewImage": {"kind": {"S": ["event"]}}}}

Concurrency: DynamoDB applies a transaction atomically, and when another transaction is already working on the same
item it cancels this one with the reason TransactionConflict. record_event retries that a few times with a short
backoff; if the conflict persists the error is raised, and the caller's own retry then finds the key bound. This
cannot be tested with moto, which does not apply transactions atomically under threads: run race_check.py against a
real table.

Notes:
  * DynamoDB TTL deletes expired items lazily (often within a couple of days), not at the instant of expiry. An
    expired but undeleted binding still counts as bound. Choose idempotency_ttl_seconds longer than any retry window.
  * An item is limited to 400 KB: keep large evidence by reference.
  * Reads that matter use ConsistentRead. The unpublished index is eventually consistent, which only delays a redrive.
  * Numbers come back as int when whole and float otherwise.
"""
from __future__ import annotations

import time
from decimal import Decimal
from typing import Callable

from boto3.dynamodb.types import TypeDeserializer, TypeSerializer
from botocore.exceptions import ClientError

from trusted_sender_service import EventIdCollision, about

_SER, _DES = TypeSerializer(), TypeDeserializer()
DEFAULT_INDEX = "unpublished-index"
ABOUT_INDEX = "about-index"
_INTERNAL = ("pk", "kind", "unpublished", "about")


def create_table(client, table_name: str, index_name: str = DEFAULT_INDEX) -> None:
    """Create the table, the sparse index, the stream and the TTL setting. Also a model for your IaC."""
    client.create_table(
        TableName=table_name,
        BillingMode="PAY_PER_REQUEST",
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"},
                              {"AttributeName": "unpublished", "AttributeType": "S"},
                              {"AttributeName": "recorded_at_ms", "AttributeType": "N"},
                              {"AttributeName": "about", "AttributeType": "S"},
                              {"AttributeName": "event_id", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        GlobalSecondaryIndexes=[{"IndexName": index_name,
                                 "KeySchema": [{"AttributeName": "unpublished", "KeyType": "HASH"},
                                               {"AttributeName": "recorded_at_ms", "KeyType": "RANGE"}],
                                 "Projection": {"ProjectionType": "ALL"}},
                                {"IndexName": ABOUT_INDEX,
                                 "KeySchema": [{"AttributeName": "about", "KeyType": "HASH"},
                                               {"AttributeName": "event_id", "KeyType": "RANGE"}],
                                 "Projection": {"ProjectionType": "ALL"}}],
        StreamSpecification={"StreamEnabled": True, "StreamViewType": "NEW_IMAGE"},
    )
    client.get_waiter("table_exists").wait(TableName=table_name)
    client.update_time_to_live(TableName=table_name,
                               TimeToLiveSpecification={"Enabled": True, "AttributeName": "expires_at"})


def _decimalize(o):
    if isinstance(o, float):
        return Decimal(str(o))
    if isinstance(o, dict):
        return {k: _decimalize(v) for k, v in o.items()}
    if isinstance(o, (list, tuple)):
        return [_decimalize(v) for v in o]
    return o


def _native(o):
    if isinstance(o, Decimal):
        return int(o) if o == o.to_integral_value() else float(o)
    if isinstance(o, dict):
        return {k: _native(v) for k, v in o.items()}
    if isinstance(o, (list, set)):
        return [_native(v) for v in o]
    return o


def _to_item(d: dict) -> dict:
    return {k: _SER.serialize(v) for k, v in _decimalize(d).items()}


def _from_item(item: dict) -> dict:
    return {k: _native(_DES.deserialize(v)) for k, v in item.items()}


def _record(item: dict) -> dict:
    rec = _from_item(item)
    rec["published"] = "unpublished" not in rec
    for k in _INTERNAL:
        rec.pop(k, None)
    return rec


def record_from_image(image: dict) -> dict:
    """An internal record from a stream NewImage (or any typed item), with `published` derived."""
    return _record(image)


class DynamoDBStore:
    """EventStore on DynamoDB. `client` is a boto3 low-level client: boto3.client("dynamodb")."""

    def __init__(self, client, table_name: str, index_name: str = DEFAULT_INDEX,
                 idempotency_ttl_seconds: int = 7 * 24 * 3600, clock: Callable[[], float] | None = None,
                 conflict_retries: int = 3, sleep: Callable[[float], None] = time.sleep):
        self._retries = conflict_retries
        self._sleep = sleep
        self._c = client
        self._t = table_name
        self._index = index_name
        self._ttl = idempotency_ttl_seconds
        self._now = clock or time.time

    def record_event(self, key: str, fingerprint: str, record: dict) -> tuple[str, str, bool]:
        event_id = record["event_id"]
        item = {k: v for k, v in record.items() if k != "published"}
        item.update(pk=f"EVENT#{event_id}", kind="event", unpublished="1", about=about(record))
        binding = {"pk": f"IDEM#{key}", "kind": "idem", "event_id": event_id, "fingerprint": fingerprint,
                   "expires_at": int(self._now()) + self._ttl}
        items = [
            {"Put": {"TableName": self._t, "Item": _to_item(binding),
                     "ConditionExpression": "attribute_not_exists(pk)",
                     "ReturnValuesOnConditionCheckFailure": "ALL_OLD"}},
            {"Put": {"TableName": self._t, "Item": _to_item(item),
                     "ConditionExpression": "attribute_not_exists(pk)"}},
        ]
        for attempt in range(self._retries + 1):
            try:
                self._c.transact_write_items(TransactItems=items)
                return event_id, fingerprint, True
            except ClientError as exc:
                if exc.response.get("Error", {}).get("Code") != "TransactionCanceledException":
                    raise
                reasons = exc.response.get("CancellationReasons", [])
                codes = [r.get("Code") for r in reasons]
                if codes[:1] == ["ConditionalCheckFailed"]:           # the key is already bound
                    old = reasons[0].get("Item") or self._get_raw(f"IDEM#{key}")
                    bound = _from_item(old)
                    return bound["event_id"], bound["fingerprint"], False
                if codes[1:2] == ["ConditionalCheckFailed"]:          # the event-id exists; nothing was written
                    raise EventIdCollision(event_id)
                if "TransactionConflict" in codes and attempt < self._retries:
                    self._sleep(0.025 * 2 ** attempt)                 # another transaction holds the item: back off
                    continue
                raise                                                  # throttling or a persistent conflict: the caller retries
        raise AssertionError("unreachable")

    def bound_event(self, key: str) -> str | None:
        item = self._c.get_item(TableName=self._t, Key={"pk": {"S": f"IDEM#{key}"}}, ConsistentRead=True).get("Item")
        return _from_item(item)["event_id"] if item else None

    def get(self, event_id: str) -> dict | None:
        item = self._c.get_item(TableName=self._t, Key={"pk": {"S": f"EVENT#{event_id}"}},
                                ConsistentRead=True).get("Item")
        return _record(item) if item else None

    def activity(self, party: str, before: str | None, limit: int) -> list[dict]:
        """The newest first, older than `before`. Events logged before the index existed have no `about` and are not found."""
        values = {":p": {"S": party}, **({":b": {"S": before}} if before else {})}
        resp = self._c.query(TableName=self._t, IndexName=ABOUT_INDEX, ScanIndexForward=False, Limit=limit,
                             KeyConditionExpression="about = :p" + (" AND event_id < :b" if before else ""), ExpressionAttributeValues=values)
        return [_record(i) for i in resp.get("Items", [])]

    def mark_published(self, event_id: str) -> None:
        self._c.update_item(TableName=self._t, Key={"pk": {"S": f"EVENT#{event_id}"}},
                            UpdateExpression="REMOVE unpublished",
                            ConditionExpression="attribute_exists(pk)")

    def unpublished(self, limit: int) -> list[dict]:
        resp = self._c.query(TableName=self._t, IndexName=self._index,
                             KeyConditionExpression="unpublished = :u",
                             ExpressionAttributeValues={":u": {"S": "1"}},
                             ScanIndexForward=True, Limit=limit)
        return [_record(i) for i in resp.get("Items", [])]

    def _get_raw(self, pk: str) -> dict:
        item = self._c.get_item(TableName=self._t, Key={"pk": {"S": pk}}, ConsistentRead=True).get("Item")
        if not item:
            raise KeyError(pk)
        return item
