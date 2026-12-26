"""dynamodb_send_store.py -- the send store (transport_adapter.MappingStore) on DynamoDB.

Two kinds of item share one table, both with an expires_at in epoch seconds that DynamoDB's TTL removes:
  KEY#<idempotency key>  task_id, message_id, and external_ref once the vendor has accepted the send
  REF#<vendor id>        task_id, message_id, the idempotency key: how a bounce finds its send

An item past its expires_at counts as gone even before DynamoDB removes it (that can take up to two days), so a key
is reused after exactly RetentionDays. The table layout is send-store-template.yaml.
"""
from __future__ import annotations

import time
from typing import Callable, Optional

from botocore.exceptions import ClientError

import transport_adapter as ta

DEFAULT_DAYS = 90


class DynamoMappingStore:
    def __init__(self, client, table: str, retention_days: int = DEFAULT_DAYS, *, clock: Callable[[], float] = time.time):
        self._c, self._t, self._days, self._now = client, table, retention_days, clock

    def _expires(self) -> dict:
        return {"N": str(int(self._now()) + self._days * 86400)}

    def _live(self, item: Optional[dict]) -> Optional[dict]:
        return item if item and int(item["expires_at"]["N"]) > self._now() else None

    def _get(self, pk: str) -> Optional[dict]:
        return self._live(self._c.get_item(TableName=self._t, Key={"pk": {"S": pk}}, ConsistentRead=True).get("Item"))

    @staticmethod
    def _receipt(item: dict, *, replayed: bool = False) -> ta.SendReceipt:
        return ta.SendReceipt(item["task_id"]["S"], item["message_id"]["S"], item.get("external_ref", {}).get("S"), "ses",
                              replayed=replayed)

    def reserve(self, idempotency_key: str, task_id: str, message_id: str) -> Optional[ta.SendReceipt]:
        try:
            self._c.put_item(
                TableName=self._t,
                Item={"pk": {"S": f"KEY#{idempotency_key}"}, "task_id": {"S": task_id}, "message_id": {"S": message_id},
                      "expires_at": self._expires()},
                ConditionExpression="attribute_not_exists(pk) OR expires_at <= :now",
                ExpressionAttributeValues={":now": {"N": str(int(self._now()))}})
            return None
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ConditionalCheckFailedException":
                raise
        existing = self._get(f"KEY#{idempotency_key}")
        if existing is None:                                   # expired in the moment between the two calls
            return self.reserve(idempotency_key, task_id, message_id)
        return self._receipt(existing, replayed=True)

    def complete(self, idempotency_key: str, external_ref: str) -> ta.SendReceipt:
        item = self._get(f"KEY#{idempotency_key}")
        if item is None:
            raise ta.TransportError("the reservation for this send is gone, so its vendor id could not be recorded")
        self._c.transact_write_items(TransactItems=[
            {"Update": {"TableName": self._t, "Key": {"pk": {"S": f"KEY#{idempotency_key}"}},
                        "UpdateExpression": "SET external_ref = :r, expires_at = :e",
                        "ConditionExpression": "attribute_exists(pk)",
                        "ExpressionAttributeValues": {":r": {"S": external_ref}, ":e": self._expires()}}},
            {"Put": {"TableName": self._t,
                     "Item": {"pk": {"S": f"REF#{external_ref}"}, "task_id": item["task_id"], "message_id": item["message_id"],
                              "idempotency_key": {"S": idempotency_key}, "expires_at": self._expires()}}}])
        item["external_ref"] = {"S": external_ref}
        return self._receipt(item)

    def release(self, idempotency_key: str) -> None:
        try:
            self._c.delete_item(TableName=self._t, Key={"pk": {"S": f"KEY#{idempotency_key}"}},
                                ConditionExpression="attribute_not_exists(external_ref)")
        except ClientError as exc:                              # a send that was accepted is never forgotten
            if exc.response["Error"]["Code"] != "ConditionalCheckFailedException":
                raise

    def task_for_external_ref(self, external_ref: str) -> Optional[tuple[str, Optional[str]]]:
        item = self._get(f"REF#{external_ref}")
        return (item["task_id"]["S"], item["message_id"]["S"]) if item else None
