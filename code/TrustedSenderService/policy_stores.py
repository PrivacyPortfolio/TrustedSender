"""Stores for mail policy: where each Entity's current policy points, what a gateway last applied, and the specs.

All DynamoDB items share one table (key `pk`, TTL `expires_at`, the shape oauth_clients.create_table makes), so a
deployment needs one state table, not one per store. Item prefixes: head#, applied#, rep#, client#, jti#.

The 'head' is the current policy of one kind for one Entity. It is DERIVED state: the log is the truth. It moves
forward only: advance() takes a change only if its event id is newer than the stored one, so two racing requests
settle on whichever the log ordered last, the same rule PolicyApplier uses to supersede an older change.
Event ids are UUIDv7, so they order by the millisecond they were minted. Two changes minted in the very same millisecond
order by their random bits: arbitrary, but every consumer (this store, the applier) applies the same rule and agrees."""
from __future__ import annotations

from typing import Protocol

import policy_adapter as pa


class PolicyHeads(Protocol):
    def get(self, entity: str, kind: str) -> dict | None:
        """{'event_id', 'sha256'} or None."""
    def advance(self, entity: str, kind: str, event_id: str, sha256: str) -> bool:
        """Point the head at this change if its event id is newer. True if it moved. Safe to repeat."""
    def replace(self, entity: str, kind: str, event_id: str, sha256: str, was: str | None) -> bool:
        """advance(), but only if the head is still at the event `was` (None: there is no head yet). For a change that was made
        from what the head pointed at: if it moved in between, the change would undo somebody else's."""


class MemoryPolicyHeads:
    def __init__(self):
        self._rows: dict[tuple, dict] = {}

    def get(self, entity, kind):
        row = self._rows.get((entity, kind))
        return dict(row) if row else None

    def advance(self, entity, kind, event_id, sha256):
        row = self._rows.get((entity, kind))
        if row and row["event_id"] >= event_id:
            return False
        self._rows[(entity, kind)] = {"event_id": event_id, "sha256": sha256}
        return True

    def replace(self, entity, kind, event_id, sha256, was):
        row = self._rows.get((entity, kind))
        if (row["event_id"] if row else None) != was:
            return bool(row) and row["event_id"] == event_id          # a repeat of the change that moved it
        return self.advance(entity, kind, event_id, sha256)


def _conditional_failed(exc) -> bool:
    return getattr(exc, "response", {}).get("Error", {}).get("Code") == "ConditionalCheckFailedException"


class _Newer:
    """put an item only if there is none or its `event_id` is older than ours."""

    def __init__(self, client, table):
        self._ddb, self._table = client, table

    def _put_if_newer(self, pk: str, event_id: str, **attrs) -> bool:
        item = {"pk": {"S": pk}, "event_id": {"S": event_id}, **{k: {"S": v} for k, v in attrs.items()}}
        try:
            self._ddb.put_item(TableName=self._table, Item=item,
                               ConditionExpression="attribute_not_exists(pk) OR #e < :e",
                               ExpressionAttributeNames={"#e": "event_id"},
                               ExpressionAttributeValues={":e": {"S": event_id}})
            return True
        except Exception as exc:
            if _conditional_failed(exc):
                return False
            raise

    def _read(self, pk: str) -> dict | None:
        item = self._ddb.get_item(TableName=self._table, Key={"pk": {"S": pk}}, ConsistentRead=True).get("Item")
        return {k: v["S"] for k, v in item.items() if k != "pk"} if item else None


class DynamoPolicyHeads(_Newer):
    def get(self, entity, kind):
        return self._read(f"head#{entity}#{kind}")

    def advance(self, entity, kind, event_id, sha256):
        return self._put_if_newer(f"head#{entity}#{kind}", event_id, sha256=sha256)

    def replace(self, entity, kind, event_id, sha256, was):
        pk, values = f"head#{entity}#{kind}", {":e": {"S": event_id}}
        if was is None:
            condition = "attribute_not_exists(pk) OR #e = :e"
        else:
            condition, values[":w"] = "(#e = :w AND #e < :e) OR #e = :e", {"S": was}
        try:
            self._ddb.put_item(TableName=self._table, Item={"pk": {"S": pk}, "event_id": {"S": event_id}, "sha256": {"S": sha256}},
                               ConditionExpression=condition, ExpressionAttributeNames={"#e": "event_id"}, ExpressionAttributeValues=values)
            return True
        except Exception as exc:
            if _conditional_failed(exc):
                return False
            raise


class DynamoAppliedStore(_Newer):
    """AppliedStore (policy_adapter) on DynamoDB: what one gateway implementation last applied, per kind."""

    def last(self, implementation, kind):
        row = self._read(f"applied#{implementation}#{kind}")
        return {"changed_event_id": row["event_id"], "sha256": row["sha256"]} if row else None

    def record(self, implementation, kind, changed_event_id, sha256):
        self._put_if_newer(f"applied#{implementation}#{kind}", changed_event_id, sha256=sha256)


class S3SpecStore:
    """SpecStore on S3: policies/<kind>/<sha256>.json, content-addressed, so writing twice is harmless.
    Set kms_key_id to encrypt with your key; the bucket's own default encryption applies otherwise."""

    def __init__(self, s3, bucket: str, kms_key_id: str | None = None, prefix: str = "policies/"):
        self._s3, self._bucket, self._kms, self._prefix = s3, bucket, kms_key_id, prefix

    def _key(self, kind, sha256):
        return f"{self._prefix}{kind}/{sha256}.json"

    def put(self, policy):
        sha = pa.digest(policy)
        extra = {"ServerSideEncryption": "aws:kms", "SSEKMSKeyId": self._kms} if self._kms else {}
        self._s3.put_object(Bucket=self._bucket, Key=self._key(policy.kind, sha), Body=pa.canonical_json(policy).encode("ascii"),
                            ContentType="application/json", **extra)
        return sha

    def get(self, kind, sha256):
        try:
            return self._s3.get_object(Bucket=self._bucket, Key=self._key(kind, sha256))["Body"].read().decode("ascii")
        except Exception as exc:
            if getattr(exc, "response", {}).get("Error", {}).get("Code") in ("NoSuchKey", "404"):
                return None
            raise

    def uri(self, kind, sha256):
        return f"s3://{self._bucket}/{self._key(kind, sha256)}"
