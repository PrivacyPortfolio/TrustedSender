"""RepresentationStore on DynamoDB: who may act for which Entity, in which role, between which times.

The processor calls roles() on every role-gated event and the API calls it (through held_decisions) before reads, so
reads are strongly consistent: a revoked role must stop working at once. One item per (representative, entity) holds
that pair's rows as JSON; add() and end() are optimistic (a version check, retried), like ClientStore.save.

Granting a role is a decision that belongs in the log (RepresentativeChanged, decision 'manage-representatives'). This
store only holds the rows; the code that calls add() is responsible for logging."""
from __future__ import annotations

import json


class RepresentationConflict(Exception):
    """Gave up after repeated concurrent updates of the same pair."""


class DynamoRepresentations:
    ATTEMPTS = 5

    def __init__(self, client, table_name: str):
        self._ddb, self._table = client, table_name

    @staticmethod
    def _pk(representative, entity):
        return f"rep#{representative}#{entity}"

    def _read(self, representative, entity):
        item = self._ddb.get_item(TableName=self._table, Key={"pk": {"S": self._pk(representative, entity)}},
                                  ConsistentRead=True).get("Item")
        if not item:
            return [], 0
        return json.loads(item["rows"]["S"]), int(item["version"]["N"])

    def roles(self, representative, entity, at_ms):
        rows, _ = self._read(representative, entity)
        return {r["role"] for r in rows if r["from"] <= at_ms and (r["to"] is None or at_ms < r["to"])}

    def _update(self, representative, entity, change):
        for _ in range(self.ATTEMPTS):
            rows, version = self._read(representative, entity)
            rows = change(rows)
            try:
                self._ddb.put_item(
                    TableName=self._table,
                    Item={"pk": {"S": self._pk(representative, entity)}, "version": {"N": str(version + 1)},
                          "rows": {"S": json.dumps(rows, sort_keys=True, separators=(",", ":"))}},
                    ConditionExpression="attribute_not_exists(pk) OR #v = :old",
                    ExpressionAttributeNames={"#v": "version"}, ExpressionAttributeValues={":old": {"N": str(version)}})
                return
            except Exception as exc:
                if getattr(exc, "response", {}).get("Error", {}).get("Code") != "ConditionalCheckFailedException":
                    raise
        raise RepresentationConflict(f"{representative} for {entity}")

    def add(self, representative, entity, role, valid_from_ms, valid_to_ms=None):
        self._update(representative, entity, lambda rows: rows + [{"role": role, "from": valid_from_ms, "to": valid_to_ms}])

    def end(self, representative, entity, role, at_ms):
        """Close every open row of this role at at_ms. Rows are kept: the past stays answerable."""
        def close(rows):
            return [{**r, "to": at_ms} if r["role"] == role and (r["to"] is None or r["to"] > at_ms) else r for r in rows]
        self._update(representative, entity, close)
