"""OAuth clients: a public key per client, an MFA state, a default of least privilege.

A Client is an Entity (an agent or a person's program) that calls the API with a private key it keeps. The server
keeps only the public key. Its entity_id is both its OAuth client_id and the actor in the events it logs.

Least privilege by default: a new client may only read (DEFAULT_SCOPES) and holds only the 'viewer' role
(DEFAULT_ROLE, which grants view-activity and nothing else) for the Entity it acts for. Widening either is for the
operator, or for the person it acts for (agents.py), and not something a client can do for itself."""
import json
import threading
from dataclasses import asdict, dataclass, field
from typing import Protocol

DEFAULT_SCOPES = ("preferences:read",)
DEFAULT_ROLE = "viewer"
HOLD_MS = 3 * 24 * 3_600_000
CLIENT_ACTOR_TYPES = ("agent", "human")  # a client is never the system
STATUSES = ("pending_mfa", "mfa_enrolled", "active", "revoked")


class ClientExists(Exception):
    pass


class StaleClient(Exception):
    """The record changed since it was read. Read it again and retry."""


@dataclass
class Client:
    entity_id: str
    acted_for: str
    actor_type: str
    status: str = "pending_mfa"
    scopes: list = field(default_factory=lambda: list(DEFAULT_SCOPES))
    totp_sealed: str = ""
    last_totp_step: int = -1
    mfa_failures: int = 0
    locked_until_ms: int = 0
    mfa_verified_at_ms: int | None = None
    keys: dict = field(default_factory=dict)  # kid -> {jwk, alg, added_at_ms, revoked_at_ms}
    passkeys: dict = field(default_factory=dict)  # credential id -> {public_key, sign_count, added_at_ms, revoked_at_ms}: sign_in.py
    approved_by: str | None = None  # the person who approved an agent, signed in: agents.py
    recovered_at_ms: int | None = None  # access was lost and given again through the mailbox: sign_in.py
    created_at_ms: int = 0
    version: int = 0

    def active_keys(self) -> dict:
        return {k: v for k, v in self.keys.items() if v.get("revoked_at_ms") is None}

    def active_passkeys(self) -> dict:
        return {k: v for k, v in self.passkeys.items() if v.get("revoked_at_ms") is None}

    def can_authenticate(self) -> bool:
        """With a key, after a code from an authenticator app or the approval of a person who was signed in, or with a passkey, which is both
        at once: the device, and what unlocks it."""
        return self.status == "active" and (bool(self.mfa_verified_at_ms is not None or self.approved_by) and bool(self.active_keys()) or bool(self.active_passkeys()))

    def held_until_ms(self) -> int:
        """Until then whoever got in through the mailbox may not let anybody else in. 0 if access was never given again."""
        return self.recovered_at_ms + HOLD_MS if self.recovered_at_ms else 0

    def to_doc(self) -> str:
        return json.dumps(asdict(self), sort_keys=True, separators=(",", ":"))

    @classmethod
    def from_doc(cls, doc: str) -> "Client":
        return cls(**json.loads(doc))


class ClientStore(Protocol):
    def get(self, entity_id: str) -> Client | None: ...
    def create(self, client: Client) -> None:
        """Raises ClientExists."""
    def save(self, client: Client) -> None:
        """Write only if the stored version equals client.version; then bump client.version. Raises StaleClient."""
    def claim_jti(self, key: str, expires_at_s: int) -> bool:
        """True the first time a key is claimed, False after. Used to refuse a replayed client assertion."""
    def open_challenge(self, key: str, expires_at_s: int) -> None: ...
    def take_challenge(self, key: str, now_s: int) -> bool:
        """True once, for a challenge that was opened and has not expired."""


class MemoryClientStore:
    """In-memory ClientStore for tests. Stores copies, as a database would."""

    def __init__(self):
        self._lock = threading.Lock()
        self._clients: dict[str, str] = {}
        self._versions: dict[str, int] = {}
        self._jti: dict[str, int] = {}
        self._challenges: dict[str, int] = {}

    def get(self, entity_id):
        with self._lock:
            doc = self._clients.get(entity_id)
            if doc is None:
                return None
            c = Client.from_doc(doc)
            c.version = self._versions[entity_id]
            return c

    def create(self, client):
        with self._lock:
            if client.entity_id in self._clients:
                raise ClientExists(client.entity_id)
            client.version = 1
            self._clients[client.entity_id] = client.to_doc()
            self._versions[client.entity_id] = 1

    def save(self, client):
        with self._lock:
            if self._versions.get(client.entity_id) != client.version:
                raise StaleClient(client.entity_id)
            client.version += 1
            self._clients[client.entity_id] = client.to_doc()
            self._versions[client.entity_id] = client.version

    def claim_jti(self, key, expires_at_s):
        with self._lock:
            if key in self._jti:
                return False
            self._jti[key] = expires_at_s
            return True

    def open_challenge(self, key, expires_at_s):
        with self._lock:
            self._challenges[key] = expires_at_s

    def take_challenge(self, key, now_s):
        with self._lock:
            return self._challenges.pop(key, 0) > now_s


class DynamoClientStore:
    """ClientStore on DynamoDB (low-level client). One table, key `pk`, TTL on `expires_at`.
    Items: `client#<entity_id>` {version, doc}, `jti#<key>` {expires_at} and `challenge#<key>` {expires_at, used}. DynamoDB deletes expired items
    lazily, so an expired but undeleted jti still counts as used; the assertion's own expiry rejects it anyway."""

    def __init__(self, client, table_name: str):
        self._ddb, self._table = client, table_name

    def _conditional_failed(self, exc) -> bool:
        return getattr(exc, "response", {}).get("Error", {}).get("Code") == "ConditionalCheckFailedException"

    def get(self, entity_id):
        r = self._ddb.get_item(TableName=self._table, Key={"pk": {"S": f"client#{entity_id}"}}, ConsistentRead=True)
        item = r.get("Item")
        if not item:
            return None
        c = Client.from_doc(item["doc"]["S"])
        c.version = int(item["version"]["N"])
        return c

    def create(self, client):
        client.version = 1
        try:
            self._ddb.put_item(TableName=self._table, ConditionExpression="attribute_not_exists(pk)",
                               Item={"pk": {"S": f"client#{client.entity_id}"}, "version": {"N": "1"},
                                     "doc": {"S": client.to_doc()}})
        except Exception as exc:
            if self._conditional_failed(exc):
                raise ClientExists(client.entity_id) from exc
            raise

    def save(self, client):
        new_version = client.version + 1
        stored = Client.from_doc(client.to_doc())
        stored.version = new_version
        try:
            self._ddb.put_item(TableName=self._table, ConditionExpression="#v = :old",
                               ExpressionAttributeNames={"#v": "version"},
                               ExpressionAttributeValues={":old": {"N": str(client.version)}},
                               Item={"pk": {"S": f"client#{client.entity_id}"}, "version": {"N": str(new_version)},
                                     "doc": {"S": stored.to_doc()}})
        except Exception as exc:
            if self._conditional_failed(exc):
                raise StaleClient(client.entity_id) from exc
            raise
        client.version = new_version

    def open_challenge(self, key, expires_at_s):
        self._ddb.put_item(TableName=self._table, ConditionExpression="attribute_not_exists(pk)",
                           Item={"pk": {"S": f"challenge#{key}"}, "expires_at": {"N": str(expires_at_s)}})

    def take_challenge(self, key, now_s):
        """Marked as used and not deleted, so this needs no permission to delete. It leaves with its expiry."""
        try:
            self._ddb.put_item(TableName=self._table, ConditionExpression="attribute_exists(pk) AND attribute_not_exists(used) AND expires_at > :now",
                               ExpressionAttributeValues={":now": {"N": str(now_s)}},
                               Item={"pk": {"S": f"challenge#{key}"}, "expires_at": {"N": str(now_s + 3600)}, "used": {"BOOL": True}})
            return True
        except Exception as exc:
            if self._conditional_failed(exc):
                return False
            raise

    def claim_jti(self, key, expires_at_s):
        try:
            self._ddb.put_item(TableName=self._table, ConditionExpression="attribute_not_exists(pk)",
                               Item={"pk": {"S": f"jti#{key}"}, "expires_at": {"N": str(int(expires_at_s))}})
            return True
        except Exception as exc:
            if self._conditional_failed(exc):
                return False
            raise


def create_table(client, table_name: str) -> None:
    """Create the clients table. Also a model for your IaC."""
    client.create_table(TableName=table_name, BillingMode="PAY_PER_REQUEST",
                        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
                        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}])
    client.get_waiter("table_exists").wait(TableName=table_name)
    client.update_time_to_live(TableName=table_name,
                               TimeToLiveSpecification={"Enabled": True, "AttributeName": "expires_at"})
