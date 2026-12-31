"""registry: who is behind an address, and what class that address has right now.

    address -> normalize -> keyed hash -> identifier -> binding -> TrustedSender -> registration status
                                              \\-> explicit block

One Registry, two stores: MemoryItems for tests and examples, DynamoItems for one DynamoDB table
(partition key `pk`, sort key `sk`). This table is separate from the event log: it changes over time and holds
personal data. An address is found by its keyed hash. The form its contact sent in can be read, because the Host has to be able to write to
them; what else is linked to a TrustedSender has an encrypted copy beside the registration, for them and for the Host (registered_addresses.py). Phone numbers (+ and the country code) are kept only so that a request to stop can be honored; senders are looked
up by email address. Changes are not yet recorded as events.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
import secrets
import unicodedata
from dataclasses import dataclass
from datetime import datetime, timezone

import idmint

# registration statuses and the moves between them, as in the dictionary
NEXT = {"pending": ("accepted", "revoked"), "accepted": ("suspended", "revoked"),
        "suspended": ("accepted", "revoked"), "revoked": ()}
# how sure the link between an address and a TrustedSender is (identifier.linkStatuses in the dictionary), weakest first
LINK_STATUSES = ("found", "declared", "confirmed")
_ADDED_BY = ("registration-form", "contact", "maintainer", "system")          # shown as they are; anybody else is a representative
_ADDR = re.compile(r"^[^@\s<>,;\"()\[\]\\:]+@[^@\s<>,;\"()\[\]\\:]+$")


class Exists(Exception):
    pass


def normalize_email(address: str) -> str:
    """The dictionary's rule: trim, NFC, lowercase, IDNA domain, keep +tags, reject what is not an address."""
    value = unicodedata.normalize("NFC", address.strip()).lower()
    if not _ADDR.match(value):
        raise ValueError("not an email address")
    local, domain = value.split("@")
    return local + "@" + domain.encode("idna").decode("ascii")


HASHED = re.compile(r"@?k\w*#[0-9a-f]{64}")          # what list_value() makes
_PHONE = re.compile(r"\+[1-9][0-9]{6,14}")


def normalize(contact: str) -> tuple[str, str]:
    """(kind, value): a phone number if it starts with +, else an email address. ValueError if it is neither."""
    value = contact.strip()
    if value.startswith("+") and "@" not in value:
        value = re.sub(r"[\s().-]", "", value)
        if not _PHONE.fullmatch(value):
            raise ValueError("not a phone number")
        return "phone", value
    return "email", normalize_email(value)


def now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")  # fixed width, so strings sort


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


class MemoryItems:
    def __init__(self):
        self.items = {}

    def get(self, pk, sk):
        item = self.items.get((pk, sk))
        return dict(item) if item else None

    def query(self, pk, prefix):
        return [dict(v) for (p, s), v in sorted(self.items.items()) if p == pk and s.startswith(prefix)]

    def latest(self, pk, before, limit):
        """Up to limit items, the last by sort key first, from the one before `before` on."""
        found = sorted((s for p, s in self.items if p == pk and (before is None or s < before)), reverse=True)
        return [dict(self.items[(pk, s)]) for s in found[:limit]]

    def put(self, *rows, new=False):
        """Write rows of (pk, sk, item) together. With new=True, none is written if any already exists."""
        if new and any((pk, sk) in self.items for pk, sk, _ in rows):
            raise Exists()
        for pk, sk, item in rows:
            self.items[(pk, sk)] = dict(item, pk=pk, sk=sk)


class DynamoItems:
    """Values are strings and booleans; None is left out."""

    def __init__(self, client, table_name: str):
        self.client, self.table = client, table_name

    @staticmethod
    def create_table(client, table_name: str) -> None:
        client.create_table(
            TableName=table_name, BillingMode="PAY_PER_REQUEST",
            AttributeDefinitions=[{"AttributeName": n, "AttributeType": "S"} for n in ("pk", "sk")],
            KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}, {"AttributeName": "sk", "KeyType": "RANGE"}])
        client.get_waiter("table_exists").wait(TableName=table_name)

    @staticmethod
    def _plain(item):
        return {k: v["BOOL"] if "BOOL" in v else v["S"] for k, v in item.items()}

    def get(self, pk, sk):
        r = self.client.get_item(TableName=self.table, Key={"pk": {"S": pk}, "sk": {"S": sk}}, ConsistentRead=True)
        return self._plain(r["Item"]) if "Item" in r else None

    def query(self, pk, prefix):
        pages = self.client.get_paginator("query").paginate(
            TableName=self.table, ConsistentRead=True,
            KeyConditionExpression="pk = :p AND begins_with(sk, :s)",
            ExpressionAttributeValues={":p": {"S": pk}, ":s": {"S": prefix}})
        return [self._plain(i) for page in pages for i in page["Items"]]

    def latest(self, pk, before, limit):
        condition, values = "pk = :p", {":p": {"S": pk}}
        if before is not None:
            condition, values = condition + " AND sk < :b", {**values, ":b": {"S": before}}
        r = self.client.query(TableName=self.table, ConsistentRead=True, KeyConditionExpression=condition, ExpressionAttributeValues=values,
                              ScanIndexForward=False, Limit=limit)
        return [self._plain(i) for i in r["Items"]]

    def put(self, *rows, new=False):
        writes = []
        for pk, sk, item in rows:
            values = {k: {"BOOL": v} if isinstance(v, bool) else {"S": v}
                      for k, v in dict(item, pk=pk, sk=sk).items() if v is not None}
            put = {"TableName": self.table, "Item": values}
            if new:
                put["ConditionExpression"] = "attribute_not_exists(pk)"
            writes.append({"Put": put})
        try:
            self.client.transact_write_items(TransactItems=writes)
        except self.client.exceptions.TransactionCanceledException as e:
            if any(r.get("Code") == "ConditionalCheckFailed" for r in e.response.get("CancellationReasons", [])):
                raise Exists() from e
            raise


@dataclass(frozen=True)
class Match:
    sender_class: str                 # TrustedSender | VisitingSender | UnknownSender | UnTrustedSender
    identifier_id: str | None = None
    visible_to: str | None = None     # the one trusted-sender-id that may see verdicts for this address


def _link_status(binding) -> str:
    """A binding written before link statuses existed says only whether it was confirmed."""
    return binding.get("link_status") or ("confirmed" if binding.get("confirmed") else "declared")


class Directory:
    """Which entity a trusted-sender-id belongs to and the other way round, whether the registration stands, and nothing else. For a part that must not see or look up addresses: it needs no hash
    key, and only GetItem on the table."""

    def __init__(self, items):
        self._items = items

    def entity_of(self, tsid):
        link = self._items.get(f"TS#{tsid}", "-")
        if not link:
            raise KeyError("unknown trusted-sender-id")
        return link["entity_id"]

    def registration_of(self, entity_id):
        """The trusted-sender-id of an entity, or None."""
        link = self._items.get(f"ENT#{entity_id}", "-")
        return link["trusted_sender_id"] if link else None

    def standing_of(self, entity_id):
        """The status of an entity's registration, or None for one that has none, such as the Host's."""
        link = self._items.get(f"ENT#{entity_id}", "-")
        return self._items.get(f"TS#{link['trusted_sender_id']}", f"REG#{link['registration_id']}")["status"] if link else None


class Registry:
    def __init__(self, items, key: bytes, key_id: str = "k1", seal=None):
        """seal: registered_addresses.KmsSeal, for the parts that link an address or show it. Without one, no copy is kept."""
        self.items, self.key, self.key_id, self.seal = items, key, key_id, seal  # the key belongs in KMS or Secrets Manager

    # -- addresses
    def _lookup_key(self, address):
        return "LOOKUP#" + self._hash(*normalize(address))

    def _hash(self, kind, value):
        return f"{self.key_id}#" + hmac.new(self.key, kind.encode() + b"\0" + value.encode(), hashlib.sha256).hexdigest()

    def list_value(self, value: str) -> str:
        """An address or an @domain as a list keeps it: the keyed hash, with the @ in front for a domain. A hash stays as it is. A domain name is
        easier to guess than an address, but without the key a guess cannot be tried."""
        if HASHED.fullmatch(value):
            return value
        return "@" + self._hash("domain", value[1:].lower()) if value.startswith("@") else self.sender_key(value)

    def sender_key(self, address) -> str:
        """The same for every message from an address, and useless without the key. Unlike an identifier it needs no row, so asking for it
        does not make an unknown sender known."""
        return self._lookup_key(address).removeprefix("LOOKUP#")

    def find(self, address):
        row = self.items.get(self._lookup_key(address), "-")
        return row["identifier_id"] if row else None

    def resolve_or_create(self, address):
        found = self.find(address)
        if found:
            return found
        identifier_id = "idn_" + idmint._b32(secrets.token_bytes(16))
        kind, _ = normalize(address)
        try:
            self.items.put((self._lookup_key(address), "-", {"identifier_id": identifier_id}),
                           (f"IDN#{identifier_id}", "-", {"kind": kind, "blocked": False}), new=True)
        except Exists:  # someone else created it first
            return self.find(address)
        return identifier_id

    def set_block(self, address, blocked=True):
        """The maintainer's own block. It works for senders who never registered."""
        pk = f"IDN#{self.resolve_or_create(address)}"
        self.items.put((pk, "-", dict(self.items.get(pk, "-"), blocked=blocked)))

    # -- TrustedSenders: one per contact person, each with a root registration
    def add_trusted_sender(self, status="pending", record=None):
        """record = (key, text): the submission this came from. It is stored once, so a repeat raises Exists."""
        if status not in NEXT:
            raise ValueError("unknown status")
        entity_id = idmint.mint_entity_id()
        tsid = idmint._b32(secrets.token_bytes(16))
        registration_id = idmint.mint_event_id()[0]  # a UUIDv7
        link = {"trusted_sender_id": tsid, "registration_id": registration_id, "entity_id": entity_id}
        rows = [(f"ENT#{entity_id}", "-", link), (f"TS#{tsid}", "-", link),
                (f"TS#{tsid}", f"REG#{registration_id}", {"status": status})]
        if record:
            key, text = record
            rows.append((f"SUB#{key}", "-", {"trusted_sender_id": tsid, "payload": text}))
            rows.append((f"TS#{tsid}", "SUB", {"key": key}))
        self.items.put(*rows, new=True)
        return tsid

    def submission(self, key):
        return self.items.get(f"SUB#{key}", "-")

    def submission_of(self, tsid):
        row = self.items.get(f"TS#{tsid}", "SUB")
        return self.submission(row["key"]) if row else None

    def status(self, tsid):
        link = self._root(tsid)
        return self.items.get(f"TS#{tsid}", f"REG#{link['registration_id']}")["status"]

    def registrations_of(self, contact) -> list[str]:
        """The trusted-sender-ids that have this address as their contact address and have not ended. An address that is only linked to
        a TrustedSender, such as a colleague's or a provider's, is not the contact and cannot end anything."""
        identifier_id = self.find(contact)
        entities = {b["entity_id"] for b in self._current(identifier_id, now())} if identifier_id else ()
        found = []
        for entity_id in sorted(entities):
            tsid = self.items.get(f"ENT#{entity_id}", "-")["trusted_sender_id"]
            submission = self.submission_of(tsid)
            if submission and self.status(tsid) != "revoked" and self.find(json.loads(submission["payload"])["contactEmail"]) == identifier_id:
                found.append(tsid)
        return found

    def entity_of(self, tsid):
        return self._root(tsid)["entity_id"]

    def registration_of(self, entity_id):
        return Directory(self.items).registration_of(entity_id)

    def _root(self, tsid):
        link = self.items.get(f"TS#{tsid}", "-")
        if not link:
            raise KeyError("unknown trusted-sender-id")
        return link

    def set_status(self, tsid, status):
        link = self._root(tsid)
        pk, sk = f"TS#{tsid}", f"REG#{link['registration_id']}"
        row = self.items.get(pk, sk)
        if status not in NEXT[row["status"]]:
            raise ValueError(f"cannot go from {row['status']} to {status}")
        self.items.put((pk, sk, dict(row, status=status)))

    # -- bindings: history is kept; a binding is closed, never removed
    def bind(self, address, tsid, added_by, confirmed=False, use="sent-from", at=None, link_status=None):
        """link_status is declared unless given; confirmed=True is the same as link_status="confirmed"."""
        link_status = link_status or ("confirmed" if confirmed else "declared")
        if link_status not in LINK_STATUSES:
            raise ValueError("unknown link status")
        identifier_id = self.resolve_or_create(address)
        entity_id, at = self._root(tsid)["entity_id"], at or now()
        self._keep_copy(address, tsid, identifier_id)                  # first, so that a link never lacks its row
        self.items.put((f"IDN#{identifier_id}", f"BIND#{entity_id}#{use}#{at}#{secrets.token_hex(4)}",  # two links can share a time
                        {"entity_id": entity_id, "use": use, "valid_from": at, "added_by": added_by,
                         "link_status": link_status}), new=True)

    def _keep_copy(self, address, tsid, identifier_id):
        pk, sk = f"TS#{tsid}", f"ADDR#{identifier_id}"
        if not (self.items.get(pk, sk) or {}).get("sealed"):
            self.items.put((pk, sk, {"sealed": self.seal.seal(normalize(address)[1], tsid) if self.seal else None}))

    def addresses(self, tsid) -> list[dict]:
        """What is linked to a TrustedSender now. address is None where no copy was kept."""
        if self.seal is None:
            raise RuntimeError("this registry cannot open addresses")
        entity_id, out = self._root(tsid)["entity_id"], []
        for row in self.items.query(f"TS#{tsid}", "ADDR#"):
            links = [b for b in self._current(row["sk"].removeprefix("ADDR#"), now()) if b["entity_id"] == entity_id]
            address = self.seal.open(row["sealed"], tsid) if links and row.get("sealed") else None
            out += [{"address": address, "use": b["use"], "linkStatus": _link_status(b), "since": b["valid_from"],
                     "addedBy": b["added_by"] if b["added_by"] in _ADDED_BY else "representative"} for b in links]
        return sorted(out, key=lambda a: (a["since"], a["address"] or ""))

    def _forget_copy(self, address, tsid):
        identifier_id = self.find(address)
        if identifier_id and self.items.get(f"TS#{tsid}", f"ADDR#{identifier_id}"):
            self.items.put((f"TS#{tsid}", f"ADDR#{identifier_id}", {"sealed": None}))

    def add_found(self, address, tsid):
        """Link an address the system found. It carries no trust until a representative declares it. Returns False, and changes
        nothing, if the address is already linked to this TrustedSender or its contact has said it is not theirs."""
        identifier_id, entity_id = self.resolve_or_create(address), self._root(tsid)["entity_id"]
        rows = [b for b in self.items.query(f"IDN#{identifier_id}", "BIND#") if b["entity_id"] == entity_id]
        if any(b.get("rejected") for b in rows) or self.bound(identifier_id, entity_id):
            return False
        self.bind(address, tsid, added_by="system", link_status="found")
        return True

    def _current(self, identifier_id, at):
        return [b for b in self.items.query(f"IDN#{identifier_id}", "BIND#")
                if b["valid_from"] <= at and (not b.get("valid_to") or at < b["valid_to"])]

    def bound(self, identifier_id, entity_id):
        return any(b["entity_id"] == entity_id for b in self._current(identifier_id, now()))

    def _change_bindings(self, address, tsid, **change):
        identifier_id, entity_id = self.find(address), self._root(tsid)["entity_id"]
        for b in self._current(identifier_id, now()) if identifier_id else []:
            if b["entity_id"] == entity_id:
                self.items.put((b["pk"], b["sk"], dict(b, **change)))

    def confirm(self, address, tsid):
        """The confirm form was submitted with the token sent to this address, so verdicts for it may be shown."""
        self._change_bindings(address, tsid, link_status="confirmed")

    def reject(self, address, tsid):
        """The contact said the address is not theirs. The link is closed, and add_found will not make it again."""
        self._change_bindings(address, tsid, valid_to=now(), rejected=True)
        self._forget_copy(address, tsid)

    def unbind(self, address, tsid):
        self._change_bindings(address, tsid, valid_to=now())
        self._forget_copy(address, tsid)

    def linked(self, address) -> list[str]:
        """The Entities this address is linked to in any way, a found address included. For a rule that protects them: when in doubt it
        is theirs. Those whose registration ended count only if there is no other: leaving opens nothing, and who comes back starts anew."""
        identifier_id = self.find(address)
        entities = {b["entity_id"] for b in self._current(identifier_id, now())} if identifier_id else ()
        still = [e for e in entities if self.status(self.items.get(f"ENT#{e}", "-")["trusted_sender_id"]) != "revoked"]
        return sorted(still or entities)

    # -- the question inbound mail asks
    def lookup(self, address, at=None) -> Match:
        try:
            identifier_id = self.find(address)
        except ValueError:
            return Match("UnknownSender")
        if not identifier_id:
            return Match("UnknownSender")
        if self.items.get(f"IDN#{identifier_id}", "-")["blocked"]:
            return Match("UnTrustedSender", identifier_id)
        accepted = self._senders(identifier_id, at or now())
        return Match("TrustedSender", identifier_id, self._only(accepted)) if accepted else Match("VisitingSender", identifier_id)

    def _senders(self, identifier_id, at) -> dict:
        """{trusted-sender-id: has this contact confirmed the address}, for those whose registration is accepted."""
        accepted = {}
        for b in self._current(identifier_id, at):
            if b["use"] != "sent-from" or _link_status(b) == "found":     # a found address is a guess, not a link to trust
                continue
            tsid = self._accepted(b)
            if tsid:
                accepted[tsid] = accepted.get(tsid, False) or _link_status(b) == "confirmed"
        return accepted

    @staticmethod
    def _only(accepted):
        """A shared address (an ESP, say) is trusted, but what happens to its mail is shown to nobody."""
        return next(iter(accepted)) if len(accepted) == 1 and all(accepted.values()) else None

    def shown_to(self, address) -> str | None:
        """The Entity that may see what became of mail from this address: the one TrustedSender who confirmed it, if nobody else has it. The Host's
        own block does not count here, as it does not for in_good_standing."""
        try:
            identifier_id = self.find(address)
        except ValueError:
            return None
        tsid = self._only(self._senders(identifier_id, now())) if identifier_id else None
        return self._root(tsid)["entity_id"] if tsid else None

    def in_good_standing(self, address) -> bool:
        """Whether a TrustedSender whose registration is accepted has confirmed this address. Such an address is never locked out, so the
        Host's own block does not count here: to end it, suspend the registration (standing.py)."""
        try:
            identifier_id = self.find(address)
        except ValueError:
            return False
        return any(b["use"] == "sent-from" and _link_status(b) == "confirmed" and self._accepted(b)
                   for b in self._current(identifier_id, now())) if identifier_id else False

    def _accepted(self, binding):
        """The trusted-sender-id behind a binding if its registration is accepted, else None."""
        link = self.items.get(f"ENT#{binding['entity_id']}", "-")
        tsid = link["trusted_sender_id"]
        return tsid if self.items.get(f"TS#{tsid}", f"REG#{link['registration_id']}")["status"] == "accepted" else None

    # -- the question outbound mail asks
    def recipient_status(self, address):
        """confirmed | declared | found: the strongest link the address has to an accepted registration, whatever its use.
        unregistered: it has none."""
        try:
            identifier_id = self.find(address)
        except ValueError:
            return "unregistered"
        held = {_link_status(b) for b in self._current(identifier_id, now()) if self._accepted(b)} if identifier_id else set()
        return next((status for status in reversed(LINK_STATUSES) if status in held), "unregistered")

    def withhold_reason(self, address, send_to=("declared", "confirmed")):
        """None if the owner sends to addresses of this status, else the SendWithheld reason. send_to is the owner's setting."""
        status = self.recipient_status(address)
        if status in send_to:
            return None
        return "unregistered-address" if status == "unregistered" else "unconfirmed-address"
