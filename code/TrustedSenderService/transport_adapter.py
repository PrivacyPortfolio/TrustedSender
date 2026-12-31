"""
transport_adapter.py -- DRAFT transport contract for the Host's authorized agent, called the broker here.

The broker owns correlation (task_id is the primary key). A transport adapter is a
replaceable wrapper around one vendor. It does exactly three things:

    1. send(SendRequest)        -> SendReceipt          (idempotent)
    2. normalize_event(raw)     -> StatusEvent | None   (vendor event -> broker vocabulary)
    3. nothing else             (no routing or governance; it only refuses what was not checked: stops.py)

Matches transport.send.input.schema.json and transport.status.event.schema.json.

UNVERIFIED against vendor docs (test before relying on them):
  * SESv2 SendEmail `Headers` passthrough for X-Task-Id / In-Reply-To / References
  * SES event field names other than the event-type names Send, Delivery, Bounce,
    Reject, Complaint (DeliveryDelay and its fields are from memory)
  * EmailTags value character rules (keep task ids to letters, digits, '-', '_')
  * That the SES identity's default configuration set (TlsPolicy=REQUIRE) is applied
    when ConfigurationSetName is omitted; this code passes it explicitly anyway.

Privacy: task ids and context ids go into message headers, tags and vendor events.
They must be opaque (UUIDs). Never put PHI or governance labels there.
"""
from __future__ import annotations

import hashlib
import json
import os
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Optional, Protocol

# ----------------------------------------------------------------- vocabulary
SUBMITTED, ACCEPTED, DEFERRED = "submitted", "accepted", "deferred"
DELIVERED, FAILED, COMPLAINED, ORPHANED = "delivered", "failed", "complained", "orphaned"

TERMINAL = {DELIVERED, FAILED, ORPHANED}
_RANK = {SUBMITTED: 0, ACCEPTED: 1, DEFERRED: 2, DELIVERED: 3, FAILED: 3, ORPHANED: 3}


def merge_status(current: str, incoming: str) -> str:
    """Monotonic task status. First terminal state wins; a late 'accepted' can never
    overwrite 'delivered'. 'complained' is recorded as an event but never changes status."""
    if incoming == COMPLAINED or current in TERMINAL:
        return current
    return incoming if _RANK[incoming] >= _RANK[current] else current


# ----------------------------------------------------------------- data shapes
@dataclass
class SendRequest:
    task_id: str
    message_id: str
    idempotency_key: str
    sender: str
    to: list[str]
    subject: str
    text: Optional[str] = None
    html: Optional[str] = None
    cc: list[str] = field(default_factory=list)
    bcc: list[str] = field(default_factory=list)
    reply_to: list[str] = field(default_factory=list)
    context_id: Optional[str] = None
    in_reply_to_header: Optional[str] = None  # original RFC 5322 Message-ID
    one_click_url: Optional[str] = None       # RFC 8058: the https address that unsubscribes this message's one recipient
    tls_required: bool = True
    deadline_seconds: Optional[int] = None
    governance_labels: list[str] = field(default_factory=list)  # broker-side only
    agreement: Optional[str] = None           # the agreement with the one party that this goes to, for X-Agreement. Only stops.py sets it
    cleared: Optional[frozenset] = None       # the recipients that were checked. Only stops.py sets it


@dataclass
class SendReceipt:
    task_id: str
    message_id: str
    external_ref: Optional[str]  # vendor id; None while only reserved
    vendor: str
    status: str = SUBMITTED
    replayed: bool = False       # True if this was an idempotent replay, nothing re-sent


@dataclass
class StatusEvent:
    event_id: str
    task_id: str
    channel: str
    vendor: str
    status: str
    terminal: bool
    occurred_at: str
    external_ref: Optional[str] = None
    message_id: Optional[str] = None
    detail: dict[str, Any] = field(default_factory=dict)
    raw: dict[str, Any] = field(default_factory=dict)


class TransportError(Exception):
    pass


class NotChecked(TransportError):
    """At least one recipient was not checked for stops, limits and closed addresses (stops.py); nothing was sent."""


# ----------------------------------------------------------------- store (yours)
class MappingStore(Protocol):
    """Back this with DynamoDB (conditional put) or your broker's own store."""

    def reserve(self, idempotency_key: str, task_id: str, message_id: str) -> Optional[SendReceipt]:
        """Atomically reserve the key. Return None if newly reserved, or the existing
        receipt if the key was already used."""

    def complete(self, idempotency_key: str, external_ref: str) -> SendReceipt: ...
    def release(self, idempotency_key: str) -> None:
        """Forget a reservation for a send the vendor definitely refused."""
    def task_for_external_ref(self, external_ref: str) -> Optional[tuple[str, Optional[str]]]: ...


class InMemoryStore:
    """For tests only."""

    def __init__(self) -> None:
        self._by_key: dict[str, SendReceipt] = {}
        self._by_ref: dict[str, tuple[str, Optional[str]]] = {}

    def reserve(self, idempotency_key, task_id, message_id):
        if idempotency_key in self._by_key:
            r = self._by_key[idempotency_key]
            return SendReceipt(r.task_id, r.message_id, r.external_ref, r.vendor, r.status, replayed=True)
        self._by_key[idempotency_key] = SendReceipt(task_id, message_id, None, "ses")
        return None

    def complete(self, idempotency_key, external_ref):
        r = self._by_key[idempotency_key]
        r.external_ref = external_ref
        self._by_ref[external_ref] = (r.task_id, r.message_id)
        return r

    def release(self, idempotency_key):
        self._by_key.pop(idempotency_key, None)

    def task_for_external_ref(self, external_ref):
        return self._by_ref.get(external_ref)


# ----------------------------------------------------------------- contract
class TransportAdapter(ABC):
    channel: str
    vendor: str

    @abstractmethod
    def send(self, req: SendRequest) -> SendReceipt: ...

    @abstractmethod
    def normalize_event(self, raw: dict[str, Any]) -> Optional[StatusEvent]: ...


# ----------------------------------------------------------------- SES adapter
class SesAdapter(TransportAdapter):
    channel = "email"
    vendor = "ses"

    def __init__(self, region: str, configuration_set: str, store: MappingStore, client: Any = None,
                 capture_bcc: Optional[str] = None):
        """configuration_set must be one whose TlsPolicy is REQUIRE (no minimum-version
        setting exists, so 'TLS required' is the strongest statement you can make)."""
        if client is None:
            import boto3  # imported lazily so tests need no AWS
            client = boto3.client("sesv2", region_name=region)
        self.ses, self.configuration_set, self.store = client, configuration_set, store
        # Secret capture address on your journal endpoint: every agent send is Bcc'd to it, so the exact
        # message SES sent is stored in S3 (SES keeps no copy). Falls back to env CAPTURE_BCC.
        self.capture_bcc = capture_bcc or os.environ.get("CAPTURE_BCC")

    # -- send ---------------------------------------------------------------
    def send(self, req: SendRequest) -> SendReceipt:
        if not req.tls_required:
            raise TransportError("This adapter only sends with TLS required.")
        # Before reserving, so a refused request leaves no trace. This is the one way out, so nobody can forget the check.
        unchecked = {*req.to, *req.cc, *req.bcc} - (req.cleared or frozenset())
        if unchecked:
            raise NotChecked(f"{len(unchecked)} recipient(s) not checked")  # no addresses in logs
        existing = self.store.reserve(req.idempotency_key, req.task_id, req.message_id)
        if existing is not None:
            if existing.external_ref is None:  # in flight, or an earlier attempt ended unclearly
                raise TransportError("send outcome unknown for this idempotency key")
            return existing  # replay: never send twice

        headers = [{"Name": "X-Task-Id", "Value": req.task_id}]
        if req.context_id:
            headers.append({"Name": "X-Context-Id", "Value": req.context_id})
        if req.in_reply_to_header:
            headers.append({"Name": "In-Reply-To", "Value": req.in_reply_to_header})
            headers.append({"Name": "References", "Value": req.in_reply_to_header})
        if req.agreement:                         # never proof of anything: whoever decides something asks the record
            headers.append({"Name": "X-Agreement", "Value": req.agreement})
        if req.one_click_url:                     # that SES's DKIM signature covers both, as RFC 8058 requires, is UNVERIFIED
            headers.append({"Name": "List-Unsubscribe", "Value": f"<{req.one_click_url}>"})
            headers.append({"Name": "List-Unsubscribe-Post", "Value": "List-Unsubscribe=One-Click"})

        body: dict[str, Any] = {}
        if req.text:
            body["Text"] = {"Data": req.text, "Charset": "UTF-8"}
        if req.html:
            body["Html"] = {"Data": req.html, "Charset": "UTF-8"}

        destination: dict[str, Any] = {"ToAddresses": req.to}
        if req.cc:
            destination["CcAddresses"] = req.cc
        bcc = list(req.bcc) + ([self.capture_bcc] if self.capture_bcc else [])
        if bcc:
            destination["BccAddresses"] = bcc

        try:
            resp = self.ses.send_email(
                FromEmailAddress=req.sender,
                Destination=destination,
                ReplyToAddresses=req.reply_to,
                Content={"Simple": {
                    "Subject": {"Data": req.subject, "Charset": "UTF-8"},
                    "Body": body,
                    "Headers": headers,
                }},
                ConfigurationSetName=self.configuration_set,
                EmailTags=[{"Name": "task_id", "Value": req.task_id}],
            )
        except Exception as exc:
            code = (getattr(exc, "response", None) or {}).get("ResponseMetadata", {}).get("HTTPStatusCode", 0)
            if 400 <= code < 500:  # definitely refused, so a retry may send
                self.store.release(req.idempotency_key)
            # otherwise SES may have accepted it: keep the reservation
            raise TransportError(f"SES send failed: {exc}") from exc

        receipt = self.store.complete(req.idempotency_key, resp["MessageId"])
        receipt.status = SUBMITTED
        return receipt

    # -- events -------------------------------------------------------------
    _MAP = {"Send": ACCEPTED, "Delivery": DELIVERED, "DeliveryDelay": DEFERRED,
            "Bounce": FAILED, "Reject": FAILED, "Complaint": COMPLAINED}

    def normalize_event(self, raw: dict[str, Any]) -> Optional[StatusEvent]:
        if "Message" in raw and "Type" in raw:  # SNS envelope
            raw = json.loads(raw["Message"])
        etype = raw.get("eventType") or raw.get("notificationType")
        status = self._MAP.get(etype)
        if status is None:  # Open, Click, anything unknown: ignore
            return None

        mail = raw.get("mail", {})
        ext = mail.get("messageId")
        tags = mail.get("tags", {}) or {}
        task_id = (tags.get("task_id") or [None])[0]
        message_id = None
        if ext:
            found = self.store.task_for_external_ref(ext)
            if found:
                task_id = task_id or found[0]
                message_id = found[1]
        if not task_id:
            return None  # cannot correlate; route the raw event to your unmatched queue

        section = raw.get(etype[0].lower() + etype[1:], {}) or {}
        occurred = section.get("timestamp") or mail.get("timestamp") or datetime.now(timezone.utc).isoformat()

        detail: dict[str, Any] = {}
        if etype == "Bounce":
            detail = {"code": section.get("bounceType"), "reason": section.get("bounceSubType")}
        elif etype == "Reject":
            detail = {"reason": section.get("reason")}
        elif etype == "DeliveryDelay":
            detail = {"code": section.get("delayType")}

        eid = hashlib.sha256(f"{ext}|{etype}|{occurred}".encode()).hexdigest()
        return StatusEvent(
            event_id=eid, task_id=task_id, channel=self.channel, vendor=self.vendor,
            status=status, terminal=status in TERMINAL, occurred_at=occurred,
            external_ref=ext, message_id=message_id, detail=detail, raw=raw,
        )
