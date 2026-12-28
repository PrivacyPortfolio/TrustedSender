#!/usr/bin/env python3
"""
sent_log.py -- send through SES with a blind copy to the capture address, then log EmailSent.

SES sets the Message-ID header itself and returns only its own id, so the header is built here from that id. The
form is confirmed for us-east-1 (2026-12-26): a message sent through SES carried `<id@email.amazonses.com>`, in the
recipient's copy and in the stored blind copy alike. It is not confirmed for other regions. If it is wrong, the archive
step finds no EmailSent for the captured copy and the notification goes to the dead-letter queue.

If logging fails after SES accepted the message, call again with the same idempotency key: the adapter does not send
twice, and the event is logged.
"""
from __future__ import annotations

import hashlib
import re

import trusted_sender_service as tss


def rfc_message_id(ses_message_id: str, region: str) -> str:
    domain = "email.amazonses.com" if region == "us-east-1" else f"{region}.amazonses.com"
    return f"<{ses_message_id}@{domain}>"


def sent_key(rfc_id: str) -> str:
    """The retry key of an EmailSent. Hashed because a Message-ID can be longer than a key may be."""
    return "sent|" + hashlib.sha256(rfc_id.encode("utf-8", "surrogateescape")).hexdigest()


def sent_event(rfc_id: str, system_entity: str, message: str | None = None, template: dict | None = None) -> dict:
    event = {"type": "EmailSent", "idempotency_key": sent_key(rfc_id), "actor_type": "system",
             "actor": system_entity, "acted_for": system_entity, "evidence": {"rfcMessageId": rfc_id, **(template or {})}}
    if message and re.fullmatch(tss.FORMATS["message-id"], message):
        event["message"] = message
    return event


def send_and_log(adapter, service, request, *, system_entity: str, region: str, template: dict | None = None):
    """template: templateId, templateVersion and templateSha256, if it was made from one. Returns (the adapter's SendReceipt, the service's event receipt)."""
    if not adapter.capture_bcc:
        raise ValueError("no capture address is configured; nothing was sent")
    sent = adapter.send(request)
    event = sent_event(rfc_message_id(sent.external_ref, region), system_entity, sent.message_id, template)
    return sent, service.process_event(event, principal=tss.Principal(system_entity, "system"))
