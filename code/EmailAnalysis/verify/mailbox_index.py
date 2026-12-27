"""One pass over a mail export, keeping for each message only what the tests of earlier mail need: dates, ids, addresses,
the kind of message, and clues found in the text. The text itself is not kept.

Mail filed as spam is left out, because its From may be forged. A message found twice is kept once.
"""
from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime
from email import message_from_string, policy
from email.parser import BytesParser

import checks as C
import message_checks as M  # puts EmailAnalysis on sys.path
from mbox_sender_analysis import (AUTOMATIC_KINDS, addresses, get_address, get_date, header_text, is_sent_message, is_spam,
                                  message_kind, read_messages)
from sender_org_inference import registrable_domain

_REQUEST = re.compile(r"\b(opt[ -]?out|unsubscribe|do not (?:sell|share|contact)|delete my|erase my|right to (?:know|limit|delete)"
                      r"|limit the use|CCPA|CPRA|GDPR|my personal (?:information|data)|please(?! (?:find|see|note)\b)|kindly|(?:can|could|would|will) you"
                      r"|let me know|send me|I(?:'d| would) like|I(?:'m| am) requesting|I (?:request|need|want|ask)|we (?:request|need))\b", re.I)
_STOP = re.compile(r"\b(opt[ -]?out|unsubscribe|do not (?:sell|share|contact)|delete my|erase my|right to delete)\b", re.I)
_QUOTED = re.compile(r"\bOn\s[^\n]{5,120}(?:\n[^\n]{0,80})?\bwrote:|-----\s*Original Message\s*-----|-{5,}\s*Forwarded message|^_{10,}\s*$|^-- $", re.M)
_TICKET = re.compile(r"(?:\b(?:ticket|case|request|reference|ref|incident)\b\W{0,3}(?:number|no|id)?\W{0,4}|\[#?|#)([A-Z]{0,6}-?\d{4,12})\b", re.I)


@dataclass
class Failure:
    """What a delivery notice reports. No recipient is kept."""
    action: str | None = None           # failed, delayed, delivered, relayed or expanded
    status: str | None = None           # for example 5.1.1
    original_id: str | None = None      # the Message-ID of the message it is about


@dataclass
class Item:
    date: datetime
    message_id: str
    address: str                        # of the sender
    domain: str
    to: set = field(default_factory=set)
    refs: set = field(default_factory=set)
    kind: str = "personal"
    subject: str = ""                   # only to pair messages; never reported
    tickets: set = field(default_factory=set)
    signals: dict = field(default_factory=dict)
    asks: str = "no"                    # for the owner's messages: question, request or no
    stop: bool = False
    failure: Failure | None = None

    @property
    def automatic(self) -> bool:
        return self.kind in AUTOMATIC_KINDS


def message_id(head) -> str:
    return str(head.get("Message-ID") or "").strip()


def references(head) -> set[str]:
    return set(re.findall(r"<[^<>\s]+>", f"{head.get('In-Reply-To') or ''} {head.get('References') or ''}"))


def subject_key(subject: str) -> str:
    """The subject without Re:, Fwd: and ticket marks, to pair a reply that names no earlier message."""
    text = re.sub(r"\[[^\]]*\]|#\S+", " ", subject)
    while re.match(r"\s*(?:re|fwd?|aw|sv)\s*:", text, re.I):
        text = text.partition(":")[2]
    return C.squash(text).lower()


def own_text(parsed) -> str:
    """What the writer wrote, without the messages quoted below it, or web addresses."""
    text = "\n".join(parsed.text) or "\n".join(C._Text.strip(h) for h in parsed.html)
    text = "\n".join(ln for ln in text.splitlines() if not ln.lstrip().startswith(">"))
    return re.sub(r"https?://\S+", " ", _QUOTED.split(text)[0])


def asks(text: str) -> str:
    if "?" in text:
        return "question"
    return "request" if _REQUEST.search(text) else "no"


def read_failure(raw: bytes) -> Failure:
    """The machine-readable part of a delivery notice, or what its references say when it has none."""
    msg, out = BytesParser(policy=policy.compat32).parsebytes(raw), Failure()
    for part in msg.walk():
        kind = part.get_content_type()
        if kind == "message/delivery-status" and isinstance(part.get_payload(), list):
            for block in part.get_payload():
                out.action = out.action or str(block.get("Action") or "").strip().lower() or None
                found = re.search(r"\b[245]\.\d{1,3}\.\d{1,3}\b", str(block.get("Status") or ""))
                out.status = out.status or (found.group(0) if found else None)
        elif kind == "message/rfc822" and isinstance(part.get_payload(), list) and part.get_payload():
            out.original_id = out.original_id or message_id(part.get_payload()[0]) or None
        elif kind == "text/rfc822-headers":
            payload = (part.get_payload(decode=True) or b"").decode("utf-8", "replace")
            out.original_id = out.original_id or message_id(message_from_string(payload)) or None
    if out.original_id is None:
        refs = references(msg)
        out.original_id = next(iter(refs)) if len(refs) == 1 else None
    return out


class Mailbox:
    """The owner's mail, received and sent, each in date order."""

    def __init__(self, paths, me=()):
        self.me = {a.lower() for a in me}
        self.received, self.sent, self._responses = [], [], None
        self.received_from, self.sent_to = defaultdict(list), defaultdict(list)   # by registrable domain
        self.first_from = {}                                                      # domain -> its first message to the owner
        self.first = self.last = None
        seen, parser = set(), BytesParser(policy=policy.compat32)
        for raw in read_messages(paths):
            head = parser.parsebytes(raw, headersonly=True)
            mid, date = message_id(head), get_date(head)
            if date is None or (mid and mid in seen) or is_spam(head):
                continue
            seen.add(mid)
            self.first, self.last = min(self.first or date, date), max(self.last or date, date)
            item = self._item(raw, head, mid, date)
            (self.sent if self.is_mine(head) else self.received).append(item)
        for items in (self.received, self.sent):
            items.sort(key=lambda i: i.date)
        for i in self.received:
            self.received_from[i.domain].append(i)
            self.first_from.setdefault(i.domain, i.date)
        for i in self.sent:
            for domain in {registrable_domain(a.rpartition("@")[2]) for a in i.to}:
                self.sent_to[domain].append(i)
        self.sent_ids = {i.message_id for i in self.sent if i.message_id}

    def responses(self) -> list:
        """What came back for each message sent, worked out once."""
        if self._responses is None:
            import responses
            self._responses = responses.responses(self)
        return self._responses

    def is_mine(self, head) -> bool:
        return bool(addresses(head, "From") & self.me) or is_sent_message(head) is True

    def _item(self, raw, head, mid, date) -> Item:
        address = get_address(head, "From")[0] or ""
        subject = header_text(head, "Subject")
        item = Item(date, mid, address, registrable_domain(address.rpartition("@")[2]), refs=references(head), kind=message_kind(head),
                    subject=subject_key(subject), tickets={t.upper() for t in _TICKET.findall(subject)})
        parsed = C.Parsed(raw)
        if self.is_mine(head):
            item.to = addresses(head, "To", "Cc", "Bcc") - self.me
            own = own_text(parsed)
            item.asks, item.stop = asks(own if own.strip() else subject), bool(_STOP.search(f"{subject}\n{own}"))
        else:
            item.to = addresses(head, "To", "Cc", "Delivered-To", "X-Original-To")
            item.signals = M.signals(parsed.msg, M.body(parsed))
            if item.kind == "delivery notice":
                item.failure = read_failure(raw)
        return item
