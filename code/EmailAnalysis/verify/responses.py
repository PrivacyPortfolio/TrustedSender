"""Who answers whom, how, and how soon, measured from the headers of a mail export. No text is judged.

For each message the owner sent:
  answered         a message came back that is not automatic
  automatic only   an auto-reply, a service notice or a ticket receipt came back, and nothing after it
  delivery failed  a delivery notice says it did not arrive
  nothing          nothing came back

A message belongs to the one before it if it names it (In-Reply-To, References); if it carries the ticket number of the
automatic receipt; or if it names no message at all, has the same subject (not a very short one) and comes from a company the message went to.
"Not automatic" is what the headers show. It is not proof that a person wrote it, or that the answer helped.
"""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from statistics import median

import mailbox_index as I
from mbox_sender_analysis import SHARED_MAIL_DOMAINS
from sender_org_inference import registrable_domain

PAIR_DAYS = 60           # how long a new message with the same subject can still be an answer
SUBJECT_LENGTH = 8       # a shorter subject ("Hi", "Invoice") is shared by unrelated messages
OUTCOMES = ("answered", "automatic only", "delivery failed", "nothing")


@dataclass
class Response:
    sent: I.Item
    parties: set
    answers: dict = field(default_factory=dict)      # who -> the date of their first message that is not automatic
    receipts: dict = field(default_factory=dict)     # who -> the date of their first automatic one
    failed: datetime | None = None

    def outcome(self) -> str:
        return OUTCOMES[0] if self.answers else OUTCOMES[1] if self.receipts else OUTCOMES[2] if self.failed else OUTCOMES[3]


def counterparty(address: str) -> str:
    """The company's domain, or the address itself at a mail service anyone can use."""
    domain = registrable_domain(address.rpartition("@")[2])
    return address if domain in SHARED_MAIL_DOMAINS else domain


def days(start, end) -> float | None:
    return round((end - start) / timedelta(days=1), 1) if start and end else None


def _first(items) -> dict:
    out = {}
    for i in sorted(items, key=lambda i: i.date):
        out.setdefault(counterparty(i.address), i.date)
    return out


def responses(box: I.Mailbox) -> list[Response]:
    naming, from_party, failures = defaultdict(list), defaultdict(list), {}
    for r in box.received:
        from_party[counterparty(r.address)].append(r)
        for ref in r.refs:
            naming[ref].append(r)
        if r.failure and r.failure.action in ("failed", None) and r.failure.original_id:
            failures.setdefault(r.failure.original_id, r.date)
    out = []
    for s in box.sent:
        if not s.to:
            continue
        parties = {counterparty(a) for a in s.to}
        theirs = [r for p in parties for r in from_party[p] if r.date >= s.date]
        back = [r for r in naming[s.message_id] if r.date >= s.date] if s.message_id else []
        back += [r for r in theirs if not r.refs and r.kind != "bulk" and len(s.subject) >= SUBJECT_LENGTH and r.subject == s.subject and r.date <= s.date + timedelta(days=PAIR_DAYS)]
        receipts = [r for r in back if r.automatic and r.kind != "delivery notice"]
        tickets, receipt_ids = {t for r in receipts for t in r.tickets}, {r.message_id for r in receipts if r.message_id}
        back += [r for r in theirs if r.tickets & tickets or r.refs & receipt_ids]
        out.append(Response(s, parties, _first(r for r in back if not r.automatic), _first(receipts), failures.get(s.message_id)))
    return out


def response_rows(box: I.Mailbox, found: list[Response]) -> list[dict]:
    return [{"date": r.sent.date.isoformat(), "message_id": r.sent.message_id, "to": sorted(r.parties), "starts_conversation": not r.sent.refs,
             "asks": r.sent.asks, "outcome": r.outcome(), "answered_by": sorted(r.answers),
             "days_to_answer": days(r.sent.date, min(r.answers.values(), default=None)),
             "days_to_first_automatic": days(r.sent.date, min(r.receipts.values(), default=None)),
             "days_waiting": None if r.answers else days(r.sent.date, box.last)} for r in found]


RESPONSE_COLUMNS = ["date", "message_id", "to", "starts_conversation", "asks", "outcome", "answered_by", "days_to_answer",
                    "days_to_first_automatic", "days_waiting"]
ENGAGEMENT_COLUMNS = ["counterparty", "engagement", "you_sent", "you_asked", "they_answered", "asked_and_answered", "automatic_only",
                      "delivery_failed", "no_response", "their_median_days", "they_wrote_personal", "you_answered", "your_median_days",
                      "their_automatic", "their_bulk", "first_contact", "last_contact"]


def engagement_rows(box: I.Mailbox, found: list[Response]) -> list[dict]:
    """One row for each counterparty. The word is a description of the counts beside it, not a score."""
    ours, answered_ids = defaultdict(list), {}
    for r in found:
        for p in r.parties:
            ours[p].append(r)
    for s in box.sent:
        for ref in s.refs:
            answered_ids.setdefault(ref, s.date)          # box.sent is in date order, so this is the first
    theirs = defaultdict(list)
    for i in box.received:
        theirs[counterparty(i.address)].append(i)
    rows = []
    for party in sorted({p for p in (*ours, *theirs) if p}):
        sent, got = ours[party], theirs[party]
        waits = [days(r.sent.date, r.answers[party]) for r in sent if party in r.answers]
        personal = [i for i in got if i.kind == "personal"]
        replied = [days(i.date, answered_ids[i.message_id]) for i in personal if i.message_id and i.message_id in answered_ids]
        rest = [r for r in sent if party not in r.answers]
        dates = [r.sent.date for r in sent] + [i.date for i in got]
        word = ("two-way" if waits and replied else "they answer you" if waits else "you answer them" if replied else
                "you write, no answer" if sent else "they write to you" if personal else "automatic or bulk only")
        rows.append({"counterparty": party, "engagement": word, "you_sent": len(sent), "you_asked": sum(r.sent.asks != "no" for r in sent),
                     "they_answered": len(waits), "asked_and_answered": sum(party in r.answers and r.sent.asks != "no" for r in sent),
                     "automatic_only": sum(party in r.receipts for r in rest),
                     "delivery_failed": sum(bool(r.failed) and party not in r.receipts for r in rest),
                     "no_response": sum(not r.failed and party not in r.receipts for r in rest),
                     "their_median_days": round(median(waits), 1) if waits else None, "they_wrote_personal": len(personal), "you_answered": len(replied),
                     "your_median_days": round(median(replied), 1) if replied else None, "their_automatic": sum(i.automatic for i in got),
                     "their_bulk": sum(i.kind == "bulk" for i in got), "first_contact": f"{min(dates):%Y-%m-%d}", "last_contact": f"{max(dates):%Y-%m-%d}"})
    order = {"two-way": 0, "they answer you": 1, "you answer them": 2, "you write, no answer": 3, "they write to you": 4}
    return sorted(rows, key=lambda r: (order.get(r["engagement"], 5), -r["they_answered"] - r["you_answered"], -r["you_sent"], r["counterparty"]))
