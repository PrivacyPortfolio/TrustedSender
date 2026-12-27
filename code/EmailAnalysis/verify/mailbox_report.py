#!/usr/bin/env python3
"""Test every email in a mail export, whoever it is from. No AI is involved, and nothing leaves the machine without --live.

    python mailbox_report.py mail.mbox folder ... --me you@example.org ... --out FOLDER [--live] [--alias addr ...]

Writes to FOLDER:
  emails.csv      one row for each email you received, spam included: its kind, and every v2 factor with its label. The
                  factors about earlier mail use only what had arrived by that email's date
  responses.csv   one row for each message you sent: whether it asks something, what came back, and how soon
  engagement.csv  one row for each counterparty: who writes, who answers and how soon, in both directions

The files hold addresses, dates and ids, and no subject, body text or link. For con-ask they say only that something is
asked. message_sha256 is of the message as the export holds it, which can differ from a copy saved another way.

When an email comes from a service that sends for others (a webinar, a calendar, a mailer) or from a domain that has not
written before, seems_to_be_for names the organization it looks like it is for. That is a guess, never proof.

A delivery notice is compared with your sent mail:
  yours           it is about a message in your sent mail
  not in sent     it is about a message your sent mail does not hold: sent from elsewhere, sent by someone else in your
                  name, or missing from the export
  cannot tell     it does not say which message it is about

--live asks DNS, Spamhaus and the domain registry about every sender's domain, once for each.
"""
from __future__ import annotations

import argparse
import csv
import os
import sys
import time
from collections import Counter
from email import policy
from email.parser import BytesParser

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import checks as C  # noqa: E402
import factor_tests as F  # noqa: E402
import history_checks as H  # noqa: E402
import live_checks as L  # noqa: E402
import mailbox_index as I  # noqa: E402
import responses  # noqa: E402
from dnsutil import Dns  # noqa: E402
from factors import FACTORS  # noqa: E402
from mbox_sender_analysis import get_address, get_date, is_spam, message_kind, read_messages  # noqa: E402
from sender_org_inference import organization_behind, registrable_domain  # noqa: E402

EMAIL_COLUMNS = ["date", "from_address", "from_domain", "kind", "spam", "delivery_action", "delivery_status", "delivery_about",
                 "seems_to_be_for", "seems_to_be_for_domain", "seems_to_be_for_known", "seems_to_be_for_confidence", "seems_to_be_for_clues",
                 "message_id", "message_sha256"]


class Once:
    """Asks each question of a lookup object once and remembers the answer, or the failure."""

    def __init__(self, target, pause: float = 0):
        self._target, self._pause, self._known = target, pause, {}

    def __getattr__(self, name):
        method = getattr(self._target, name)

        def ask(*args):
            key = (name, *args)
            if key not in self._known:
                try:
                    self._known[key] = (True, method(*args))
                except Exception as exc:
                    self._known[key] = (False, exc)
                time.sleep(self._pause)
            ok, value = self._known[key]
            if ok:
                return value
            raise value
        return ask


def cell(value) -> str:
    """Text a spreadsheet will not run: an address is the sender's to choose, and can start like a formula."""
    text = "" if value is None else ("yes" if value else "no") if isinstance(value, bool) else "; ".join(value) if isinstance(value, list) else str(value)
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


def write_csv(path: str, columns: list, rows: list) -> None:
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(columns)
        writer.writerows([cell(r.get(c)) for c in columns] for r in rows)


def about(failure, box) -> str:
    if failure.original_id is None:
        return "cannot tell"
    return "yours" if failure.original_id in box.sent_ids else "not in sent"


def email_row(raw: bytes, head, box, dns=None, rdap=None, aliases=()) -> tuple[dict, list]:
    """(the row, the factors whose test broke on this message)."""
    address, date = get_address(head, "From")[0] or "", get_date(head)
    domain = registrable_domain(address.rpartition("@")[2])
    kind = message_kind(head)
    row = {"date": date.isoformat() if date else None, "from_address": address, "from_domain": domain, "kind": kind, "spam": is_spam(head),
           "message_id": I.message_id(head), "message_sha256": F.V.message_sha256(raw)}
    if kind == "delivery notice":
        failure = I.read_failure(raw)
        row.update(delivery_action=failure.action, delivery_status=failure.status, delivery_about=about(failure, box))
    parsed = C.Parsed(raw, dns=dns)
    known = {d for d, first in box.first_from.items() if date and first < date}
    known |= {d for d, items in box.sent_to.items() if date and items[0].date < date}
    try:
        behind = organization_behind(parsed, known, {a.rpartition("@")[2] for a in box.me})
    except Exception:
        behind = None
    if behind:
        row.update(seems_to_be_for=behind.organization, seems_to_be_for_domain=behind.domain, seems_to_be_for_known=behind.known,
                   seems_to_be_for_confidence=behind.confidence, seems_to_be_for_clues=behind.clues)
    history = H.History((), domain, aliases=aliases, mailbox=box, until=date) if date else None
    parsed.src, broken = C.Sources(history, rdap, aliases=tuple(aliases)), []
    for fid in FACTORS:
        try:
            found = F.finding(fid, parsed)
        except Exception:                       # one odd message must not stop the run
            broken.append(fid)
            found = {"value": None, "label": "Test failed"}
        row[fid] = "yes" if fid == "con-ask" and found["value"] else found["value"]
        row[f"{fid} label"] = found["label"]
    return row, broken


def email_rows(paths, box, dns=None, rdap=None, aliases=()) -> tuple[list, Counter]:
    rows, broken, seen, parser = [], Counter(), set(), BytesParser(policy=policy.compat32)
    for raw in read_messages(paths):
        head = parser.parsebytes(raw, headersonly=True)
        mid = I.message_id(head)
        if (mid and mid in seen) or box.is_mine(head):
            continue
        seen.add(mid)
        row, failed = email_row(raw, head, box, dns, rdap, aliases)
        rows.append(row)
        broken.update(failed)
    return sorted(rows, key=lambda r: r["date"] or ""), broken


def main(argv=None, *, dns=None, rdap=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("mail", nargs="+", help="mbox files, or folders of .mbox and .eml files")
    ap.add_argument("--me", nargs="+", required=True, help="your own addresses")
    ap.add_argument("--out", required=True, help="an existing folder for the CSV files; keep it outside the repo")
    ap.add_argument("--live", action="store_true", help="also ask DNS, Spamhaus and the domain registry about each sender's domain")
    ap.add_argument("--alias", nargs="*", default=[], help="addresses you gave to one sender only")
    a = ap.parse_args(argv)
    if not os.path.isdir(a.out):
        print(f"error: no such folder: {a.out}", file=sys.stderr)
        return 2
    if a.live:
        dns, rdap = Once(dns or Dns()), Once(rdap or L.Rdap(), pause=1)
    else:
        dns = rdap = None
    try:
        box = I.Mailbox(a.mail, a.me)
        rows, broken = email_rows(a.mail, box, dns, rdap, a.alias)
        write_csv(os.path.join(a.out, "emails.csv"), EMAIL_COLUMNS + [c for fid in FACTORS for c in (fid, f"{fid} label")], rows)
        write_csv(os.path.join(a.out, "responses.csv"), responses.RESPONSE_COLUMNS, responses.response_rows(box, box.responses()))
        engagement = responses.engagement_rows(box, box.responses())
        write_csv(os.path.join(a.out, "engagement.csv"), responses.ENGAGEMENT_COLUMNS, engagement)
    except OSError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(f"{len(rows)} emails received, {len(box.sent)} sent")
    for kind, n in Counter(r["kind"] for r in rows).most_common():
        print(f"  {kind:<16}{n}")
    for what, n in Counter(r["delivery_about"] for r in rows if r.get("delivery_action") in ("failed", None) and r.get("delivery_about")).most_common():
        print(f"  delivery failures, {what}: {n}")
    outcomes = Counter((r.sent.asks != "no", r.outcome()) for r in box.responses())
    for asked, label in ((True, "messages you sent that ask something"), (False, "other messages you sent")):
        print(f"{label}: " + ", ".join(f"{o} {outcomes[asked, o]}" for o in responses.OUTCOMES))
    print("counterparties: " + ", ".join(f"{word} {n}" for word, n in Counter(r["engagement"] for r in engagement).most_common()))
    for fid, n in broken.most_common():
        print(f"  the {fid} test broke on {n} email(s); they are marked Test failed", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
