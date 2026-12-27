#!/usr/bin/env python3
"""
mbox_sender_analysis.py

Parses exported mbox files (Gmail Takeout, ProtonMail export, etc.) and
builds a per-sender decision-factors report, for use BEFORE sending
ChangeOfAddress notifications during domain migration — i.e. the
"Move & Lose" gate: senders who don't clear the bar don't get notified
of your new address.

SCOPE / LIMITATIONS (read before trusting the output)
--------------------------------------------------------
This works ONLY from what's already present in stored headers. It does
NOT and CANNOT do:
  - Live SPF/DKIM/DMARC re-verification (the DNS state at send time is
    gone; you're trusting whatever verdict, if any, was stamped into
    Authentication-Results by the receiving mail system at the time)
  - Live TLS/MTA-STS/DNSSEC checks (no live connection possible)
  - Reputation lookups (Spamhaus/Talos/etc. — those reflect present-day
    state, not historical, and querying them per-sender at export scale
    would need a separate rate-limited pass, not included here)

What it CAN do reliably from static headers:
  - Parse whatever Authentication-Results verdict was stamped, if any
    (different providers stamp this differently or not at all — treat
    absence as "unknown", never as "fail")
  - Detect no-reply patterns, Precedence: bulk, List-Unsubscribe presence
  - Detect Reply-To vs From mismatches
  - Detect whether YOU (the mailbox owner) ever sent a message to this
    address — i.e. actual bidirectional engagement, not just inferred
    reachability. This is the strongest signal available from an export
    and is added specifically because it doesn't require guessing.
  - Aggregate frequency and recency per sender across the whole mailbox

Everything this script outputs is DATA-tier or a simple count-based
aggregate of DATA. It does not generate INFERENCE-tier prose — that's
a separate step you or a downstream process should apply deliberately,
not something to bake into a bulk automated pass silently.

USAGE
-----
    python3 mbox_sender_analysis.py path/to/export.mbox --out report.json --csv report.csv

    Multiple mbox files (e.g. one per provider) can be merged:
    python3 mbox_sender_analysis.py gmail.mbox proton.mbox --out combined.json --csv combined.csv
"""

import argparse
import csv
import datetime
import email.utils
import json
import mailbox
import os
import re
import sys
from collections import Counter, defaultdict
from email.header import decode_header, make_header
from email.parser import BytesHeaderParser

from sender_org_inference import infer_organization, registrable_domain


# The name must stand alone: Google's "gateway.spf=pass" says a message came through a gateway the owner configured, not
# that SPF passed.
AUTH_RESULT_RE = {
    "spf": re.compile(r"(?<![\w.-])spf\s*=\s*(\w+)", re.IGNORECASE),
    "dkim": re.compile(r"(?<![\w.-])dkim\s*=\s*(\w+)", re.IGNORECASE),
    "dmarc": re.compile(r"(?<![\w.-])dmarc\s*=\s*(\w+)", re.IGNORECASE),
}

NOREPLY_PATTERN = re.compile(r"no.?reply|do.?not.?reply|donotreply", re.IGNORECASE)


# Anyone can have an address at these, so writing to one address there says nothing about the others.
SHARED_MAIL_DOMAINS = {
    "gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "live.com", "msn.com", "yahoo.com", "aol.com",
    "icloud.com", "me.com", "proton.me", "protonmail.com", "comcast.net",
}


def header_text(msg, name: str) -> str:
    """One header as text, or "". A header with raw non-English bytes is not a str in Python, and an encoded one
    (=?utf-8?...?=) has to be decoded before its words can be compared."""
    raw = msg.get(name)
    if raw is None:
        return ""
    try:
        return str(make_header(decode_header(raw)))
    except (LookupError, UnicodeError, ValueError):
        return str(raw)


def addresses(msg, *headers) -> set:
    """Every address in these headers, not only the first."""
    pairs = email.utils.getaddresses([str(v) for h in headers for v in msg.get_all(h, [])])
    return {a.strip().lower() for _, a in pairs if "@" in a}


def read_messages(paths):
    """The raw bytes of each message in mbox files, or in folders of .mbox and .eml files. Raises OSError for a path that
    is not there: mailbox.mbox would create an empty file instead."""
    for path in paths:
        if os.path.isdir(path):
            for folder, _, names in os.walk(path):
                for name in sorted(names):
                    if name.lower().endswith(".eml"):
                        with open(os.path.join(folder, name), "rb") as f:
                            yield f.read()
                    elif name.lower().endswith(".mbox"):
                        yield from read_messages([os.path.join(folder, name)])
        elif os.path.isfile(path):
            box = mailbox.mbox(path, create=False)
            try:
                for key in box.iterkeys():
                    yield box.get_bytes(key)
            finally:
                box.close()
        else:
            raise OSError(f"no such mailbox file or folder: {path}")


def parse_auth_results(msg) -> dict:
    """Extract whatever SPF/DKIM/DMARC verdicts are present in any
    Authentication-Results header. Providers vary in whether/how they
    stamp this; absence means 'unknown', not 'fail'."""
    results = {"spf": None, "dkim": None, "dmarc": None}
    for header_value in map(str, msg.get_all("Authentication-Results", [])[:1]):   # lower ones can be the sender's own
        for key, pattern in AUTH_RESULT_RE.items():
            match = pattern.search(header_value)
            if match and results[key] is None:
                results[key] = match.group(1).lower()
    return results


def get_address(msg, header_name: str):
    raw = str(msg.get(header_name) or "")
    if not raw:
        return None, None
    _, addr = email.utils.parseaddr(raw)
    addr = addr.lower().strip()
    domain = addr.split("@")[-1] if "@" in addr else None
    return addr or None, domain


def get_date(msg):
    raw = str(msg.get("Date") or "")
    if not raw:
        return None
    try:
        dt = email.utils.parsedate_to_datetime(raw)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=datetime.timezone.utc)
        return dt
    except (TypeError, ValueError, OverflowError):
        return None


def gmail_labels(msg) -> set:
    """The labels Takeout gives a message. A label with a comma in it is quoted."""
    text = " ".join(header_text(msg, "X-Gmail-Labels").split())
    return {label.strip() for row in csv.reader([text], skipinitialspace=True) for label in row} - {""}


def is_spam(msg) -> bool:
    """The mailbox provider filed it as spam, so its From may be forged. Trash is not spam: owners delete real mail."""
    folder = header_text(msg, "X-Source-Folder")
    return "Spam" in gmail_labels(msg) or bool(re.search(r"\b(?:spam|junk)\b", folder, re.IGNORECASE))


KINDS = ("personal", "bulk", "service notice", "auto-reply", "delivery notice")
AUTOMATIC_KINDS = ("service notice", "auto-reply", "delivery notice")


def message_kind(msg) -> str:
    """What sort of message the headers say this is. "personal" means only that nothing marks it as another kind."""
    content_type = header_text(msg, "Content-Type").lower()
    local = (get_address(msg, "From")[0] or "").partition("@")[0]
    auto = header_text(msg, "Auto-Submitted").strip().lower()
    if local == "mailer-daemon" or ("multipart/report" in content_type and "delivery-status" in content_type):
        return "delivery notice"
    if auto.startswith("auto-replied") or "disposition-notification" in content_type or msg.get("X-Autoreply") or msg.get("X-Autorespond"):
        return "auto-reply"
    if msg.get("List-Unsubscribe") or msg.get("List-Id") or header_text(msg, "Precedence").strip().lower() in ("bulk", "list", "junk"):
        return "bulk"
    if (auto and not auto.startswith("no")) or NOREPLY_PATTERN.search(local):
        return "service notice"
    return "personal"


def is_sent_message(msg) -> bool:
    """Best-effort detection of whether a message was SENT by the mailbox
    owner rather than received. Checks two independent signals depending
    on the export source:
      - X-Gmail-Labels: stamped by Gmail Takeout exports
      - X-Source-Folder: stamped by imap_to_mbox.py for IMAP exports
        (Comcast, ProtonMail, etc.), set to the actual IMAP folder name
    Falls back to None (unknown) rather than guessing wrong if neither
    signal is present."""
    labels = gmail_labels(msg)
    if "Sent" in labels:
        return True
    if "Inbox" in labels or "Received" in labels:
        return False

    source_folder = header_text(msg, "X-Source-Folder")
    if source_folder:
        # Case-insensitive match against common "sent" folder naming
        # conventions across providers (Sent, Sent Items, Sent Mail, etc.)
        if re.search(r"(?:^|[^a-z])sent(?:$|[^a-z]|items|mail|messages)", source_folder, re.IGNORECASE):
            return True
        # Anything else with an X-Source-Folder value is a real IMAP
        # folder that isn't a sent folder — treat as received.
        return False

    return None  # unknown — neither signal present


def analyze_mbox(paths, me=()):
    """(senders by address, messages read, messages with no From). `me` is the owner's addresses, for mail that carries
    neither of the signals is_sent_message knows. A message found twice, by its Message-ID, is counted once."""
    # sender_key (address) -> aggregate record
    senders = defaultdict(lambda: {
        "address": None,
        "domain": None,
        "message_count": 0,
        "first_seen": None,
        "last_seen": None,
        "auth_spf_seen": Counter(),
        "auth_dkim_seen": Counter(),
        "auth_dmarc_seen": Counter(),
        "reply_to_mismatch_count": 0,
        "precedence_bulk_count": 0,
        "list_unsubscribe_present_count": 0,
        "bulk_count": 0,
        "noreply_address_count": 0,
        "spam_count": 0,           # filed as spam: not in message_count or any other figure
        "sent_to_address_count": 0,
        "sent_to_domain_count": 0,
        "subjects_sample": [],
    })
    me = {a.lower() for a in me}
    sent_to_address, sent_to_domain = Counter(), Counter()
    seen, total_messages, unparsed = set(), 0, 0
    parser = BytesHeaderParser()

    for raw in read_messages(paths):
        msg = parser.parsebytes(raw)
        message_id = str(msg.get("Message-ID") or "").strip()
        if message_id and message_id in seen:
            continue
        seen.add(message_id)
        total_messages += 1

        from_addr, from_domain = get_address(msg, "From")
        if is_sent_message(msg) or from_addr in me:
            to = addresses(msg, "To", "Cc", "Bcc")
            sent_to_address.update(to)
            sent_to_domain.update({registrable_domain(a.rpartition("@")[2]) for a in to})
            continue  # the owner's own messages are not sender stats
        if not from_addr:
            unparsed += 1
            continue

        rec = senders[from_addr]
        rec["address"] = from_addr
        rec["domain"] = from_domain
        if is_spam(msg):
            rec["spam_count"] += 1
            continue
        rec["message_count"] += 1

        date = get_date(msg)
        if date:
            if rec["first_seen"] is None or date < rec["first_seen"]:
                rec["first_seen"] = date
            if rec["last_seen"] is None or date > rec["last_seen"]:
                rec["last_seen"] = date

        for name, verdict in parse_auth_results(msg).items():
            if verdict:
                rec[f"auth_{name}_seen"][verdict] += 1

        reply_to_addr, _ = get_address(msg, "Reply-To")
        if reply_to_addr and reply_to_addr != from_addr:
            rec["reply_to_mismatch_count"] += 1

        old_bulk = header_text(msg, "Precedence").strip().lower() in ("bulk", "list", "junk")
        unsubscribe = bool(msg.get("List-Unsubscribe"))
        rec["precedence_bulk_count"] += old_bulk
        rec["list_unsubscribe_present_count"] += unsubscribe
        rec["bulk_count"] += old_bulk or unsubscribe

        if NOREPLY_PATTERN.search(from_addr):
            rec["noreply_address_count"] += 1

        subject = header_text(msg, "Subject")
        if subject and len(rec["subjects_sample"]) < 3:
            rec["subjects_sample"].append(subject)

    for address, rec in senders.items():
        domain = registrable_domain(rec["domain"] or "")
        rec["sent_to_address_count"] = sent_to_address[address]
        rec["sent_to_domain_count"] = sent_to_address[address] if domain in SHARED_MAIL_DOMAINS else sent_to_domain[domain]
    return senders, total_messages, unparsed


def build_report(senders: dict):
    report = []
    for addr, rec in senders.items():
        first_seen = rec["first_seen"].isoformat() if rec["first_seen"] else None
        last_seen = rec["last_seen"].isoformat() if rec["last_seen"] else None

        entry = {
            "address": rec["address"],
            "domain": rec["domain"],
            "message_count": rec["message_count"],
            "first_seen": first_seen,
            "last_seen": last_seen,
            "auth_spf_verdicts_seen": sorted(rec["auth_spf_seen"]) or ["unknown"],
            "auth_dkim_verdicts_seen": sorted(rec["auth_dkim_seen"]) or ["unknown"],
            "auth_dmarc_verdicts_seen": sorted(rec["auth_dmarc_seen"]) or ["unknown"],
            "reply_to_mismatch_count": rec["reply_to_mismatch_count"],
            "precedence_bulk_count": rec["precedence_bulk_count"],
            "list_unsubscribe_present_count": rec["list_unsubscribe_present_count"],
            "noreply_address_count": rec["noreply_address_count"],
            "user_ever_sent_to_this_address": rec["sent_to_address_count"] > 0,
            "subjects_sample": rec["subjects_sample"],
            "company_domain": registrable_domain(rec["domain"] or ""),
            "user_ever_sent_to_this_company": rec["sent_to_domain_count"] > 0,
            "bulk_count": rec["bulk_count"],
            "spam_count": rec["spam_count"],
        }

        # Simple, transparent heuristic — NOT a trust determination.
        # Surfaces a starting bucket for human/downstream review only.
        no_reply_ratio = rec["noreply_address_count"] / rec["message_count"] if rec["message_count"] else 0
        bulk_ratio = rec["bulk_count"] / rec["message_count"] if rec["message_count"] else 0

        if rec["sent_to_address_count"]:
            entry["migration_candidate_bucket"] = "notify (bidirectional engagement confirmed)"
        elif not rec["message_count"]:
            entry["migration_candidate_bucket"] = "hold (only seen in spam)"
        elif rec["sent_to_domain_count"]:
            entry["migration_candidate_bucket"] = "notify (you wrote to another address at this company)"
        elif no_reply_ratio > 0.5 or bulk_ratio > 0.5:
            entry["migration_candidate_bucket"] = "hold (one-way/bulk pattern — review before notifying)"
        else:
            entry["migration_candidate_bucket"] = "review (no strong signal either way)"

        report.append(entry)

    report.sort(key=lambda x: x["message_count"], reverse=True)
    return report


def company_summary(senders: dict, domain: str) -> dict:
    """Every address at one company added up. A verdict of "none recorded" is a message whose receiver wrote none."""
    company = registrable_domain(domain.strip().lower().rpartition("@")[2])
    rows = [r for r in senders.values() if registrable_domain(r["domain"] or "") == company]
    total = sum(r["message_count"] for r in rows)
    out = {"company_domain": company, "organization": infer_organization(company)[0], "messages": total,
           "spam_not_counted": sum(r["spam_count"] for r in rows),
           "first": min((r["first_seen"] for r in rows if r["first_seen"]), default=None),
           "last": max((r["last_seen"] for r in rows if r["last_seen"]), default=None),
           "addresses": {r["address"]: r["message_count"] for r in sorted(rows, key=lambda r: -r["message_count"]) if r["message_count"]}}
    for name in ("spf", "dkim", "dmarc"):
        seen = sum((r[f"auth_{name}_seen"] for r in rows), Counter())
        seen["none recorded"] = total - sum(seen.values())
        out[name] = {k: n for k, n in seen.most_common() if n}
    for key in ("bulk_count", "list_unsubscribe_present_count", "reply_to_mismatch_count", "noreply_address_count"):
        out[key] = sum(r[key] for r in rows)
    return out


def print_summary(s: dict, you_wrote: int) -> None:
    def verdicts(v):
        return ", ".join(f"{k} {n}" for k, n in v.items()) or "-"
    days = f"{s['first']:%Y-%m-%d} to {s['last']:%Y-%m-%d}" if s["first"] else "no dates"
    for label, value in (
            ("company", f"{s['company_domain']} ({s['organization'] or 'organization unknown'})"),
            ("messages", f"{s['messages']}, {days}"), ("filed as spam", f"{s['spam_not_counted']} (not counted anywhere else)"),
            ("addresses", ", ".join(f"{a} {n}" for a, n in s["addresses"].items()) or "-"),
            ("you wrote", f"{you_wrote} message(s) to this company"),
            ("bulk mail", f"{s['bulk_count']}, of which {s['list_unsubscribe_present_count']} can be unsubscribed from"),
            ("SPF", verdicts(s["spf"])), ("DKIM", verdicts(s["dkim"])), ("DMARC", verdicts(s["dmarc"])),
            ("other Reply-To", s["reply_to_mismatch_count"]), ("no-reply address", s["noreply_address_count"])):
        line = f"{label:<18}{value}"
        print("".join(c if c.isascii() and c.isprintable() else "?" for c in line))


def write_json(report, path):
    with open(path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2, default=str)


def write_csv(report, path):
    if not report:
        return
    fieldnames = [
        "address", "domain", "message_count", "first_seen", "last_seen",
        "auth_spf_verdicts_seen", "auth_dkim_verdicts_seen", "auth_dmarc_verdicts_seen",
        "reply_to_mismatch_count", "precedence_bulk_count", "list_unsubscribe_present_count",
        "noreply_address_count", "user_ever_sent_to_this_address", "migration_candidate_bucket",
        "company_domain", "user_ever_sent_to_this_company", "bulk_count", "spam_count",
    ]
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames, extrasaction="ignore")
        writer.writeheader()
        for row in report:
            row = dict(row)
            for key in ("auth_spf_verdicts_seen", "auth_dkim_verdicts_seen", "auth_dmarc_verdicts_seen"):
                row[key] = ";".join(row[key])
            writer.writerow(row)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Analyze exported mbox mailboxes for pre-migration TrustedSender gating.")
    parser.add_argument("mbox_files", nargs="+", help="mbox files, or folders of .eml files")
    parser.add_argument("--out", default=None, help="JSON output path (default sender_report.json, or no file with --sender)")
    parser.add_argument("--csv", default=None, help="Optional CSV output path")
    parser.add_argument("--sender", metavar="DOMAIN", help="print one summary of every address at this company")
    parser.add_argument("--me", nargs="*", default=[], help="your own addresses, for mail that has no Gmail labels")
    args = parser.parse_args(argv)

    try:
        senders, total_messages, unparsed = analyze_mbox(args.mbox_files, args.me)
        print(f"Processed {total_messages} messages, {unparsed} had no parseable From address.")
        if args.sender:
            summary = company_summary(senders, args.sender)
            rows = {a: r for a, r in senders.items() if registrable_domain(r["domain"] or "") == summary["company_domain"]}
            if not rows:
                print(f"No mail from {summary['company_domain']}.")
                return 0
            shared = summary["company_domain"] in SHARED_MAIL_DOMAINS
            counts = [r["sent_to_address_count"] if shared else r["sent_to_domain_count"] for r in rows.values()]
            print_summary(summary, sum(counts) if shared else max(counts))
            senders = rows
        report = build_report(senders)
        out = args.out or (None if args.sender else "sender_report.json")
        if out:
            write_json(report, out)
        if args.csv:
            write_csv(report, args.csv)
    except OSError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(f"Unique senders: {len(report)}")
    if out or args.csv:
        print(f"Report written to {' and '.join(p for p in (out, args.csv) if p)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
