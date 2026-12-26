"""Checks that need your mail history: mbox files, or folders of .eml files. Nothing leaves the machine.

"The sender" is every address at the same registrable domain as the message's From. Dates are the messages' own Date
headers, which a sender can set. Times are calendar days. A finding is only as complete as the history given.
"""
from __future__ import annotations

import mailbox
import os
import re
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from email import policy
from email.parser import BytesParser
from email.utils import getaddresses

import checks as C
import message_checks as M
from checks import Obs, Undecided
from mbox_sender_analysis import get_date, is_sent_message
from sender_org_inference import registrable_domain

REPLY_DAYS = 45          # how long a sender gets before silence counts
STOP_DAYS = 21           # how long marketing may continue after a request to stop
WINDOW_DAYS = 90         # the most that is compared before and after a date
_REQUEST = re.compile(r"\b(opt[ -]?out|unsubscribe|do not (?:sell|share|contact)|delete my|erase my|right to (?:know|limit|delete)"
                      r"|limit the use|CCPA|CPRA|GDPR|my personal (?:information|data))\b", re.I)
_STOP = re.compile(r"\b(opt[ -]?out|unsubscribe|do not (?:sell|share|contact)|delete my|erase my|right to delete)\b", re.I)


@dataclass
class Item:
    date: datetime
    message_id: str
    refs: set = field(default_factory=set)
    signals: dict = field(default_factory=dict)
    request: bool = False
    stop: bool = False
    automatic: bool = False


def _raw_messages(paths):
    for path in paths:
        if os.path.isdir(path):
            for folder, _, names in os.walk(path):
                for name in sorted(names):
                    if name.lower().endswith(".eml"):
                        with open(os.path.join(folder, name), "rb") as f:
                            yield f.read()
        elif os.path.isfile(path):
            box = mailbox.mbox(path, create=False)
            try:
                for key in box.iterkeys():
                    yield box.get_bytes(key)
            finally:
                box.close()
        else:
            raise OSError(f"no such mail history: {path}")


def _domains(msg, *headers) -> set[str]:
    pairs = getaddresses([str(v) for h in headers for v in msg.get_all(h, [])])
    return {registrable_domain(a.rpartition("@")[2]) for _, a in pairs if "@" in a}


def _addresses(msg, *headers) -> set[str]:
    return {a.lower() for _, a in getaddresses([str(v) for h in headers for v in msg.get_all(h, [])]) if a}


class History:
    """One pass over the files, keeping only dates, ids and clues for one sender."""

    def __init__(self, paths, sender: str, me=(), aliases=()):
        me, aliases = {a.lower() for a in me}, {a.lower() for a in aliases}
        self.received, self.sent, self.domains, self.alias_from = [], [], Counter(), Counter()
        self.first = self.last = None
        seen, parser = set(), BytesParser(policy=policy.compat32)
        for raw in _raw_messages(paths):
            head = parser.parsebytes(raw, headersonly=True)
            date, mid = get_date(head), str(head.get("Message-ID") or "").strip()
            if date is None or (mid and mid in seen):
                continue
            seen.add(mid)
            self.first, self.last = min(self.first or date, date), max(self.last or date, date)
            frm = _domains(head, "From")
            mine = bool(_addresses(head, "From") & me) or is_sent_message(head) is True
            if not mine:
                self.domains.update(frm)
                if aliases & _addresses(head, "To", "Cc", "Delivered-To", "X-Original-To"):
                    self.alias_from.update(frm)
            if (mine and sender not in _domains(head, "To", "Cc")) or (not mine and sender not in frm):
                continue
            parsed = C.Parsed(raw)
            text = M.body(parsed)
            own = f"{head.get('Subject') or ''} " + re.split(r"\bOn .{5,120} wrote:|-----Original Message-----", text)[0]
            item = Item(date, mid, set(re.findall(r"<[^>]+>", f"{head.get('In-Reply-To') or ''} {head.get('References') or ''}")))
            if mine:
                item.request, item.stop = bool(_REQUEST.search(own)), bool(_STOP.search(own))
                self.sent.append(item)
            else:
                item.signals = M.signals(parsed.msg, text)
                item.automatic = str(head.get("Auto-Submitted") or "no").strip().lower() != "no"
                self.received.append(item)
        self.received.sort(key=lambda i: i.date)
        self.sent.sort(key=lambda i: i.date)


def _need(p):
    if p.src.history is None:
        return Undecided("needs --history: this is about earlier mail")
    if not p.src.history.received and not p.src.history.sent:
        return Undecided("the history holds no mail to or from this sender")
    return None


def beh_freq(p):
    h = p.src.history
    if h is None:
        return _need(p)
    n = len(h.received)
    if not n:
        return Obs(0, why="the history holds no mail from this sender")
    days = max((h.received[-1].date - h.received[0].date).days, 1)
    rate = f", about {n * 30 / days:.1f} in 30 days" if n > 1 and days >= 30 else ""
    return Obs(n, why=f"{h.received[0].date:%Y-%m-%d} to {h.received[-1].date:%Y-%m-%d}{rate}")


def beh_after(p):
    """Compares the number of messages in equal spans before and after the date you engaged or opted out."""
    h, when = p.src.history, p.src.request_date
    if _need(p):
        return _need(p)
    if when is None:
        return Undecided("needs --request-date: the day you engaged or opted out")
    span = min(when - h.first, h.last - when, timedelta(days=WINDOW_DAYS))
    if span < timedelta(days=14):
        return Undecided("the history needs at least 14 days on each side of the date")
    before = sum(when - span <= i.date < when for i in h.received)
    after = sum(when <= i.date <= when + span for i in h.received)
    if before + after < 4:
        return Undecided("too few messages around the date to compare")
    changed = max(before, after) >= 2 * max(min(before, after), 1)
    return Obs(changed, provable=False, why=f"{before} messages in the {span.days} days before, {after} in the {span.days} days after",
               confidence="medium" if before + after >= 10 else "low", disprove="another reason for the change, such as a season or a sale")


def beh_reply(p):
    """A reply is a message from the sender that refers to your request and is not marked automatic."""
    if _need(p):
        return _need(p)
    h = p.src.history
    asked = [i for i in h.sent if i.request]
    if not asked:
        return Undecided("the history holds no privacy request from you to this sender")
    answered = [r for r in asked if any(r.message_id and r.message_id in i.refs and not i.automatic for i in h.received)]
    if answered:
        return Obs(True, why=f"{len(answered)} of {len(asked)} privacy requests have a reply that is not marked automatic")
    if h.last - asked[0].date < timedelta(days=REPLY_DAYS):
        return Undecided(f"no reply yet, and the history ends less than {REPLY_DAYS} days after the request")
    return Obs(False, provable=False, why=f"no reply to {len(asked)} privacy request(s) in this history; one sent as a new message would not be seen")


def beh_honor(p):
    """Only shows whether marketing went on after a request to stop. LIMIT and KNOW leave no such trace."""
    if _need(p):
        return _need(p)
    h, when = p.src.history, p.src.request_date
    when = when or next((i.date for i in h.sent if i.stop), None)
    if when is None:
        return Undecided("no request to stop was found in the history; give its day with --request-date")
    limit = when + timedelta(days=STOP_DAYS)
    late = [i for i in h.received if i.date > limit and i.signals["marketing"]]
    if late:
        return Obs(False, provable=False, why=f"{len(late)} marketing message(s) more than {STOP_DAYS} days after the request of {when:%Y-%m-%d}",
                   confidence="medium", disprove="a later sign-up, or a request about something other than email")
    if h.last < limit + timedelta(days=30):
        return Undecided("the history ends too soon after the request to tell")
    if not any(i.date < when and i.signals["marketing"] for i in h.received):
        return Undecided("there was no marketing before the request, so its absence afterwards shows nothing")
    return Obs(True, provable=False, why=f"no marketing in the history from {STOP_DAYS} days after the request of {when:%Y-%m-%d}",
               confidence="low", disprove="marketing sent to another address; LIMIT and KNOW are not shown by mail")


def data_share(p):
    """Other domains writing to an address you gave only to this sender."""
    if p.src.history is None:
        return _need(p)
    if not p.src.aliases:
        return Undecided("needs --alias: an address you gave to this sender and nobody else")
    ours = registrable_domain(C._from_domain(p) or "")
    others = {d: n for d, n in p.src.history.alias_from.items() if d != ours}
    if not others:
        return Undecided("nobody else wrote to that address in this history, which does not rule out sharing")
    names = ", ".join(sorted(others, key=lambda d: (-others[d], d))[:5])
    return Obs(True, provable=False, why=f"{len(others)} other domain(s) wrote to that address: {names}",
               confidence="medium", disprove="one of them belongs to the sender or works for it, or the address was guessed or leaked")


def data_merge(p):
    here = M.signals(p.msg, M.body(p))
    if here["health"] and here["marketing"]:
        return Obs(True, provable=False, why=f"this message has both: {', '.join(here['health'] + here['marketing'])}", confidence="medium",
                   disprove="reading it: the health wording is not about you")
    past = p.src.history.received if p.src.history else []
    both = sum(bool(i.signals["health"] and i.signals["marketing"]) for i in past)
    if both:
        return Obs(True, provable=False, why=f"{both} earlier message(s) have both health and marketing wording", confidence="medium",
                   disprove="reading them: the health wording is not about you")
    return Undecided("no message was found with both health and marketing wording" + ("" if p.src.history else "; --history would look at earlier mail"))


CHECKS = {"beh-freq": beh_freq, "beh-after": beh_after, "beh-reply": beh_reply, "beh-honor": beh_honor, "data-share": data_share,
          "data-merge": data_merge}


def parse_day(text: str) -> datetime:
    return datetime.strptime(text, "%Y-%m-%d").replace(tzinfo=timezone.utc)
