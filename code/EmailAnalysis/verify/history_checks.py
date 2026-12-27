"""Checks that need your mail history: mbox files, or folders of .eml files. Nothing leaves the machine.

"The sender" is every address at the same registrable domain as the message's From. Dates are the messages' own Date
headers, which a sender can set. Times are calendar days. A finding is only as complete as the history given.
"""
from __future__ import annotations

from collections import Counter
from datetime import datetime, timedelta, timezone

import checks as C
import message_checks as M
from checks import Obs, Undecided
from mailbox_index import Mailbox
from sender_org_inference import registrable_domain

REPLY_DAYS = 45          # how long a sender gets before silence counts
STOP_DAYS = 21           # how long marketing may continue after a request to stop
WINDOW_DAYS = 90         # the most that is compared before and after a date


class History:
    """The mail to and from one sender. With `until`, only what had arrived by then."""

    def __init__(self, paths, sender: str, me=(), aliases=(), *, mailbox: Mailbox | None = None, until: datetime | None = None):
        box = mailbox or Mailbox(paths, me)
        aliases = {a.lower() for a in aliases}
        by_then = (lambda i: i.date <= until) if until else (lambda i: True)
        self.received = [i for i in box.received_from[sender] if by_then(i)]
        self.sent = [i for i in box.sent_to[sender] if by_then(i)]
        self.domains = {d for d, first in box.first_from.items() if until is None or first <= until}
        self.alias_from = Counter(i.domain for i in box.received if aliases & i.to and by_then(i)) if aliases else Counter()
        self.first, self.last = box.first, min(until, box.last) if until and box.last else box.last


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
    h, when = p.src.history, p.src.event_date or p.src.request_date
    if _need(p):
        return _need(p)
    if when is None:
        return Undecided("needs --event-date: the day you engaged, opted out or anything else changed")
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
    asked = [i for i in h.sent if i.asks != "no"]
    if not asked:
        return Undecided("the history holds no question or request from you to this sender")
    answered = [r for r in asked if any(r.message_id and r.message_id in i.refs and not i.automatic for i in h.received)]
    if answered:
        return Obs(True, why=f"{len(answered)} of {len(asked)} questions or requests have a reply that is not marked automatic")
    if h.last - asked[0].date < timedelta(days=REPLY_DAYS):
        return Undecided(f"no reply yet, and the history ends less than {REPLY_DAYS} days after the request")
    return Obs(False, provable=False, why=f"no reply to {len(asked)} question(s) or request(s) in this history; one sent as a new message would not be seen")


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
    if here["own_health"] and here["marketing"]:
        return Obs(True, provable=False, why=f"this message has both: {', '.join(here['own_health'] + here['marketing'])}", confidence="medium",
                   disprove="reading it: the health wording is not about you")
    past = p.src.history.received if p.src.history else []
    both = sum(bool(i.signals["own_health"] and i.signals["marketing"]) for i in past)
    if both:
        return Obs(True, provable=False, why=f"{both} earlier message(s) have both marketing and wording about your own health", confidence="medium",
                   disprove="reading them: the health wording is not about you")
    return Undecided("no message was found with both marketing and wording about your own health" + ("" if p.src.history else "; --history would look at earlier mail"))


CHECKS = {"beh-freq": beh_freq, "beh-after": beh_after, "beh-reply": beh_reply, "beh-honor": beh_honor, "data-share": data_share,
          "data-merge": data_merge}


def parse_day(text: str) -> datetime:
    return datetime.strptime(text, "%Y-%m-%d").replace(tzinfo=timezone.utc)
