"""trust_classifier.py -- judge one received message: allow, hold or block.

    decision = classify(raw_message_bytes, lists, own_domains=["example.org"])

A pure function of the message, the lists and DNS (for DKIM keys). It reads no S3, writes no event and holds no state; the
step that fetches the message and logs MessageClassified calls it (BACKLOG 19, 33). A classification never deletes anything.

The rules, in order:
  1. The From header must hold exactly one usable address, else HOLD (no-usable-from).
  2. Lists: the most specific level that matches the sender decides. An address entry beats a domain entry; at the same
     level a block beats an allow. Entries past their expires_at are ignored. A domain entry matches only that domain unless
     it was added with include_subdomains.
  3. A block needs no authentication: BLOCK.
  4. An allow counts only if a DKIM signature verifies AND its domain (d=) is the From domain or a parent of it
     (relaxed alignment). Otherwise HOLD (allowed-sender-unauthenticated).
  5. Nothing on the lists: the owner's own domains are allowed only when authenticated the same way
     (own-domain-authenticated), else HOLD (own-domain-unauthenticated). Everyone else is HOLD (not-on-allow-list).

Hold is the default: an unknown, unsigned or unaligned message waits for a person or a later decision. SPF is not
evaluated here; the gate's own verdicts are recorded on EmailReceived. Needs dkimpy (and dnspython for live DNS).
Addresses are matched as ASCII; internationalized addresses are held.
"""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from email import policy
from email.message import Message
from email.parser import BytesParser
from email.utils import getaddresses

import dkim

ALLOW, HOLD, BLOCK = "allow", "hold", "block"
ACTIONS = (ALLOW, BLOCK)          # what a list entry may say; HOLD is what happens when nothing says otherwise
KINDS = ("address", "domain")
MAX_SIGNATURES = 5               # a message can carry many; checking them all is a way to burn time

# One approved sentence per reason code; the code is what is logged and compared, the sentence is for people.
REASONS = {
    "allowed": "sender on allow list and authenticated",
    "allowed-sender-unauthenticated": "sender on allow list but not authenticated",
    "blocked": "sender on block list",
    "good-standing": "a TrustedSender in good standing, and authenticated",
    "good-standing-unauthenticated": "the address of a TrustedSender in good standing, but not authenticated: it may be forged",
    "closed-by-complaint": "a phishing complaint about this address was upheld",
    "own-domain-authenticated": "own domain and authenticated",
    "own-domain-unauthenticated": "own domain but not authenticated",
    "not-on-allow-list": "sender not on allow list",
    "no-usable-from": "no usable From address",
    "virus-check": "the virus check failed",                                     # these three: classify_step
    "virus-check-unfinished": "there is no result from the virus check",
    "unreadable": "not all of it could be read: encrypted, damaged or too large",
}

_LABEL = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")
_LOCAL = re.compile(r"^[a-z0-9!#$%&'*+/=?^_`{|}~.-]{1,64}$")


def normalize(kind: str, value: str) -> str:
    """The stored, compared form of an address or domain. Raises ValueError for anything that is not one."""
    if kind not in KINDS:
        raise ValueError(f"kind must be one of {KINDS}")
    text = (value or "").strip().lower()
    if not text.isascii():
        raise ValueError(f"{kind} must be ASCII")
    domain = text
    if kind == "address":
        local, at, domain = text.rpartition("@")
        if not at or not _LOCAL.match(local) or local.startswith(".") or local.endswith(".") or ".." in local:
            raise ValueError(f"not an address: {value!r}")
    labels = domain.split(".")
    if len(domain) > 253 or len(labels) < 2 or not all(_LABEL.match(l) for l in labels):
        raise ValueError(f"not a domain name: {value!r}")
    return text


@dataclass(frozen=True)
class Entry:
    action: str
    kind: str
    value: str
    reason: str
    added_by: str
    include_subdomains: bool = False
    expires_at: str | None = None

    def expired(self, now: datetime) -> bool:
        if not self.expires_at:
            return False
        when = datetime.fromisoformat(self.expires_at)
        return (when if when.tzinfo else when.replace(tzinfo=timezone.utc)) <= now

    def matches(self, address: str, domain: str, above=()) -> bool:
        """All three as the lists write them. above: the domains that this one is under."""
        if self.kind == "address":
            return self.value == address
        return domain == self.value or (self.include_subdomains and self.value in above)


class TrustLists:
    """The allow and block entries. sha256() identifies exactly what a decision was made with."""

    def __init__(self, written=None):
        """written(kind, value): how a list writes an address or a domain. The real ones keep keyed hashes (policy_lists.py), so an entry can be
        found for a message and not be read. Without it they are written as they are."""
        self._entries: dict[tuple, Entry] = {}
        self._written = written or (lambda kind, value: value)

    def add_written(self, action: str, kind: str, value: str, **more) -> Entry:
        """An entry that is written that way already."""
        return self._add(action, kind, value, **more)

    def matching(self, address: str, domain: str) -> list[Entry]:
        labels = domain.split(".")
        above = {self._written("domain", ".".join(labels[n:])) for n in range(1, len(labels) - 1)}
        names = self._written("address", address), self._written("domain", domain), above
        return [e for e in self.entries() if e.matches(*names)]

    def add(self, action: str, kind: str, value: str, *, reason: str, added_by: str,
            include_subdomains: bool = False, expires_at: str | None = None) -> Entry:
        return self._add(action, kind, self._written(kind, normalize(kind, value)), reason=reason, added_by=added_by,
                         include_subdomains=include_subdomains, expires_at=expires_at)

    def _add(self, action, kind, value, *, reason, added_by, include_subdomains=False, expires_at=None) -> Entry:
        if action not in ACTIONS:
            raise ValueError(f"action must be one of {ACTIONS}")
        if not reason or not added_by:
            raise ValueError("every entry needs a reason and who added it")
        if include_subdomains and kind != "domain":
            raise ValueError("include_subdomains applies to domain entries only")
        if expires_at:
            datetime.fromisoformat(expires_at)
        entry = Entry(action, kind, value, reason, added_by, bool(include_subdomains), expires_at or None)
        self._entries[(action, kind, entry.value)] = entry
        return entry

    def entries(self) -> list[Entry]:
        return [self._entries[k] for k in sorted(self._entries)]

    def rows(self) -> list[list]:
        """The entries in the order and form that sha256() hashes, so a stored copy can be checked against a hash."""
        return [[e.action, e.kind, e.value, e.include_subdomains, e.expires_at, e.reason, e.added_by] for e in self.entries()]

    def sha256(self) -> str:
        return hashlib.sha256(json.dumps(self.rows(), separators=(",", ":"), ensure_ascii=True).encode()).hexdigest()


@dataclass(frozen=True)
class Decision:
    action: str
    reason_code: str
    dkim_summary: str
    matched: Entry | None = None

    @property
    def reason(self) -> str:
        return REASONS[self.reason_code]

    def evidence(self) -> dict:
        """What may be logged: no address, no domain, no entry."""
        return {"action": self.action, "reasonCode": self.reason_code}


CLOSED = Decision(BLOCK, "closed-by-complaint", "not checked")      # for whoever keeps the complaints (classify_step); no list changes it


def _from_address(msg: Message) -> tuple[str, str] | None:
    headers = msg.get_all("From", [])
    if len(headers) != 1:
        return None
    found = [a for _, a in getaddresses([str(headers[0])]) if a]
    if len(found) != 1:
        return None
    try:
        address = normalize("address", found[0])
    except ValueError:
        return None
    return address, address.rpartition("@")[2]


def sender_address(raw: bytes) -> str | None:
    """The one usable From address of a message, in stored form, or None. The rule classify() applies."""
    sender = _from_address(BytesParser(policy=policy.default).parsebytes(raw, headersonly=True))
    return sender[0] if sender else None


def _aligned(signing_domain: str, from_domain: str) -> bool:
    return from_domain == signing_domain or from_domain.endswith("." + signing_domain)


def authenticate(raw: bytes, from_domain: str, dnsfunc=None) -> tuple[bool, str]:
    """Does any DKIM signature verify and align with the From domain? Returns (yes, a summary with no addresses)."""
    kwargs = {"dnsfunc": dnsfunc} if dnsfunc else {}
    try:
        headers, _ = dkim.rfc822_parse(raw)
    except Exception:  # a message dkimpy cannot even split into headers and body
        return False, "fail: unparseable message"
    signatures = [value for name, value in headers if name.lower() == b"dkim-signature"][:MAX_SIGNATURES]
    if not signatures:
        return False, "none: no DKIM signature"
    notes, unaligned = [], []
    for idx, value in enumerate(signatures):
        tags = dkim.util.parse_tag_value(value)
        domain = tags.get(b"d", b"").decode("ascii", "replace").strip().lower()
        try:
            ok = dkim.DKIM(raw).verify(idx, **kwargs)
        except dkim.DKIMException as exc:
            ok, note = False, f"fail (d={domain}): {type(exc).__name__}"
        except Exception as exc:  # DNS trouble and the like: not authenticated, so held
            ok, note = False, f"fail (d={domain}): {type(exc).__name__}"
        else:
            note = f"pass (d={domain})" if ok else f"fail (d={domain}): signature did not verify"
        if ok and _aligned(domain, from_domain):
            return True, f"pass (d={domain}), aligned with From"
        if ok:
            unaligned.append(domain)
        notes.append(note)
    if unaligned:
        return False, f"pass (d={unaligned[0]}) but not aligned with From"
    return False, notes[0]


def _listed(lists: TrustLists, address: str, domain: str, now: datetime) -> Entry | None:
    live = [e for e in lists.matching(address, domain) if not e.expired(now)]
    for level in ("address", "domain"):
        at_level = [e for e in live if e.kind == level]
        if at_level:
            return next((e for e in at_level if e.action == BLOCK), at_level[0])
    return None


def in_good_standing(raw: bytes, address: str, dnsfunc=None) -> Decision:
    """For the address of a TrustedSender in good standing, which is never locked out: no list and no complaint is asked. What is really theirs
    is allowed. What may be forged is held, for a person to look at. Nothing is blocked."""
    authenticated, summary = authenticate(raw, address.rpartition("@")[2], dnsfunc)
    return Decision(ALLOW, "good-standing", summary) if authenticated else Decision(HOLD, "good-standing-unauthenticated", summary)


def classify(raw: bytes, lists: TrustLists, own_domains=(), dnsfunc=None, now: datetime | None = None) -> Decision:
    now = now or datetime.now(timezone.utc)
    msg = BytesParser(policy=policy.default).parsebytes(raw, headersonly=True)
    sender = _from_address(msg)
    if sender is None:
        return Decision(HOLD, "no-usable-from", "not checked")
    address, domain = sender
    entry = _listed(lists, address, domain, now)
    if entry and entry.action == BLOCK:
        return Decision(BLOCK, "blocked", "not checked", entry)
    authenticated, summary = authenticate(raw, domain, dnsfunc)
    if entry:   # an allow entry
        return Decision(ALLOW if authenticated else HOLD, "allowed" if authenticated else "allowed-sender-unauthenticated", summary, entry)
    own = [normalize("domain", d) for d in own_domains]
    if any(_aligned(d, domain) for d in own):
        return Decision(ALLOW if authenticated else HOLD,
                        "own-domain-authenticated" if authenticated else "own-domain-unauthenticated", summary)
    return Decision(HOLD, "not-on-allow-list", summary)
