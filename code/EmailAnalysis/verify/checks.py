"""Checks that need only the message itself. Standard library only. Each returns an Obs or None (cannot decide).

Obs.provable says whether the value can be trusted when it is False: a pixel found proves tracking, none found does
not prove its absence.
"""
from __future__ import annotations

import ipaddress
import os
import re
import sys
from dataclasses import dataclass
from email import policy
from email.parser import BytesParser
from email.utils import getaddresses
from html.parser import HTMLParser
from urllib.parse import urlparse

import spf_eval
from dnsutil import DnsError


@dataclass
class Obs:
    value: object
    provable: bool = True
    why: str = ""                  # what was seen, for a person to read
    confidence: str | None = None  # for an Inferred factor, with what would disprove it
    disprove: str | None = None
    same: object = None            # optional: does a claimed answer say the same? The default is equality

    def agrees(self, answer) -> bool:
        return bool(self.same(answer)) if self.same else answer == self.value


@dataclass
class Undecided:
    """The check ran but could not decide, and says why."""
    reason: str


@dataclass
class Sources:
    """What a check may use besides the message and DNS. Everything is optional."""
    history: object = None         # history_checks.History
    rdap: object = None            # live_checks.Rdap
    request_date: object = None    # the day the owner asked the sender to stop
    aliases: tuple = ()            # addresses given to this sender only
    other_copy: object = None      # Parsed: the same mailing as another address received it
    event_date: object = None      # the day anything else changed; beh-after compares before and after it

    def known_domains(self):
        return self.history.domains if self.history else ()


class Parsed:
    """One message, read once."""

    def __init__(self, raw: bytes, dns=None, ip: str | None = None, helo: str | None = None, src: Sources | None = None):
        self.src = src or Sources()
        self.raw, self.dns, self.ip_override, self.helo_override = raw, dns, ip, helo
        self.msg = BytesParser(policy=policy.default).parsebytes(raw)
        self.html: list[str] = []
        self.text: list[str] = []
        for part in self.msg.walk():
            if part.is_multipart() or part.get_content_disposition() == "attachment":
                continue
            kind = part.get_content_type()
            if kind in ("text/plain", "text/html"):
                try:
                    body = part.get_content()
                except (LookupError, UnicodeError):
                    body = part.get_payload(decode=True).decode("utf-8", "replace")
                (self.html if kind == "text/html" else self.text).append(body)
        headers = "\n".join(f"{k}: {v}" for k, v in self.msg.items())
        stripped = [_Text.strip(h) for h in self.html]
        self.searchable = squash("\n".join([headers, *self.text, *stripped, *self.html]))   # html twice: its text and its markup


def squash(s: str) -> str:
    return re.sub(r"\s+", " ", s).strip()


class _Text(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.out, self._skip = [], 0

    def handle_starttag(self, tag, attrs):
        self._skip += tag in ("script", "style")

    def handle_endtag(self, tag):
        self._skip -= tag in ("script", "style") and self._skip > 0

    def handle_data(self, data):
        if not self._skip:
            self.out.append(data)

    @staticmethod
    def strip(html: str) -> str:
        p = _Text()
        p.feed(html)
        return " ".join(p.out)


class _Tags(HTMLParser):
    """Anchors (href, visible text), images (attributes) and whether a script is present."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.anchors, self.images, self.script = [], [], False
        self.labels = []           # each web link's text, or its image's alt text when it has none
        self._open = None

    def handle_starttag(self, tag, attrs):
        a = {k: (v or "") for k, v in attrs}
        if tag == "a":
            self._open, self._alt = [a.get("href", ""), []], ""
        elif tag == "img":
            self.images.append(a)
            if self._open:
                self._alt = a.get("alt", "")
        elif tag == "script":
            self.script = True
        if any(k.startswith("on") for k in a) or a.get("href", "").strip().lower().startswith("javascript:"):
            self.script = True

    def handle_endtag(self, tag):
        if tag == "a" and self._open:
            text = " ".join(self._open[1])
            self.anchors.append((self._open[0], text))
            if self._open[0].strip().lower().startswith(("http://", "https://")):
                self.labels.append(squash(text) or squash(self._alt))
            self._open = None

    def handle_data(self, data):
        if self._open:
            self._open[1].append(data)


def tags(p: Parsed) -> _Tags:
    if "_tags" not in p.__dict__:           # read once: every check of links and images asks for them
        p._tags = _Tags()
        for h in p.html:
            p._tags.feed(h)
    return p._tags


def _addresses(p: Parsed, header: str) -> set[str]:
    return {a.lower() for _, a in getaddresses([str(v) for v in p.msg.get_all(header, [])]) if a}


def id_reply(p: Parsed):
    """True if Reply-To is present and names an address that From does not. Full addresses are compared."""
    sender = _addresses(p, "From")
    if not sender:
        return Undecided("the message has no From address")
    reply = _addresses(p, "Reply-To")
    return Obs(bool(reply) and reply != sender, why="Reply-To and From compared" if reply else "there is no Reply-To")


_DOMAIN = re.compile(r"(?:https?://)?((?:[a-z0-9-]+\.)+[a-z]{2,})(?![a-z0-9-])", re.I)


def _same_site(a: str, b: str) -> bool:
    a, b = (h.lower().removeprefix("www.") for h in (a, b))
    return a == b or a.endswith("." + b) or b.endswith("." + a)


def con_links(p: Parsed):
    """True if every link whose visible text names a site goes to that site (or a subdomain, or its parent).
    If no link's text names a site there is nothing to compare, so True is not proof."""
    compared = 0
    for href, text in tags(p).anchors:
        target = urlparse(href.strip())
        shown = _DOMAIN.search(text)
        if shown and target.scheme in ("http", "https") and target.hostname:
            compared += 1
            if not _same_site(shown.group(1), target.hostname):
                return Obs(False, why=f"a link that shows {shown.group(1).lower()} goes to {target.hostname}")
    return Obs(True, provable=compared > 0,
               why=f"{compared} link(s) that name a site go there" if compared else "no link's text names a site, so there is nothing to compare")


def con_files(p: Parsed):
    """True if any part is an attachment (disposition or file name) or a forwarded message, or the HTML has a script."""
    for part in p.msg.walk():
        if part.is_multipart():
            continue
        if part.get_content_disposition() == "attachment" or part.get_filename() or part.get_content_type() == "message/rfc822":
            return Obs(True, why="it has an attached part")
    script = tags(p).script
    return Obs(script, why="its HTML has a script" if script else "no attached part and no script")


def trk_open(p: Parsed):
    """True if the HTML has a remote image that is 0 or 1 pixel wide or high, at most 3 both ways, or hidden,
    or one whose address differs in another recipient's copy. False proves nothing."""
    for img in tags(p).images:
        if not img.get("src", "").strip().lower().startswith(("http://", "https://")):
            continue
        style = img.get("style", "").lower().replace(" ", "")
        size = [img.get(k, "").strip().lower().removesuffix("px") for k in ("width", "height")]
        small = any(s in ("0", "1") for s in size) or all(s in ("0", "1", "2", "3") for s in size)   # one thin side can be a spacer
        if small or "display:none" in style or re.search(r"(?:^|;)(?:width|height):[01]px", style):
            return Obs(True, why="it has a remote image that is tiny or hidden")
    if p.src.other_copy:
        mine, theirs = ([i.get("src", "").strip() for i in tags(c).images] for c in (p, p.src.other_copy))
        changed = [a for a, b in zip(mine, theirs) if a != b] if len(mine) == len(theirs) else []
        if any(a.lower().startswith(("http://", "https://")) for a in changed):
            return Obs(True, why=f"{len(changed)} of {len(mine)} images have another address in the other copy")
    return Obs(False, provable=False, why="no tiny or hidden remote image was found; an ordinary image can also track opens")


def opt_out(p: Parsed):
    """True if List-Unsubscribe has an https address and List-Unsubscribe-Post asks for one-click (RFC 8058).
    Whether DKIM signs those headers, which the RFC requires, is not checked."""
    link = " ".join(str(v) for v in p.msg.get_all("List-Unsubscribe", []))
    post = " ".join(str(v) for v in p.msg.get_all("List-Unsubscribe-Post", []))
    return Obs(bool(re.search(r"<\s*https://", link, re.I)) and "list-unsubscribe=one-click" in post.lower().replace(" ", ""),
               why="List-Unsubscribe and List-Unsubscribe-Post read")


def _from_domain(p: Parsed):
    sender = sorted(_addresses(p, "From"))
    return sender[0].rpartition("@")[2] if len(sender) == 1 else None


def _related(a: str, b: str) -> bool:
    """Relaxed alignment without a public-suffix list: the same name, or one a subdomain of the other. Siblings
    (a.example.com and b.example.com) do not count here, so a real alignment can be missed but never invented."""
    return a == b or a.endswith("." + b) or b.endswith("." + a)


def _top_received(p: Parsed) -> str:
    """The first line, from the top, that says who the mail came from. Gmail puts an internal line without that above it."""
    return next((str(v) for v in p.msg.get_all("Received", []) if re.match(r"\s*from\s", str(v), re.I)), "")


def public_ip(text: str) -> bool:
    try:
        return ipaddress.ip_address(text).is_global
    except ValueError:
        return False


def _receiver_ip(p: Parsed):
    """The address the receiver recorded in the top Received line, if it is a public one. Lower lines can be forged."""
    if p.ip_override:
        return p.ip_override
    found = re.search(r"\[([0-9A-Fa-f:.]+)\]", _top_received(p))
    try:
        return found.group(1) if found and ipaddress.ip_address(found.group(1)).is_global else None
    except ValueError:
        return None


def _helo(p: Parsed):
    """The name the sending server gave itself, as the top Received line records it."""
    if p.helo_override:
        return p.helo_override
    found = re.match(r"\s*from\s+([^\s(]\S*)", _top_received(p), re.I)      # "from (unknown [ip])" has no name
    return found.group(1) if found else None


def auth_spf(p: Parsed):
    """Re-evaluates SPF for the Return-Path domain and the connecting address, as DNS answers now, and requires the
    domain to align with From. True is proof (it passes today); False is not (records change, and the connecting
    address and HELO name are taken from the top Received line). Needs a resolver."""
    if p.dns is None:
        return Undecided("needs --live: SPF is read from DNS")
    sender = _addresses(p, "Return-Path")
    if len(sender) != 1:
        return Undecided("the message has no single Return-Path address (a null sender is checked against the HELO name, which cannot align)")
    address = next(iter(sender))
    domain, frm, ip = address.rpartition("@")[2], _from_domain(p), _receiver_ip(p)
    if not frm:
        return Undecided("the message has no single From domain")
    if not ip:
        return Undecided("the top Received line gives no public delivering address; use --ip")
    verdict = spf_eval.check(p.dns, ip, domain, sender=address, helo=_helo(p))
    if verdict.result is None:
        return Undecided(verdict.why)
    if verdict.result == "temperror":
        return Undecided(verdict.why)
    ok = verdict.result == "pass" and _related(domain.lower(), frm)
    return Obs(ok, provable=ok, why=f"SPF for {domain} gives {verdict.result} today" + ("" if ok else ", or does not align with From; it may have been different on the day"))


def _classifier():
    here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    if here not in sys.path:
        sys.path.insert(0, here)
    try:
        import trust_classifier
        return trust_classifier
    except ImportError:                       # dkimpy is not installed
        return None


def auth_dkim(p: Parsed):
    """Does any DKIM signature in this copy verify, against the key published now, with a domain that aligns with
    From? Uses the classifier's own check. True is proof; False is not, because a stored copy can no longer show what
    the receiver saw (a signature may have been removed or the key may have changed). Needs a resolver and dkimpy."""
    domain, tc = _from_domain(p), _classifier()
    if p.dns is None:
        return Undecided("needs --live: the signing key is read from DNS")
    if tc is None:
        return Undecided("dkimpy is not installed")
    if not domain:
        return Undecided("the message has no single From domain")
    try:
        ok, _ = tc.authenticate(p.raw, domain.lower(), p.dns.dkim_txt)
    except DnsError as exc:
        return Undecided(f"DNS lookup failed ({exc})")
    return Obs(ok, provable=ok, why="a signature that aligns with From verifies" if ok else "no aligned signature verifies today; this copy or the key may have changed")


CHECKS = {"auth-spf": auth_spf, "auth-dkim": auth_dkim, "id-reply": id_reply, "con-links": con_links, "con-files": con_files, "trk-open": trk_open, "opt-out": opt_out}
