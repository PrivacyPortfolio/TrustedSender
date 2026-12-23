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


class Parsed:
    """One message, read once."""

    def __init__(self, raw: bytes, dns=None, ip: str | None = None):
        self.raw, self.dns, self.ip_override = raw, dns, ip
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
        self._open = None

    def handle_starttag(self, tag, attrs):
        a = {k: (v or "") for k, v in attrs}
        if tag == "a":
            self._open = [a.get("href", ""), []]
        elif tag == "img":
            self.images.append(a)
        elif tag == "script":
            self.script = True
        if any(k.startswith("on") for k in a) or a.get("href", "").strip().lower().startswith("javascript:"):
            self.script = True

    def handle_endtag(self, tag):
        if tag == "a" and self._open:
            self.anchors.append((self._open[0], " ".join(self._open[1])))
            self._open = None

    def handle_data(self, data):
        if self._open:
            self._open[1].append(data)


def tags(p: Parsed) -> _Tags:
    t = _Tags()
    for h in p.html:
        t.feed(h)
    return t


def _addresses(p: Parsed, header: str) -> set[str]:
    return {a.lower() for _, a in getaddresses([str(v) for v in p.msg.get_all(header, [])]) if a}


def id_reply(p: Parsed):
    """True if Reply-To is present and names an address that From does not. Full addresses are compared."""
    sender = _addresses(p, "From")
    if not sender:
        return None
    reply = _addresses(p, "Reply-To")
    return Obs(bool(reply) and reply != sender)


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
                return Obs(False)
    return Obs(True, provable=compared > 0)


def con_files(p: Parsed):
    """True if any part is an attachment (disposition or file name) or a forwarded message, or the HTML has a script."""
    for part in p.msg.walk():
        if part.is_multipart():
            continue
        if part.get_content_disposition() == "attachment" or part.get_filename() or part.get_content_type() == "message/rfc822":
            return Obs(True)
    return Obs(tags(p).script)


def trk_open(p: Parsed):
    """True if the HTML has a remote image that is 0 or 1 pixel wide or high, or hidden. False proves nothing."""
    for img in tags(p).images:
        if not img.get("src", "").strip().lower().startswith(("http://", "https://")):
            continue
        style = img.get("style", "").lower().replace(" ", "")
        small = any(img.get(k, "").strip().lower().removesuffix("px") in ("0", "1") for k in ("width", "height"))
        if small or "display:none" in style or "width:1px" in style or "height:1px" in style:
            return Obs(True)
    return Obs(False, provable=False)


def opt_out(p: Parsed):
    """True if List-Unsubscribe has an https address and List-Unsubscribe-Post asks for one-click (RFC 8058).
    Whether DKIM signs those headers, which the RFC requires, is not checked."""
    link = " ".join(str(v) for v in p.msg.get_all("List-Unsubscribe", []))
    post = " ".join(str(v) for v in p.msg.get_all("List-Unsubscribe-Post", []))
    return Obs(bool(re.search(r"<\s*https://", link, re.I)) and "list-unsubscribe=one-click" in post.lower().replace(" ", ""))


def _from_domain(p: Parsed):
    sender = sorted(_addresses(p, "From"))
    return sender[0].rpartition("@")[2] if len(sender) == 1 else None


def _related(a: str, b: str) -> bool:
    """Relaxed alignment without a public-suffix list: the same name, or one a subdomain of the other. Siblings
    (a.example.com and b.example.com) do not count here, so a real alignment can be missed but never invented."""
    return a == b or a.endswith("." + b) or b.endswith("." + a)


def _receiver_ip(p: Parsed):
    """The address the receiver recorded in the top Received line, if it is a public one. Lower lines can be forged."""
    if p.ip_override:
        return p.ip_override
    top = p.msg.get("Received")
    found = re.search(r"\[([0-9A-Fa-f:.]+)\]", str(top)) if top else None
    try:
        return found.group(1) if found and ipaddress.ip_address(found.group(1)).is_global else None
    except ValueError:
        return None


def auth_spf(p: Parsed):
    """Re-evaluates SPF for the Return-Path domain and the connecting address, as DNS answers now, and requires the
    domain to align with From. True is proof (it passes today); False is not (records change, and the connecting
    address is taken from the top Received line). Needs a resolver, else None."""
    if p.dns is None:
        return None
    sender = _addresses(p, "Return-Path")
    domain, ip, frm = (next(iter(sender)).rpartition("@")[2] if len(sender) == 1 else None), _receiver_ip(p), _from_domain(p)
    if not (domain and ip and frm):
        return None
    result = spf_eval.check(p.dns, ip, domain)
    if result is None or result == "temperror":
        return None
    ok = result == "pass" and _related(domain.lower(), frm)
    return Obs(ok, provable=ok)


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
    if p.dns is None or not domain or tc is None:
        return None
    try:
        ok, _ = tc.authenticate(p.raw, domain.lower(), p.dns.dkim_txt)
    except DnsError:
        return None
    return Obs(ok, provable=ok)


CHECKS = {"auth-spf": auth_spf, "auth-dkim": auth_dkim, "id-reply": id_reply, "con-links": con_links, "con-files": con_files, "trk-open": trk_open, "opt-out": opt_out}
