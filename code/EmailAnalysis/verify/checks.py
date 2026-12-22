"""Checks that need only the message itself. Standard library only. Each returns an Obs or None (cannot decide).

Obs.provable says whether the value can be trusted when it is False: a pixel found proves tracking, none found does
not prove its absence.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from email import policy
from email.parser import BytesParser
from email.utils import getaddresses
from html.parser import HTMLParser
from urllib.parse import urlparse


@dataclass
class Obs:
    value: object
    provable: bool = True


class Parsed:
    """One message, read once."""

    def __init__(self, raw: bytes):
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


CHECKS = {"id-reply": id_reply, "con-links": con_links, "con-files": con_files, "trk-open": trk_open, "opt-out": opt_out}
