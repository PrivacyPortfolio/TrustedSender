"""Checks for the factors that can be read or inferred from the message alone. No network, no mail history.

A check for an Inferred factor gives its clues, a confidence and what would disprove it, and is never proof. When it
finds nothing it is Undecided: no sign of a thing is not a sign of its absence. The word lists are English only.
"""
from __future__ import annotations

import base64
import hashlib
import re
from email.utils import getaddresses
from urllib.parse import unquote, urlparse

import checks as C
from checks import Obs, Undecided

C._classifier()                                      # puts EmailAnalysis on sys.path
from sender_org_inference import registrable_domain  # noqa: E402


# ---------------------------------------------------------------- shared readers
def body(p) -> str:
    if "_body" not in p.__dict__:
        p._body = C.squash("\n".join([*p.text, *(C._Text.strip(h) for h in p.html)]))
    return p._body


def links(p) -> list[tuple[str, str]]:
    return [(h.strip(), C.squash(t)) for h, t in C.tags(p).anchors if h.strip().lower().startswith(("http://", "https://"))]


MARKETING = re.compile(r"\b(\d+% off|sale ends|special offer|limited[- ]time|shop now|buy now|promo code|coupon|newsletter|free shipping"
                       r"|exclusive (?:offer|deal)s?|best deals)\b", re.I)
TRANSACTIONAL = re.compile(r"\b(order (?:number|confirmation|#)|receipt|invoice|has shipped|tracking number|password reset"
                           r"|reset your password|verification code|payment (?:received|due)|your (?:statement|booking|reservation))\b", re.I)
HEALTH = re.compile(r"\b(diagnos(?:is|ed)|prescriptions?|lab results?|test results|your (?:doctor|provider|medication|treatment|symptoms)"
                    r"|patient portal|medical record|explanation of benefits)\b", re.I)
OWN_HEALTH = re.compile(r"\byour\s+(?:\w+\s+)?(?:diagnosis|prescriptions?|lab results?|test results?|medications?|treatment|symptoms"
                        r"|medical records?|explanation of benefits)\b", re.I)
SENSITIVE = re.compile(r"\b(social security number|ssn|passport number|driver'?s licen[cs]e number|bank account number)\b", re.I)


def signals(msg, text: str) -> dict[str, list[str]]:
    """{marketing, transactional, health, own_health, sensitive: the clues found}. Also used on each message of the history."""
    def words(rx):
        return sorted({f'says "{m.group(0).lower()}"' for m in rx.finditer(f"{msg.get('Subject') or ''} {text}")})[:3]
    marketing = words(MARKETING)
    if msg.get("List-Unsubscribe"):
        marketing.append("has a List-Unsubscribe header")
    if str(msg.get("Precedence") or "").strip().lower() in ("bulk", "list"):
        marketing.append("has a bulk Precedence header")
    return {"marketing": marketing, "transactional": words(TRANSACTIONAL), "health": words(HEALTH), "sensitive": words(SENSITIVE),
            "own_health": words(OWN_HEALTH)}


# ---------------------------------------------------------------- who sent it
def auth_dmarc(p):
    """The dmarc= result in the topmost Authentication-Results header. Lower ones can be the sender's own."""
    top = str(p.msg.get("Authentication-Results") or "")
    found = re.search(r"(?<![\w.-])dmarc\s*=\s*([a-z]+)", top, re.I)
    if not found:
        return Undecided("the topmost Authentication-Results header gives no DMARC result" if top else
                         "the message has no Authentication-Results header")
    return Obs(found.group(1).lower(), why=f"stamped by {C.squash(top.split(';')[0]) or 'an unnamed server'}: {found.group(0)}")


_ALIKE = (("rn", "m"), ("vv", "w"), ("0", "o"), ("1", "l"), ("5", "s"), ("i", "l"))


def _skeleton(domain: str) -> str:
    for a, b in _ALIKE:
        domain = domain.replace(a, b)
    return domain.replace("-", "")


def id_imitate(p):
    """Clues: the display name names another site or address; a domain written with look-alike letters; or a From domain
    that is a near-copy of a domain the message links to or that has written before."""
    frm = C._from_domain(p)
    if not frm:
        return Undecided("the message has no single From domain")
    clues, name = [], " ".join(n for n, _ in getaddresses([str(v) for v in p.msg.get_all("From", [])]))
    for shown in C._DOMAIN.findall(name):
        if registrable_domain(shown) != registrable_domain(frm):
            clues.append(f"the From name shows {shown.lower()} but the address is at {frm}")
    if "xn--" in frm or not frm.isascii():
        clues.append(f"{frm} uses letters that can look like others")
    ours = registrable_domain(frm)
    known = {registrable_domain(urlparse(h).hostname or "") for h, _ in links(p)} | set(p.src.known_domains())
    for other in sorted(known - {ours, ""}):
        if _skeleton(other) == _skeleton(ours):
            clues.append(f"{ours} looks like {other}")
    if not clues:
        return Undecided("no sign of imitation was found, which does not rule it out")
    return Obs(True, provable=False, why="; ".join(clues), confidence="medium", disprove="the named organization confirming the domain is its own")


PLATFORMS = {  # domain -> name, looked for in the parts of the message a sending service writes
    "amazonses.com": "Amazon SES", "awsapps.com": "Amazon WorkMail", "sendgrid.net": "SendGrid", "mailgun.org": "Mailgun",
    "mailgun.net": "Mailgun", "mcsv.net": "Mailchimp", "mcdlv.net": "Mailchimp", "rsgsv.net": "Mailchimp",
    "list-manage.com": "Mailchimp", "mandrillapp.com": "Mandrill", "klaviyomail.com": "Klaviyo", "hubspotemail.net": "HubSpot",
    "exacttarget.com": "Salesforce Marketing Cloud", "ccsend.com": "Constant Contact", "constantcontact.com": "Constant Contact",
    "sparkpostmail.com": "SparkPost", "postmarkapp.com": "Postmark", "mtasv.net": "Postmark", "sendinblue.com": "Brevo",
    "mktomail.com": "Marketo", "customeriomail.com": "Customer.io", "pphosted.com": "Proofpoint", "mimecast.com": "Mimecast",
    "outlook.com": "Microsoft 365", "onmicrosoft.com": "Microsoft 365", "google.com": "Google", "gmail.com": "Google", "paubox.com": "Paubox", "paubox.net": "Paubox"}


def id_platform(p):
    """Known services named in the DKIM signatures, Return-Path, Message-ID, unsubscribe link, or a Received 'from' name."""
    m, seen = p.msg, []
    for v in m.get_all("DKIM-Signature", []):
        seen += [("a DKIM signature", d) for d in re.findall(r"\bd=([^;\s]+)", str(v))]
    seen += [("the Return-Path", a.rpartition("@")[2]) for a in C._addresses(p, "Return-Path")]
    seen += [("the Message-ID", d) for d in re.findall(r"@([^>\s]+)>", str(m.get("Message-ID") or ""))]
    seen += [("the unsubscribe link", urlparse(u).hostname or "") for u in re.findall(r"<(https?://[^>]+)>", str(m.get("List-Unsubscribe") or ""))]
    for v in m.get_all("Received", []):
        seen += [("a Received line", d) for d in re.findall(r"\bfrom\s+\S*?((?:[\w-]+\.)+[a-z]{2,})", str(v), re.I)[:1]]
    found = {}
    for where, domain in seen:
        for known, name in PLATFORMS.items():
            if domain.lower() == known or domain.lower().endswith("." + known):
                found.setdefault(name, where)
    if not found:
        return Undecided("no service on the built-in list is named in the headers")

    def same(claimed):
        said = [c.lower() for c in claimed]
        return all(any(n.lower() in c or c in n.lower() for c in said) for n in found)
    return Obs(sorted(found), provable=False, same=same, why="; ".join(f"{n} in {w}" for n, w in sorted(found.items())),
               confidence="medium", disprove="the sender naming another service; headers below the receiver's can be forged")


# ---------------------------------------------------------------- what it does
def con_type(p):
    s = signals(p.msg, body(p))
    names = {"marketing": "marketing", "transactional": "transactional", "health": "PHI", "sensitive": "SPI"}
    kinds = [names[k] for k in names if s[k]]
    if not kinds:
        return Undecided("no marketing, transactional, health or sensitive-data wording was found (English only)")
    value = kinds[0] if len(kinds) == 1 else "mix: " + ", ".join(kinds)
    return Obs(value, provable=False, same=lambda said: all(k.lower() in said.lower() for k in kinds),
               why="; ".join(f"{names[k]}: {', '.join(s[k])}" for k in names if s[k]),
               confidence="low" if len(kinds) == 1 and len(s[next(k for k in names if s[k])]) == 1 else "medium",
               disprove="reading the message: the words are there for another reason")


_ASK = re.compile(r"(?:^|[.!?:]\s+|\bplease\s+|\bto\s+)((?:click|tap|reply|respond|call|pay|confirm|verify|log ?in|sign ?in|sign up|download|open the"
                  r"|update|register|buy|shop|order|donate|complete|submit|schedule|renew|upgrade|activate|join|book|rsvp|subscribe)\b[^.!?\n]{0,70})", re.I)


_BUTTON = re.compile(r"(?:add|ask|check out|claim|connect|discover|explore|find out|get|install|join|learn|listen|read|request|see|start|try|use"
                     r"|view|visit|watch)\b.{2,}", re.I)


def con_ask(p):
    """The first few requests: sentences and link texts (or the text of a linked image) that start with an action word."""
    lines = [ln for t in p.text for ln in t.splitlines()] + [body(p)] + [t for _, t in links(p)]
    asks = []
    for line in lines:
        for m in _ASK.finditer(C.squash(line)):
            ask = C.squash(m.group(1))
            if not any(ask.lower() in a.lower() or a.lower() in ask.lower() for a in asks):
                asks.append(ask)
    for text in C.tags(p).labels:
        if len(text) <= 80 and _BUTTON.match(text) and not any(text.lower() in a.lower() for a in asks):
            asks.append(text)
    if not asks:
        return Undecided("no request was recognized (English only)")

    def same(said):
        return any(a.lower().split()[0] in said.lower() for a in asks)
    return Obs("; ".join(asks[:3]), provable=False, same=same, why="quoted from the message")


def _fingerprints(address: str) -> dict[str, str]:
    raw = address.lower().encode()
    out = {address.lower(): "your address", base64.b64encode(raw).decode().rstrip("="): "your address, encoded",
           base64.urlsafe_b64encode(raw).decode().rstrip("="): "your address, encoded"}
    out.update({getattr(hashlib, h)(raw).hexdigest(): f"the {h.upper()} of your address" for h in ("md5", "sha1", "sha256")})
    return out


def _compare_links(p, other):
    """Links are paired by position. An unsubscribe link is left out: it has to be personal."""
    ours, theirs = links(p), links(other)
    if [t for _, t in ours] != [t for _, t in theirs]:
        return Undecided("the two copies do not have the same links in the same order")
    pairs = [(a, b) for (a, text), (b, _) in zip(ours, theirs) if not re.search(r"unsubscribe|opt[ -]?out|preferences", text, re.I)]
    if not pairs:
        return Undecided("the copies have no links to compare")
    changed = [a for a, b in pairs if a != b]
    why = f"{len(changed)} of {len(pairs)} links differ between the two copies (unsubscribe links not counted)"
    if changed:
        hosts = sorted({urlparse(a).hostname or "?" for a in changed})
        return Obs(True, provable=False, why=f"{why}, through {', '.join(hosts[:3])}", confidence="high",
                   disprove="the codes belonging to a batch of recipients, which a third copy with the same codes would show")
    return Obs(False, provable=False, why=why, confidence="medium", disprove="a third copy whose links differ")


def trk_click(p):
    """Your address (plain, encoded or hashed) in a link is a strong clue; a long mixed code is a weak one, because
    every recipient may get the same code."""
    if p.src.other_copy:
        return _compare_links(p, p.src.other_copy)
    mine = {a for h in ("To", "Delivered-To", "X-Original-To") for a in C._addresses(p, h)
            if re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", a)}               # a fragment of an address would match anything
    urls = [unquote(h) for h, _ in links(p)]
    for address in mine:
        for mark, what in _fingerprints(address).items():
            whole = re.compile(r"(?<![\w.+-])" + re.escape(mark), 0 if what == "your address, encoded" else re.I)
            if any(whole.search(u) for u in urls):
                return Obs(True, provable=False, why=f"a link holds {what}", confidence="high", disprove="nothing likely: the link names you")
    for u in urls:
        rest = u.split("://", 1)[1].partition("/")[2]
        for t in re.findall(r"[A-Za-z0-9_-]{16,}", rest):
            if re.search(r"\d", t) and re.search(r"[A-Za-z]", t) and t.count("-") < 3:
                return Obs(True, provable=False, why=f"a link holds a {len(t)}-character code", confidence="low",
                           disprove="another recipient's copy with the same code")
    return Undecided("no code or address was found in a link" if urls else "the message has no web links")


# ---------------------------------------------------------------- their infrastructure
_TLS = re.compile(r"\bTLS\s*v?\s*(1)[._]?([0-3])?\b", re.I)


def _version(text: str):
    m = _TLS.search(text.replace("_", "."))
    return f"TLSv1.{m.group(2) or 0}" if m else None


def _recorder(line: str) -> str:
    by = re.search(r"\bby\s+(\S+)", line, re.I)
    return by.group(1) if by else "an unnamed server"


def inf_tls(p):
    """The first Received line, from the top, that records a public address: the hand-over from the sender's side."""
    for line in (C.squash(str(v)) for v in p.msg.get_all("Received", [])):
        ips = re.findall(r"[\[(](?:IPv6:)?([0-9A-Fa-f:.]+)[\])]", line)
        if not any(C.public_ip(i) for i in ips):
            continue
        version = _version(line)
        if version:
            return Obs(version, same=lambda said: _version(said) == version, why=f"recorded by {_recorder(line)}")
        if re.search(r"\bwith\s+(?:UTF8)?E?SMTPSA?\b", line, re.I) and re.search(r"SMTPS", line, re.I):
            return Obs("encrypted, version not recorded", same=lambda said: "encrypted" in said.lower() and "not encrypted" not in said.lower(),
                       why=f"ESMTPS recorded by {_recorder(line)}")
        return Undecided(f"the Received line of {_recorder(line)} does not mention encryption, which does not show there was none")
    return Undecided("no Received line shows a delivery from a public address")


CHECKS = {"auth-dmarc": auth_dmarc, "id-imitate": id_imitate, "id-platform": id_platform, "con-type": con_type, "con-ask": con_ask,
          "trk-click": trk_click, "inf-tls": inf_tls}
