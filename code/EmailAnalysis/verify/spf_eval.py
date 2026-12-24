"""SPF evaluation (RFC 7208): the qualifiers, all, ip4, ip6, a, mx, include, exists and redirect, macros, the
ten-lookup limit and the one-record rule. Not evaluated: ptr and the p macro (both need reverse DNS, which the standard
discourages), and the void-lookup limit. What cannot be decided is reported as such, with the reason, never guessed.

check(dns, ip, domain, sender=None, helo=None) -> Verdict(result, why)
result: pass | fail | softfail | neutral | none | temperror | permerror | None (undecided; why says why)
sender is the envelope sender (the Return-Path address); helo is the name the sending server gave itself.
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import quote

from dnsutil import DnsError

MAX_LOOKUPS = 10
MAX_MX = 10


class Undecidable(Exception):
    pass


class PermError(Exception):
    pass


@dataclass
class Verdict:
    result: str | None
    why: str = ""


def check(dns, ip: str, domain: str, sender: str | None = None, helo: str | None = None) -> Verdict:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return Verdict(None, "the delivering address is not a valid address")
    ctx = {"ip": addr, "sender": sender, "helo": helo}
    try:
        return Verdict(_evaluate(dns, ctx, domain.lower().rstrip("."), {"lookups": 0}, 0))
    except Undecidable as exc:
        return Verdict(None, str(exc))
    except PermError as exc:
        return Verdict("permerror", str(exc))
    except DnsError as exc:
        return Verdict("temperror", f"DNS lookup failed ({exc})")


# ---- macros (RFC 7208 section 7) -----------------------------------------------------------------------------------

_MACRO = re.compile(r"%(?:\{([A-Za-z])(\d*)(r?)([.\-+,/_=]*)\}|(.))", re.S)


def _client_ip(addr) -> str:
    if addr.version == 4:
        return str(addr)
    return ".".join(addr.exploded.replace(":", ""))      # 32 nibbles, dot separated


def expand(spec: str, ctx: dict, domain: str) -> str:
    def one(m):
        if m.group(1) is None:
            ch = m.group(5)
            if ch == "%":
                return "%"
            if ch == "_":
                return " "
            if ch == "-":
                return "%20"
            raise PermError(f"bad macro '%{ch}'")
        letter, digits, reverse, delims = m.group(1), m.group(2), m.group(3), m.group(4) or "."
        low = letter.lower()
        sender = ctx.get("sender")
        if low in "slo":
            if not sender:
                raise Undecidable(f"macro %{{{letter}}} needs the envelope sender, which was not found")
            local, at, dom = sender.rpartition("@")
            value = {"s": sender if at else f"postmaster@{sender}", "l": local if at else "postmaster",
                     "o": dom if at else sender}[low]
        elif low == "d":
            value = domain
        elif low == "i":
            value = _client_ip(ctx["ip"])
        elif low == "v":
            value = "in-addr" if ctx["ip"].version == 4 else "ip6"
        elif low == "h":
            if not ctx.get("helo"):
                raise Undecidable("macro %{h} needs the HELO name, which the top Received line does not give")
            value = ctx["helo"]
        elif low == "p":
            raise Undecidable("macro %{p} needs reverse DNS, which is not evaluated")
        else:
            raise PermError(f"macro %{{{letter}}} is only valid in an explanation")
        parts = re.split("[" + re.escape(delims) + "]", value)
        if reverse:
            parts.reverse()
        if digits:
            if int(digits) == 0:
                raise PermError("a macro cannot keep zero parts")
            parts = parts[-int(digits):]
        out = ".".join(parts)
        return quote(out, safe="") if letter.isupper() else out
    return _MACRO.sub(one, spec)


def _domain(spec: str, ctx: dict, current: str) -> str:
    """A domain-spec, expanded and cut to 253 characters from the left, as the standard says."""
    name = expand(spec, ctx, current).rstrip(".").lower()
    while len(name) > 253 and "." in name:
        name = name.partition(".")[2]
    labels = name.split(".")
    if not name or any(not 0 < len(label) <= 63 for label in labels):
        raise PermError("a domain name in the record is not valid")
    return name


def _split_masks(arg: str):
    m = re.fullmatch(r"(.*?)(?:/(\d{1,2}))?(?://(\d{1,3}))?", arg, re.S)
    return m.group(1), int(m.group(2)) if m.group(2) else 32, int(m.group(3)) if m.group(3) else 128


def _within(addr, candidates, v4len, v6len) -> bool:
    for c in candidates:
        try:
            c = ipaddress.ip_address(c)
        except ValueError:
            continue
        if c.version == addr.version and addr in ipaddress.ip_network(f"{c}/{v4len if c.version == 4 else v6len}", strict=False):
            return True
    return False


def _count(state):
    state["lookups"] += 1
    if state["lookups"] > MAX_LOOKUPS:
        raise PermError("more than ten DNS lookups")


def _evaluate(dns, ctx, domain, state, depth):
    if depth > MAX_LOOKUPS:
        raise PermError("records include each other too deeply")
    records = dns.txt(domain)
    if records is None:
        return "none"
    spf = [r for r in records if re.match(r"v=spf1(\s|$)", r, re.I)]
    if not spf:
        return "none"
    if len(spf) > 1:
        raise PermError("the name has more than one SPF record")
    addr, redirect = ctx["ip"], None
    for term in spf[0].split()[1:]:
        low = term.lower()
        if low.startswith("exp="):
            continue
        if low.startswith("redirect="):
            redirect = term[9:]
            continue
        qualifier, mech = ("+", term)
        if term[0] in "+-~?":
            qualifier, mech = term[0], term[1:]
        name, colon, arg = mech.partition(":")
        if not colon:                       # "a", "mx" or "a/24//64": the mask, if any, follows the name
            name, slash, masks = mech.partition("/")
            arg = slash + masks
        name = name.lower()
        matched = False
        if name == "all":
            matched = True
        elif name in ("ip4", "ip6"):
            try:
                matched = addr.version == (4 if name == "ip4" else 6) and addr in ipaddress.ip_network(arg, strict=False)
            except ValueError:
                raise PermError(f"'{term}' is not a valid address range")
        elif name == "ptr":
            raise Undecidable("the record uses ptr, which is not evaluated")
        elif name == "include":
            _count(state)
            if not arg:
                raise PermError("include needs a domain")
            inner = _evaluate(dns, ctx, _domain(arg, ctx, domain), state, depth + 1)
            if inner in ("none", "permerror"):
                raise PermError("an included record is missing or broken")
            if inner == "temperror":
                return inner
            matched = inner == "pass"
        elif name == "exists":
            _count(state)
            if not arg:
                raise PermError("exists needs a domain")
            matched = bool(dns.a_records(_domain(arg, ctx, domain)))
        elif name in ("a", "mx"):
            _count(state)
            raw, v4, v6 = _split_masks(arg)
            host = _domain(raw, ctx, domain) if raw else domain
            if name == "a":
                matched = _within(addr, dns.addrs(host), v4, v6)
            else:
                exchanges = dns.mx(host)
                if len(exchanges) > MAX_MX:
                    raise PermError("more than ten mail exchangers")
                matched = any(_within(addr, dns.addrs(x), v4, v6) for x in exchanges)
        else:
            raise PermError(f"unknown mechanism '{name}'")
        if matched:
            return {"+": "pass", "-": "fail", "~": "softfail", "?": "neutral"}[qualifier]
    if redirect:
        _count(state)
        inner = _evaluate(dns, ctx, _domain(redirect, ctx, domain), state, depth + 1)
        if inner == "none":
            raise PermError("the redirect target has no SPF record")
        return inner
    return "neutral"
