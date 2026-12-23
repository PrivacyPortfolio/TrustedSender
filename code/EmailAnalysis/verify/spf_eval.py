"""SPF evaluation (RFC 7208), the part that can be done honestly: the qualifiers, all, ip4, ip6, a, mx, include and
redirect, the ten-lookup limit and the one-record rule. A record that uses macros (%), ptr or exists cannot be decided
here, so the answer is None rather than a guess. The void-lookup limit is not enforced.

check(dns, ip, domain) -> pass | fail | softfail | neutral | none | temperror | permerror | None
"""
from __future__ import annotations

import ipaddress
import re

from dnsutil import DnsError

MAX_LOOKUPS = 10
MAX_MX = 10


class Undecidable(Exception):
    pass


def check(dns, ip: str, domain: str):
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return None
    try:
        return _evaluate(dns, addr, domain.lower().rstrip("."), {"lookups": 0}, 0)
    except Undecidable:
        return None
    except DnsError:
        return "temperror"


def _spec(arg: str, default: str):
    """'host/24//64' -> (host, 24, 64); missing parts default to the host and a full-length mask."""
    host, _, masks = arg.partition("/")
    v4, _, v6 = masks.partition("//")
    return (host or default, int(v4) if v4 else 32, int(v6) if v6 else 128)


def _within(addr, candidates, v4len, v6len) -> bool:
    for c in candidates:
        try:
            c = ipaddress.ip_address(c)
        except ValueError:
            continue
        if c.version == addr.version and addr in ipaddress.ip_network(f"{c}/{v4len if c.version == 4 else v6len}", strict=False):
            return True
    return False


def _evaluate(dns, addr, domain, state, depth):
    if depth > MAX_LOOKUPS:
        return "permerror"
    records = dns.txt(domain)
    if records is None:
        return "none"
    spf = [r for r in records if re.match(r"v=spf1(\s|$)", r, re.I)]
    if not spf:
        return "none"
    if len(spf) > 1:
        return "permerror"
    if "%" in spf[0]:
        raise Undecidable("macros")
    redirect = None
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
        if name in ("ptr", "exists"):
            raise Undecidable(name)
        matched = False
        if name == "all":
            matched = True
        elif name in ("ip4", "ip6"):
            try:
                matched = addr.version == (4 if name == "ip4" else 6) and addr in ipaddress.ip_network(arg, strict=False)
            except ValueError:
                return "permerror"
        elif name in ("a", "mx", "include"):
            state["lookups"] += 1
            if state["lookups"] > MAX_LOOKUPS:
                return "permerror"
            if name == "include":
                if not arg:
                    return "permerror"
                inner = _evaluate(dns, addr, arg.lower().rstrip("."), state, depth + 1)
                if inner in ("none", "permerror"):
                    return "permerror"
                if inner == "temperror":
                    return inner
                matched = inner == "pass"
            else:
                host, v4, v6 = _spec(arg, domain)
                if name == "a":
                    matched = _within(addr, dns.addrs(host), v4, v6)
                else:
                    exchanges = dns.mx(host)
                    if len(exchanges) > MAX_MX:
                        return "permerror"
                    matched = any(_within(addr, dns.addrs(x), v4, v6) for x in exchanges)
        else:
            return "permerror"
        if matched:
            return {"+": "pass", "-": "fail", "~": "softfail", "?": "neutral"}[qualifier]
    if redirect:
        state["lookups"] += 1
        if state["lookups"] > MAX_LOOKUPS:
            return "permerror"
        inner = _evaluate(dns, addr, redirect.lower().rstrip("."), state, depth + 1)
        return "permerror" if inner == "none" else inner
    return "neutral"
