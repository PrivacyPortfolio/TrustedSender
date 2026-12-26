"""Checks that ask outside services about the sender's domain, so they run only with --live. The services learn which
domain is being looked at, never the message or your address: the sender's name servers and their parent zone
(inf-policy), Spamhaus (inf-rep), and rdap.org with the registry it points to (inf-domain). Answers are for today.
"""
from __future__ import annotations

import json
import re
import urllib.error
import urllib.request
from datetime import datetime, timezone

import checks as C
import message_checks  # noqa: F401  (puts EmailAnalysis on sys.path)
from checks import Obs, Undecided
from dnsutil import DnsError
from sender_org_inference import registrable_domain

_NAME = re.compile(r"(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}")


class _HttpsOnly(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not newurl.lower().startswith("https://"):
            raise urllib.error.URLError("redirected away from https")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


class Rdap:
    """Registration data for one domain, as the registry publishes it."""

    def domain(self, name: str):
        """The registry's record, or None if it has none. Raises DnsError when the lookup says nothing."""
        request = urllib.request.Request(f"https://rdap.org/domain/{name}", headers={"Accept": "application/rdap+json"})
        try:
            with urllib.request.build_opener(_HttpsOnly).open(request, timeout=15) as r:
                return json.loads(r.read(1_000_000))
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                return None
            raise DnsError(f"HTTP {exc.code}") from exc
        except (OSError, ValueError) as exc:
            raise DnsError(type(exc).__name__) from exc


def _domain(p):
    """(From domain, its registrable domain), or an Undecided."""
    if p.dns is None:
        return Undecided("needs --live: this asks outside services about the sender's domain")
    frm = (C._from_domain(p) or "").rstrip(".")
    if not _NAME.fullmatch(frm):
        return Undecided("the message has no single, usable From domain")
    return frm, registrable_domain(frm)


def _today() -> str:
    return f"{datetime.now(timezone.utc):%Y-%m-%d}"


def inf_policy(p):
    """MTA-STS: a v=STSv1 record at _mta-sts (the policy file itself is not fetched). DNSSEC: a DS record at the parent."""
    d = _domain(p)
    if isinstance(d, Undecided):
        return d
    frm, org = d
    try:
        sts = any(re.match(r"\s*v=STSv1\s*;", t) for t in p.dns.txt(f"_mta-sts.{frm}") or [])
        signed = p.dns.has_ds(org)
    except DnsError as exc:
        return Undecided(f"DNS lookup failed ({exc})")
    return Obs(sts or signed, why=f"MTA-STS record {'found' if sts else 'not found'} for {frm}; DNSSEC {'on' if signed else 'off'} for {org}; {_today()}")


def inf_rep(p):
    """The Spamhaus Domain Blocklist only. 127.0.1.x is a listing; 127.255.255.x is an error, never a listing."""
    d = _domain(p)
    if isinstance(d, Undecided):
        return d
    _, org = d
    try:
        codes = p.dns.a_records(f"{org}.dbl.spamhaus.org")
    except DnsError as exc:
        return Undecided(f"DNS lookup failed ({exc})")
    if not codes:
        return Obs(False, why=f"{org} is not on the Spamhaus domain list; {_today()}; no other service was asked")
    if not all(re.fullmatch(r"127\.0\.1\.\d+", c) and c != "127.0.1.255" for c in codes):
        return Undecided(f"Spamhaus did not answer ({', '.join(sorted(codes))}): it refuses public DNS resolvers and heavy use")
    return Obs(True, why=f"{org} is on the Spamhaus domain list ({', '.join(sorted(codes))}); {_today()}")


def _registrar(record: dict):
    for entity in record.get("entities") or []:
        if "registrar" in (entity.get("roles") or []):
            for item in (entity.get("vcardArray") or [None, []])[1]:
                if item[0] == "fn" and isinstance(item[3], str):
                    return C.squash(item[3])[:60]
    return None


def inf_domain(p):
    d = _domain(p)
    if isinstance(d, Undecided):
        return d
    _, org = d
    if p.src.rdap is None:
        return Undecided("no registration lookup is available")
    try:
        record = p.src.rdap.domain(org)
        if record is None:
            return Undecided(f"the registry has no record it will show for {org}")
        dates = [e["eventDate"] for e in record.get("events") or [] if e.get("eventAction") == "registration"]
        day = datetime.fromisoformat(dates[0].replace("Z", "+00:00")).date()
        registrar = _registrar(record)
    except DnsError as exc:
        return Undecided(f"registration lookup failed ({exc})")
    except (IndexError, KeyError, TypeError, ValueError, AttributeError):
        return Undecided(f"the registry's record for {org} gives no registration date")
    years = (datetime.now(timezone.utc).date() - day).days / 365.25
    return Obs(f"{years:.1f} years old, registered {day} through {registrar or 'an unnamed registrar'}",
               same=lambda said: str(day.year) in said, why=f"{org}; {_today()}; the owner's name is usually withheld")


CHECKS = {"inf-policy": inf_policy, "inf-rep": inf_rep, "inf-domain": inf_domain}
