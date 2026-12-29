"""cookie_report: what the cookies in an export are and do, without their values.

A cookie's value can be a credential: whoever has a session cookie may be signed in as you. So the value is read, described
and dropped. What stays: its length, what it looks like (an identifier, an email address, a number, a short setting), and for
a value of 12 characters or more a mark, made with a secret key of the store. The same mark twice means the same value: on two
sites, that is one identifier shared between them; in two captures, one that lasted.

Reads the cookies.txt format and the JSON that browser extensions export."""
import hashlib
import hmac
import json
import re
from datetime import datetime, timezone
from urllib.parse import unquote

HEADER = re.compile(rb"\A(?:\xef\xbb\xbf)?# (?:Netscape )?HTTP Cookie File")
MARKED_FROM = 12


def read(data: bytes) -> list | None:
    """[{"name","value","domain","path","secure","http_only","same_site","expires"}], or None if this is not a cookie export."""
    text = data.decode("utf-8-sig", errors="replace")
    if HEADER.match(data) or _looks_like_lines(text):
        out = []
        for line in text.splitlines():
            http_only = line.startswith("#HttpOnly_")
            columns = (line[len("#HttpOnly_"):] if http_only else line).split("\t")
            if len(columns) == 7 and not columns[0].startswith("#"):
                domain, _, path, secure, expires, name, value = columns
                out.append({"name": name, "value": value, "domain": domain, "path": path, "secure": secure == "TRUE",
                            "http_only": http_only, "same_site": None, "expires": _number(expires)})
        return out
    try:
        doc = json.loads(text)
    except ValueError:
        return None
    rows = doc.get("cookies") if isinstance(doc, dict) else doc
    if not isinstance(rows, list) or not rows or not all(isinstance(r, dict) and {"name", "value", "domain"} <= set(r) for r in rows):
        return None
    return [{"name": str(r["name"]), "value": str(r["value"]), "domain": str(r["domain"]), "path": str(r.get("path", "/")),
             "secure": bool(r.get("secure")), "http_only": bool(r.get("httpOnly")), "same_site": r.get("sameSite"),
             "expires": _number(r.get("expirationDate", r.get("expires")))} for r in rows]


def _looks_like_lines(text):
    """An export without its header line. One such line is enough: better to describe a file too many than to keep a cookie."""
    return any(re.fullmatch(r"[^\t]+\t(TRUE|FALSE)\t/[^\t]*\t(TRUE|FALSE)\t\d+\t[^\t]*\t[^\t]*", ln) for ln in text.splitlines())


def _number(value):
    try:
        return float(value) if value is not None and float(value) > 0 else None
    except (TypeError, ValueError):
        return None


def _looks(value: str) -> str:
    plain = unquote(value)
    if re.search(r"[^\s@=\"]+@[^\s@]+\.[A-Za-z]{2,}", plain):
        return "holds an email address"
    if not plain:
        return "empty"
    if len(plain) >= MARKED_FROM and re.search(r"\d", plain) and re.search(r"[A-Za-z]", plain) and " " not in plain:
        return "identifier"
    if re.fullmatch(r"[\d.\-]+", plain):
        return "number" if len(plain) < MARKED_FROM else "identifier"
    return "short" if len(plain) < MARKED_FROM else "text"


def _belongs(domain: str, site: str) -> bool:
    domain, site = domain.lstrip(".").lower(), site.lower()
    return site == domain or site.endswith("." + domain) or domain.endswith("." + site.removeprefix("www."))


def describe(cookies: list, key: bytes, site: str = "", now_s: float = 0.0) -> list:
    out = []
    for c in cookies:
        row = {k: c[k] for k in ("name", "domain", "path", "secure", "http_only", "same_site")}
        row["third_party"] = (not _belongs(c["domain"], site)) if site else None
        row["until"] = datetime.fromtimestamp(c["expires"], timezone.utc).date().isoformat() if c["expires"] and c["expires"] < 2.5e11 else None
        row["lasts_days"] = round((c["expires"] - now_s) / 86400) if c["expires"] else None      # None: until the browser closes
        row["value_length"], row["value_looks_like"] = len(c["value"]), _looks(c["value"])
        if len(c["value"]) >= MARKED_FROM:
            row["value_mark"] = hmac.new(key, c["value"].encode(), hashlib.sha256).hexdigest()[:20]
        out.append(row)
    return sorted(out, key=lambda r: (r["domain"], r["path"], r["name"]))


def summary(found: list) -> dict:
    places = {}
    for r in found:
        if "value_mark" in r:
            places.setdefault(r["value_mark"], set()).add(r["domain"].lstrip("."))
    return {"cookies": len(found), "third_party": sum(bool(r["third_party"]) for r in found),
            "identifiers": sum(r["value_looks_like"] == "identifier" for r in found),
            "hold_an_email_address": sorted(r["name"] for r in found if r["value_looks_like"] == "holds an email address"),
            "longest_days": max((r["lasts_days"] for r in found if r["lasts_days"] is not None), default=None),
            "same_value_on": sorted(sorted(d) for d in places.values() if len(d) > 1)}
