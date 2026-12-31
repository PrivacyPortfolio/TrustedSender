#!/usr/bin/env python3
"""template_render: fill in a versioned page or email template, and only with what its manifest allows.

    python template_render.py --manifest FILE --values FILE --out FILE [--endpoint URL]      make a Host's own page

A manifest lists every key of its template under `keys`, and who may supply it:
    host    the Host's own facts: its name, its address
    system  what the TrustedSender System makes for this message: a link, an id
    agent   what an agent may fill in
So an agent that answers with a template cannot say anything the template has no place for, and cannot supply a value that is
the Host's or the System's to give. A key that is not listed, a value nobody asked for and a missing value are errors: nothing is
sent half filled in. Values are text, never markup.

--values is a JSON object with the Host's values. Keep it, and the pages made with it, in the private folder."""
import argparse
import hashlib
import html
import json
import os
import re
import sys

import page_parts
from form_render import PH

SUPPLIERS = ("host", "system", "agent")
MAX_VALUE = 2000
EMAIL = re.compile(r"[^\s@<>\"',;:]+@[^\s@<>\"',;:]+\.[^\s@<>\"',;:]+")


class Refused(ValueError):
    pass


def load(manifest_path: str) -> tuple[dict, bytes]:
    """(manifest, the page or template it is for)"""
    with open(manifest_path, encoding="utf-8") as f:
        manifest = json.load(f)
    [path] = [p for kind, p in manifest["files"].items() if kind in ("page", "template")]
    with open(os.path.join(os.path.dirname(os.path.abspath(manifest_path)), *path.split("/")), "rb") as f:
        return manifest, f.read()


def _check(key: str, value) -> str:
    if not isinstance(value, str) or not value.strip():
        raise Refused(f"{key} has no value")
    if len(value) > MAX_VALUE or re.search(r"[\x00-\x1f\x7f\u2028\u2029]", value):
        raise Refused(f"{key} is too long or has a line break or control character in it")
    if "{{" in value:
        raise Refused(f"{key} has a placeholder in it")
    if key.endswith("_url") and not re.fullmatch(r"https://[^\s\"'<>]+", value):
        raise Refused(f"{key} is not an https address")
    if key.endswith("_email") and not EMAIL.fullmatch(value):
        raise Refused(f"{key} is not an email address")
    return value


def render(manifest: dict, template: bytes, **values) -> str:
    """values: host={...}, system={...}, agent={...}; each may supply only the keys the manifest gives it."""
    keys, text, given = manifest.get("keys", {}), template.decode("utf-8"), {}
    for supplier, some in values.items():
        if supplier not in SUPPLIERS:
            raise Refused(f"unknown supplier {supplier}")
        for key, value in some.items():
            if keys.get(key) != supplier:
                raise Refused(f"{key} is not for the {supplier} to give" if key in keys else f"the template has no place for {key}")
            given[key] = _check(key, value)
    out = []
    for code, piece in page_parts.outside_code(text):
        if code and PH.search(piece):
            raise Refused("a placeholder in a script, a style or a comment is not filled in")
        out.append(piece if code else PH.sub(lambda m: html.escape(_value(m.group(1), keys, given), quote=True), piece))
    return "".join(out)


def _value(key, keys, given):
    if key not in keys:
        raise Refused(f"the template uses {key}, which its manifest does not list")
    if key not in given:
        raise Refused(f"{key} has no value")
    return given[key]


def plain_text(page: str) -> str:
    """The same words for a mail program that shows no HTML. A link is written out if its text is not already its address."""
    body = re.sub(r"<(head|style|script)\b.*?</\1\s*>|<!.*?>", "", page, flags=re.S | re.I)
    body = " ".join(body.split())

    def link(m):
        address, words = m.group(1), m.group(2).strip()
        return address if words == address else f"{words}: {address}"
    body = re.sub(r'<a\b[^>]*\bhref="([^"]*)"[^>]*>(.*?)</a>', link, body, flags=re.I)
    body = re.sub(r"</(?:p|h[1-6]|li|tr|div)>\s*", "\n\n", body, flags=re.I)
    body = re.sub(r"<br\s*/?>\s*", "\n", body, flags=re.I)
    lines = [ln.strip() for ln in html.unescape(re.sub(r"<[^>]+>", "", body)).splitlines()]
    return re.sub(r"\n{3,}", "\n\n", "\n".join(lines)).strip() + "\n"


def message(manifest: dict, template: bytes, **values) -> dict:
    """{"subject","html","text","template","filled"}: ready to send. The subject is the template's title. filled: what somebody other than the Host and the
    System put in, which is what stops.py looks at for stop words. The wording of the template is the Host's own."""
    page = render(manifest, template, **values)
    name, _, version = manifest["message_type"].partition("@")
    tag = page_parts.read(template.decode("utf-8")).meta.get("x-artifact")
    return {"subject": page_parts.read(page).title, "html": page, "text": plain_text(page),
            "template": {"templateId": tag or name, "templateVersion": version, "templateSha256": hashlib.sha256(template).hexdigest()},
            "filled": [v for supplier, some in values.items() if supplier not in ("host", "system") for v in some.values()]}


def with_endpoint(page: str, url: str, attribute: str = "data-endpoint") -> str:
    """The page with its empty data-endpoint, or the attribute named, filled in."""
    _check("endpoint_url", url)
    if page.count(f'{attribute}=""') != 1:
        raise Refused(f"the page has no empty {attribute}")
    return page.replace(f'{attribute}=""', f'{attribute}="{html.escape(url)}"')


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    for name in ("--manifest", "--values", "--out"):
        ap.add_argument(name, required=True)
    ap.add_argument("--endpoint")
    a = ap.parse_args(argv)
    try:
        manifest, template = load(a.manifest)
        with open(a.values, encoding="utf-8") as f:
            host = json.load(f)
        page = render(manifest, template, host={k: v for k, v in host.items() if k in manifest.get("keys", {})})
        if a.endpoint:
            page = with_endpoint(page, a.endpoint)
        with open(a.out, "x", encoding="utf-8", newline="") as f:
            f.write(page)
    except (Refused, OSError, json.JSONDecodeError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    print(f"wrote {a.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
