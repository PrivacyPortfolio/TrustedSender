#!/usr/bin/env python3
"""
compare_eml.py -- was the message delivered unaltered?

    python compare_eml.py stored.eml delivered.eml

stored.eml     the object Mail Manager wrote to S3 (download it from the bucket)
delivered.eml  the same message as it arrived (Gmail: three dots -> Download message)

Reports, in plain words: whether the body is identical (line endings are normalised first, and said so if that was
needed), which headers appear only in one copy, which headers changed value, and a verdict.

UNALTERED means: the body is identical and every header in the stored copy is present, unchanged, in the delivered
copy. Added headers are listed, not forbidden: receiving servers always add Received, Return-Path, Delivered-To and
authentication headers. A changed Message-ID, Date, From or DKIM-Signature is the kind of change that matters.
"""
import sys
from email import policy
from email.parser import BytesParser

EXPECTED_ADDITIONS = ("received", "return-path", "delivered-to", "x-received", "authentication-results", "arc-seal",
                      "arc-message-signature", "arc-authentication-results", "x-google-smtp-source", "x-gm-message-state",
                      "received-spf", "x-forwarded-encrypted", "x-forwarded-for")


def split(raw: bytes):
    """(headers as [(name, value)] in order, body bytes). Values are unfolded and stripped; names keep their case."""
    msg = BytesParser(policy=policy.compat32).parsebytes(raw)
    headers = [(k, " ".join(str(v).split())) for k, v in msg.items()]
    marker = b"\r\n\r\n" if b"\r\n\r\n" in raw else b"\n\n"
    body = raw.split(marker, 1)[1] if marker in raw else b""
    return headers, body


def _lines(b: bytes) -> bytes:
    return b.replace(b"\r\n", b"\n")


def compare(stored: bytes, delivered: bytes) -> dict:
    sh, sb = split(stored)
    dh, db = split(delivered)
    if sb == db:
        body = "identical"
    elif _lines(sb) == _lines(db):
        body = "identical apart from line endings"
    else:
        body = "DIFFERS"
    s_by, d_by = {}, {}
    for k, v in sh:
        s_by.setdefault(k.lower(), []).append(v)
    for k, v in dh:
        d_by.setdefault(k.lower(), []).append(v)
    missing = sorted(k for k in s_by if k not in d_by)
    changed = sorted(k for k in s_by if k in d_by and any(v not in d_by[k] for v in s_by[k]))
    added = sorted(k for k in d_by if k not in s_by)
    added_extra = {k: d_by[k] for k in d_by if k in s_by and len(d_by[k]) > len(s_by[k])}
    unexpected = [k for k in added if not k.startswith(EXPECTED_ADDITIONS)]
    unaltered = body != "DIFFERS" and not missing and not changed
    return {"body": body, "missing_in_delivered": missing, "changed": changed, "added": added,
            "added_beyond_expected": unexpected, "extra_copies": sorted(added_extra), "unaltered": unaltered}


def report(r: dict) -> str:
    out = [f"Body: {r['body']}",
           f"Headers in the stored copy but missing from the delivered one: {r['missing_in_delivered'] or 'none'}",
           f"Headers whose value changed: {r['changed'] or 'none'}",
           f"Headers added in delivery: {r['added'] or 'none'}",
           f"  of which not the usual receiving-server additions: {r['added_beyond_expected'] or 'none'}",
           "VERDICT: " + ("UNALTERED (the original is intact; only additions)" if r["unaltered"] else "ALTERED")]
    return "\n".join(out)


def main(argv):
    if len(argv) != 3:
        sys.exit(__doc__)
    with open(argv[1], "rb") as a, open(argv[2], "rb") as b:
        r = compare(a.read(), b.read())
    print(report(r))
    return 0 if r["unaltered"] else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
