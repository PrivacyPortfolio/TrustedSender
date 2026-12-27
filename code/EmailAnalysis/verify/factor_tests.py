#!/usr/bin/env python3
"""Run the test for every v2 decision factor on one email. No AI is involved.

    python factor_tests.py message.eml [--json]
        [--live] [--ip 192.0.2.1] [--helo mail.example.org]
        [--history mail.mbox folder ...] [--me you@example.org ...] [--request-date YYYY-MM-DD] [--event-date YYYY-MM-DD]
        [--alias only-them@example.org]
        [--compare same-mailing-to-another-address.eml]

Labels, as the Decision-Factors worksheet defines them:
  Validated   the test confirms the answer
  Observed    read in the message, its headers or the history
  Inferred    a conclusion from clues, with a confidence and what would disprove it
  Unknown     the test could not decide, and says why. This is not a pass or a fail
No factor gets a stronger label than the worksheet's best label for it. message_sha256 ties the findings to the file.

Without --history the factors about earlier mail are Unknown, and without --live so are the ones that need the network.
The output is private: it can quote the message. Exit code: 0 when the tests ran, whatever they found, 2 bad input.
"""
from __future__ import annotations

import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import checks as C  # noqa: E402
import verify_analysis as V  # noqa: E402
from dnsutil import Dns, DnsError  # noqa: E402
from factors import FACTORS  # noqa: E402


def finding(fid: str, parsed: C.Parsed) -> dict:
    spec, seen = FACTORS[fid], V.CHECKS[fid](parsed)
    out = {"factor": fid, "question": spec["question"], "type": spec["kind"], "value": None, "label": "Unknown", "why": ""}
    if isinstance(seen, C.Undecided):
        return {**out, "why": seen.reason}
    if spec["best"] == "Validated" and not seen.provable:
        return {**out, "why": seen.why or f"the test's answer was {json.dumps(seen.value)}, but it cannot prove that"}
    out.update(value=seen.value, label=spec["best"], why=seen.why or "read from the message")
    if spec["best"] == "Inferred":
        out.update(confidence=seen.confidence, disprove=seen.disprove)
    return out


def run(raw: bytes, dns=None, ip=None, helo=None, src: C.Sources | None = None) -> dict:
    parsed = C.Parsed(raw, dns=dns, ip=ip, helo=helo, src=src)
    return {"message_sha256": V.message_sha256(raw), "findings": [finding(fid, parsed) for fid in FACTORS]}


def _show(value) -> str:
    if value is None:
        return "-"
    if isinstance(value, bool):
        return "yes" if value else "no"
    return ", ".join(value) if isinstance(value, list) else str(value)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("message")
    ap.add_argument("--json", action="store_true")
    V.add_source_arguments(ap)
    a = ap.parse_args(argv)
    try:
        with open(a.message, "rb") as f:
            raw = f.read()
        report = run(raw, Dns() if a.live else None, a.ip, a.helo, V.sources(raw, a))
    except (OSError, ValueError, DnsError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if a.json:
        print(json.dumps(report, indent=2))
        return 0
    print(f"message_sha256 {report['message_sha256']}")
    for r in report["findings"]:
        value = _show(r["value"])
        label = f"{r['label']} ({r['confidence']})" if r.get("confidence") else r["label"]
        line = f"{r['factor']:<12}{label:<19}{value}  [{r['why']}]"
        print("".join(c if c.isascii() and c.isprintable() else "?" for c in line))     # the message can hold terminal codes
    return 0


if __name__ == "__main__":
    sys.exit(main())
