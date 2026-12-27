#!/usr/bin/env python3
"""Check an AI's analysis of one email against evidence. Standard library only, Python 3.9+.

    python verify_analysis.py --blank message.eml > analysis.json      # the form for the AI to fill in
    python verify_analysis.py message.eml analysis.json [--json] [--strict]
        [--live] [--ip 192.0.2.1] [--helo mail.example.org] [--prefs worksheet.html --share shared.json --approve factor-id ...]

An analysis is {"factors": {"<factor id>": {"answer", "label", "quote", "clues", "confidence", "disprove"}}}. An AI may
claim Observed, Inferred or Unknown. Only this program awards Validated, and only where a check confirms the answer.

Status of each factor:
  CONFIRMED         a check agrees; the label becomes Validated
  CONTRADICTED      a check disagrees
  NOT_CONTRADICTED  a check agrees but cannot prove it (it looked and found nothing); the claimed label stands
  UNCONFIRMED       a check could not reproduce the claim but cannot rule it out (it found nothing, or DNS differs now)
  WELL_FORMED       the claim is complete (Observed: its quote is in the message); no check exists yet
  UNSUPPORTED       an Observed quote is not in the message
  INVALID           wrong type, unknown factor, a claimed Validated, or missing clues, confidence or disproof
  UNVERIFIABLE      a Validated-capable factor with no check that can decide it in this run
  NOT_CLAIMED       the analysis says nothing, or says Unknown
Exit code: 0 no failures, 1 any CONTRADICTED, UNSUPPORTED or INVALID (--strict: also UNCONFIRMED and UNVERIFIABLE), 2 bad input.
Most checks need only the message. auth-spf and auth-dkim also need DNS, so they run only with --live, which asks the
sender's name servers about the sender (they can see that); without it they are UNVERIFIABLE. --ip and --helo override
the connecting address and HELO name read from the top Received line. An UNVERIFIABLE result says why. History and other live-network factors have no check yet.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import checks as C  # noqa: E402
import history_checks as H  # noqa: E402
import live_checks as L  # noqa: E402
import message_checks as M  # noqa: E402
import share as S  # noqa: E402
from dnsutil import Dns, DnsError  # noqa: E402
from factors import FACTORS  # noqa: E402

CHECKS = {**C.CHECKS, **M.CHECKS, **H.CHECKS, **L.CHECKS}      # one for every factor
CLAIMABLE = ("Observed", "Inferred", "Unknown")
CONFIDENCE = ("low", "medium", "high")
FAILURES = ("CONTRADICTED", "UNSUPPORTED", "INVALID")
SOFT = ("UNCONFIRMED", "UNVERIFIABLE")
FIELDS = ("answer", "label", "quote", "clues", "confidence", "disprove")


def valid(kind, v) -> bool:
    if kind == "bool":
        return isinstance(v, bool)
    if kind == "int":
        return type(v) is int and v >= 0
    if kind == "str":
        return isinstance(v, str) and bool(v.strip())
    return isinstance(v, list) and bool(v) and all(isinstance(x, str) and x.strip() for x in v)


def judge(fid: str, entry, parsed: C.Parsed) -> dict:
    spec = FACTORS[fid]
    out = {"factor": fid, "status": "", "label": None, "claimed_label": None, "answer": None,
           "evidence": None, "confidence": None, "reason": ""}

    def done(status, reason, label=None):
        out.update(status=status, reason=reason, label=label if label is not None else out["claimed_label"])
        return out

    if not isinstance(entry, dict) or all(entry.get(k) is None for k in FIELDS):
        return done("NOT_CLAIMED", "nothing claimed", label="Unknown")
    label = entry.get("label")
    out["claimed_label"], out["answer"] = label, entry.get("answer")
    if label == "Validated":
        return done("INVALID", "an AI cannot award itself Validated")
    if label not in CLAIMABLE:
        return done("INVALID", "label must be Observed, Inferred or Unknown")
    if label == "Unknown":
        return done("NOT_CLAIMED", "claimed Unknown")
    if not valid(spec["kind"], entry.get("answer")):
        return done("INVALID", f"answer must be a {spec['kind']}")
    if label == "Observed":
        quote = entry.get("quote")
        if not isinstance(quote, str) or not quote.strip():
            return done("INVALID", "Observed needs the supporting quote")
        out["evidence"] = quote
        if C.squash(quote) not in parsed.searchable:
            return done("UNSUPPORTED", "the quote is not in the message")
    else:
        clues, conf, disprove = entry.get("clues"), entry.get("confidence"), entry.get("disprove")
        if not (isinstance(clues, list) and clues and all(isinstance(c, str) and c.strip() for c in clues)):
            return done("INVALID", "Inferred needs clues")
        if conf not in CONFIDENCE:
            return done("INVALID", "confidence must be low, medium or high")
        if not isinstance(disprove, str) or not disprove.strip():
            return done("INVALID", "Inferred needs what would disprove it")
        out["evidence"], out["confidence"] = "; ".join(clues), conf

    seen = CHECKS[fid](parsed)
    if isinstance(seen, C.Undecided):
        if spec["best"] == "Validated":
            return done("UNVERIFIABLE", seen.reason)
        return done("WELL_FORMED", f"complete; not independently checked: {seen.reason}")
    if not seen.agrees(out["answer"]):
        if seen.provable:
            return done("CONTRADICTED", "a check shows the opposite")
        return done("UNCONFIRMED", "the check could not reproduce the claim, and cannot rule it out")
    if seen.provable:
        return done("CONFIRMED", "a check agrees", label="Validated" if spec["best"] == "Validated" else None)
    if seen.why:
        return done("NOT_CONTRADICTED", "a check found the same; it is not proof")
    return done("NOT_CONTRADICTED", "nothing found that contradicts it; absence is not proof")


def verify(raw: bytes, analysis: dict, dns=None, ip: str | None = None, helo: str | None = None,
           src: C.Sources | None = None) -> list[dict]:
    if not isinstance(analysis, dict) or not isinstance(analysis.get("factors"), dict):
        raise ValueError('the analysis must be {"factors": {...}}')
    claimed = analysis.get("message_sha256")
    if claimed is not None and str(claimed).strip().lower() != message_sha256(raw):
        raise ValueError("message_sha256 is not this message's: the analysis was made for another file, or the file has changed")
    parsed = C.Parsed(raw, dns=dns, ip=ip, helo=helo, src=src)
    results = []
    for fid, entry in analysis["factors"].items():
        if fid not in FACTORS:
            results.append({"factor": fid, "status": "INVALID", "label": None, "claimed_label": None, "answer": None,
                            "evidence": None, "confidence": None, "reason": "unknown factor"})
        else:
            results.append(judge(fid, entry, parsed))
    for fid in FACTORS:
        if fid not in analysis["factors"]:
            results.append(judge(fid, None, parsed))
    return results


def message_sha256(raw: bytes) -> str:
    """Of the file's bytes, so a copy saved again with other line endings has another one."""
    return hashlib.sha256(raw).hexdigest()


def blank_form(raw: bytes) -> dict:
    return {"message_sha256": message_sha256(raw), "factors": {fid: {"question": s["question"], "kind": s["kind"], "answer": None, "label": None,
                              "quote": None, "clues": None, "confidence": None, "disprove": None}
                        for fid, s in FACTORS.items()}}


def add_source_arguments(ap: argparse.ArgumentParser) -> None:
    ap.add_argument("--live", action="store_true", help="also ask DNS, Spamhaus and the domain registry about the sender's domain")
    ap.add_argument("--ip", help="the address that delivered the message, if the top Received line does not show it")
    ap.add_argument("--helo", help="the name the delivering server gave itself, if the top Received line does not show it")
    ap.add_argument("--history", nargs="*", default=[], help="your mail: mbox files, or folders of .mbox and .eml files")
    ap.add_argument("--me", nargs="*", default=[], help="your own addresses, to tell sent mail from received")
    ap.add_argument("--request-date", type=H.parse_day, metavar="YYYY-MM-DD", help="the day you asked this sender to stop")
    ap.add_argument("--event-date", type=H.parse_day, metavar="YYYY-MM-DD", help="the day anything else changed, for beh-after")
    ap.add_argument("--alias", nargs="*", default=[], help="an address you gave to this sender and nobody else")
    ap.add_argument("--compare", metavar="OTHER.eml", help="the same mailing as another address of yours received it")


def other_copy(raw: bytes, path: str) -> C.Parsed:
    with open(path, "rb") as f:
        this, other = C.Parsed(raw), C.Parsed(f.read())

    def mailing(p):
        return C._from_domain(p), C.squash(str(p.msg.get("Subject") or ""))
    if mailing(this) != mailing(other):
        raise ValueError("--compare needs the same mailing: the From domain and the Subject must match")
    if C._addresses(this, "To") == C._addresses(other, "To"):
        raise ValueError("--compare needs a copy sent to another address; these two have the same To")
    return other


def sources(raw: bytes, a) -> C.Sources:
    history = None
    if a.history:
        domain = C._from_domain(C.Parsed(raw))
        if not domain:
            raise ValueError("--history needs a message with a single From address")
        history = H.History(a.history, H.registrable_domain(domain), a.me, a.alias)
    return C.Sources(history, L.Rdap() if a.live else None, a.request_date, tuple(a.alias),
                     other_copy(raw, a.compare) if a.compare else None, a.event_date)


def _write(path: str, obj) -> None:
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        json.dump(obj, f, indent=2)
        f.write("\n")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("message")
    ap.add_argument("analysis", nargs="?")
    ap.add_argument("--blank", action="store_true", help="print the form for the AI and stop")
    ap.add_argument("--json", action="store_true", help="print results as JSON (private: includes reasons)")
    ap.add_argument("--strict", action="store_true")
    add_source_arguments(ap)
    ap.add_argument("--prefs", help="your filled-in worksheet (HTML)")
    ap.add_argument("--share", help="write the shareable report here (needs --prefs)")
    ap.add_argument("--approve", nargs="*", default=[], help="inferred factors whose wording you reviewed")
    a = ap.parse_args(argv)
    try:
        with open(a.message, "rb") as f:
            raw = f.read()
        if a.blank:
            print(json.dumps(blank_form(raw), indent=2))
            return 0
        if not a.analysis:
            ap.error("an analysis file is required unless --blank")
        with open(a.analysis, encoding="utf-8") as f:
            analysis = json.load(f)
        results = verify(raw, analysis, dns=Dns() if a.live else None, ip=a.ip, helo=a.helo, src=sources(raw, a))
        if analysis.get("message_sha256") is None:
            print("note: the analysis has no message_sha256, so nothing shows it was made for this message", file=sys.stderr)
        if a.share:
            if not a.prefs:
                ap.error("--share needs --prefs")
            with open(a.prefs, encoding="utf-8") as f:
                prefs = S.prefs_from_worksheet(f.read())
            prefs["approved"] = set(a.approve)
            report = S.build_report(results, prefs)
            _write(a.share, report)
            print(f"wrote {a.share}: {len(report['findings'])} shared, {len(report['withheld'])} withheld (listed in the file)",
                  file=sys.stderr)
    except (OSError, ValueError, DnsError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if a.json:
        print(json.dumps(results, indent=2))
    else:
        for r in results:
            print(f"{r['status']:<17}{r['factor']:<12}{r['label'] or '-':<10}{r['reason']}")
    bad = FAILURES + (SOFT if a.strict else ())
    return 1 if any(r["status"] in bad for r in results) else 0


if __name__ == "__main__":
    sys.exit(main())
