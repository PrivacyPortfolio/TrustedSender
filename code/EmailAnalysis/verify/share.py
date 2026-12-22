"""The shareable report. Private by default, in the way public_projection is: only fields on an allowlist leave, and a
factor is shared only if the owner marked Share = yes. Reasons, statuses and the owner's notes never leave.

A shared finding is {factor, label, answer, evidence, confidence}. Evidence is the quoted text (Observed) or the clues
(Inferred), cleaned of addresses, link paths and queries, phone numbers and long identifiers. Code cannot tell abusive
or inflammatory wording, or a person's name, from other text, so an Inferred finding is shared only after the owner
approves its factor, and the owner's own "do not show me" list is applied to every finding.
"""
from __future__ import annotations

import re
from html.parser import HTMLParser
from urllib.parse import urlparse

from factors import FACTORS

SHAREABLE = ("CONFIRMED", "NOT_CONTRADICTED", "WELL_FORMED")
MAX_TEXT = 300
MAX_ANSWER = 80

_URL = re.compile(r"https?://[^\s<>\"')]+", re.I)
_EMAIL = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
_PHONE = re.compile(r"(?<!\w)\+?\d[\d\s().-]{7,}\d")
_TOKEN = re.compile(r"\b(?=[A-Za-z0-9_-]*\d)(?=[A-Za-z0-9_-]*[A-Za-z])[A-Za-z0-9_-]{20,}\b")


def _site(m: re.Match) -> str:
    u = urlparse(m.group(0))
    return f"{u.scheme}://{u.hostname or '[link]'}"


def scrub(text: str) -> str:
    text = _URL.sub(_site, text)
    for pattern, tag in ((_EMAIL, "[address]"), (_PHONE, "[phone]"), (_TOKEN, "[id]")):
        text = pattern.sub(tag, text)
    text = re.sub(r"\s+", " ", text).strip()
    return text if len(text) <= MAX_TEXT else text[: MAX_TEXT - 1] + "…"


def _answer(kind: str, v):
    """The answer as it may leave, or None if its shape is not safe."""
    if kind in ("bool", "int"):
        return v
    if kind == "str" and isinstance(v, str):
        return scrub(v)[:MAX_ANSWER]
    if kind == "list" and isinstance(v, list) and len(v) <= 10:
        return [scrub(x)[:MAX_ANSWER] for x in v if isinstance(x, str)]
    return None


def build_report(results: list[dict], prefs: dict) -> dict:
    """prefs: share {factor: 'yes'}, prohibitions [str], approved {factor}, disputes_to str. Raises if there is no
    way to dispute, because a shared finding must say how to dispute it."""
    if not str(prefs.get("disputes_to", "")).strip():
        raise ValueError("fill in 'Disputes go to' before sharing: a report must say how to dispute a finding")
    findings, withheld = [], []
    banned = [p.lower() for p in prefs.get("prohibitions", []) if p.strip()]
    for r in results:
        fid = r["factor"]
        if fid not in FACTORS or str(prefs.get("share", {}).get(fid, "")).strip().lower() != "yes":
            continue
        why = None
        if r["status"] not in SHAREABLE:
            why = "not_reliable"
        elif r["label"] == "Inferred" and fid not in prefs.get("approved", set()):
            why = "needs_review"
        elif r["label"] == "Inferred" and r["confidence"] == "low":
            why = "low_confidence"
        answer = _answer(FACTORS[fid]["kind"], r["answer"]) if why is None else None
        if why is None and answer is None:
            why = "unsafe_answer"
        evidence = scrub(r["evidence"]) if r["evidence"] else None
        if why is None and any(b in f"{answer} {evidence} {fid}".lower() for b in banned):
            why = "prohibited"
        if why:
            withheld.append({"factor": fid, "why": why})
        else:
            findings.append({"factor": fid, "label": r["label"], "answer": answer, "evidence": evidence,
                             "confidence": r["confidence"]})
    return {"findings": findings, "withheld": withheld, "disputes_to": prefs["disputes_to"].strip()}


class _Sheet(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.rows, self._row, self._cell, self.text = [], None, None, []

    def handle_starttag(self, tag, attrs):
        if tag == "tr":
            self._row = []
        elif tag in ("td", "th") and self._row is not None:
            self._cell = []

    def handle_endtag(self, tag):
        if tag in ("td", "th") and self._cell is not None:
            self._row.append((tag, " ".join(self._cell).strip()))
            self._cell = None
        elif tag == "tr" and self._row is not None:
            self.rows.append(self._row)
            self._row = None

    def handle_data(self, data):
        self.text.append(data)
        if self._cell is not None:
            self._cell.append(data)


def prefs_from_worksheet(html: str) -> dict:
    """Read the owner's filled-in Decision-Factors worksheet: the Share column, the 'Do not show me' cells and
    'Disputes go to'. An empty Share cell means no."""
    sheet = _Sheet()
    sheet.feed(html)
    share, prohibitions, in_prohibitions = {}, [], False
    for row in sheet.rows:
        cells = [c for _, c in row]
        if len(row) == 1 and row[0][0] == "th":
            in_prohibitions = cells[0].lower().startswith("do not show me")
        elif len(row) == 7 and cells[0] in FACTORS:
            share[cells[0]] = cells[6].lower()
        elif len(row) == 1 and in_prohibitions and cells[0]:
            prohibitions.append(cells[0])
    m = re.search(r"Disputes go to:\s*([^\n]*)", " ".join(sheet.text).replace("\xa0", " "))
    disputes = re.sub(r"[_\s]+$|^[_\s]+", "", m.group(1)) if m else ""
    return {"share": share, "prohibitions": prohibitions, "disputes_to": "" if set(disputes) <= {"_"} else disputes}
