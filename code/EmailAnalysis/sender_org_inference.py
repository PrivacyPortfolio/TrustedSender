"""
sender_org_inference.py

Given a sender_report.csv (from mbox_sender_analysis.py), produces a
suggested organization name and an "is this domain the actual
organization, or just an intermediary/ESP relaying on their behalf"
guess for each sender — meant to speed up the manual review you were
already doing, not replace it. Every row is a SUGGESTION with a
confidence flag, not a final answer.

METHOD (transparent, editable — this is not a black box):
  1. Strip known infrastructure/tracking subdomain prefixes (e.g.
     "email.", "engage.", "px.", "notifications.") to get closer to the
     core domain.
  2. Check the resulting root domain against a curated list of KNOWN
     INTERMEDIARY domains (ATS platforms, ESPs, marketing/notification
     vendors) — companies whose domain shows up as a sender, but who are
     relaying on behalf of someone else, not the organization you
     actually have a relationship with.
  3. If not a known intermediary, extract the domain's core token
     (the part before the TLD, with common corporate suffixes like
     "inc"/"group"/"llc" stripped) as the organization name guess.
  4. If IS a known intermediary, look for an organization-identifying
     token elsewhere — usually a subdomain prefix (e.g.
     "acmecorp.wd5.myworkday.com" -> "acmecorp") — since ATS/HR platforms
     commonly put the client organization's name in a subdomain.

BOTH LISTS BELOW ARE STARTER SETS BASED ON WHAT SHOWED UP IN YOUR OWN
REPORT — extend them as you find more. This is meant to be edited by you
over time, not treated as complete or authoritative out of the box.

USAGE:
    python sender_org_inference.py report.csv --out report_with_org.csv
"""

import argparse
import csv
import os
import re
import sys
from dataclasses import dataclass, field


# Domains that are relaying/hosting on behalf of a SPECIFIC OTHER
# organization, where that organization's name is typically findable in
# a subdomain prefix (e.g. "acmecorp.wd5.myworkday.com" -> "acmecorp").
# Extend as you find more ATS/HR platforms with this pattern.
SUBDOMAIN_CARRIES_ORG_NAME = {
    "myworkday.com", "wd5.myworkday.com",
    "teamtailor-mail.com", "comeet-notifications.com",
}

# Domains that ARE a recognizable organization/platform in their own
# right, but which also commonly relay content on behalf of third
# parties (e.g. Indeed sends its own account emails AND relays job
# postings from individual employers — headers alone can't reliably
# tell you which). Org guess falls back to the platform's own name;
# the note flags the ambiguity for manual review rather than guessing
# wrong silently.
KNOWN_DUAL_ROLE_PLATFORMS = {
    "indeed.com": "Indeed",
    "jobalert.indeed.com": "Indeed",
    "linkedin.com": "LinkedIn",
    "e.linkedin.com": "LinkedIn",
    "cs.linkedin.com": "LinkedIn",
    "engage.microsoft.com": "Microsoft",
    "promomail.microsoft.com": "Microsoft",
    # Meeting, webinar, event and scheduling services: an invitation from one of these is usually somebody else's.
    "zoom.us": "Zoom", "zoomgov.com": "Zoom", "webex.com": "Webex", "google.com": "Google", "gotowebinar.com": "GoTo",
    "gotomeeting.com": "GoTo", "goto.com": "GoTo", "on24.com": "ON24", "livestorm.co": "Livestorm", "demio.com": "Demio",
    "bigmarker.com": "BigMarker", "airmeet.com": "Airmeet", "hopin.com": "Hopin", "eventbrite.com": "Eventbrite",
    "eventbritemail.com": "Eventbrite", "cvent.com": "Cvent", "cvent-planner.com": "Cvent", "luma-mail.com": "Luma",
    "lu.ma": "Luma", "meetup.com": "Meetup", "calendly.com": "Calendly", "docusign.net": "Docusign",
}

# Pure infrastructure/relay domains with no organization identity of
# their own worth surfacing — always low confidence, no subdomain logic.
PURE_INFRASTRUCTURE_DOMAINS = {
    "amazonses.com", "sendgrid.net", "mailgun.org", "postmarkapp.com",
    "sparkpostmail.com", "mandrillapp.com", "sendinblue.com",
    "klaviyomail.com", "mcsv.net", "bounces.amazon.com",
    "greenhouse.io", "lever.co", "icims.com", "jobvite.com",
    "bamboohr.com", "careerplug.com", "fountain.com", "smartrecruiters.com",
    "px.innovaccerinc.com",
}

KNOWN_INTERMEDIARY_DOMAINS = SUBDOMAIN_CARRIES_ORG_NAME | set(KNOWN_DUAL_ROLE_PLATFORMS) | PURE_INFRASTRUCTURE_DOMAINS

# Subdomain prefixes that are infrastructure/purpose labels, not part of
# an organization's identity — stripped before attempting to extract an
# org name token.
NOISE_SUBDOMAIN_PREFIXES = {
    "email", "mail", "e", "engage", "px", "app", "careers", "jobs", "hr",
    "notifications", "notify", "news", "support", "cs", "no-reply",
    "noreply", "donotreply", "do-notreply", "alert", "alerts",
    "account", "accounts", "security", "login", "register", "registrar",
    "bounces", "postmaster", "info", "updates", "digest",
}

CORPORATE_SUFFIXES_TO_STRIP = {
    "inc", "incorporated", "llc", "ltd", "limited", "corp", "corporation",
    "group", "co", "company", "holdings", "global", "worldwide",
}


# Of those, the ones safe to cut from the end of a joined-up name. "co" and "global" are not: Costco, Cisco, Sysco.
JOINED_SUFFIXES = ("incorporated", "corporation", "holdings", "group", "corp", "inc", "llc", "ltd")


def strip_noise_prefixes(domain_parts: list) -> list:
    """Remove leading subdomain labels that are known noise (email.,
    notifications., etc.), stopping at the first label that isn't noise."""
    result = list(domain_parts)
    while len(result) > 2 and result[0].lower() in NOISE_SUBDOMAIN_PREFIXES:
        result = result[1:]
    return result


def registrable_domain(full_domain: str) -> str:
    """Best-effort extraction of the 'core' domain (SLD + TLD), without
    an external public-suffix-list dependency. Handles the common
    two-part TLD cases seen in practice (co.uk, com.au) with a small
    hardcoded list; not exhaustive for every ccTLD, but covers the
    overwhelming majority of business email domains."""
    parts = full_domain.lower().split(".")
    two_part_tlds = {"co.uk", "com.au", "co.jp", "com.br", "co.nz", "com.mx", "org.uk", "gov.uk", "ac.uk", "nhs.uk", "org.au",
                     "gov.au", "net.au", "edu.au", "govt.nz", "org.nz", "co.in", "co.za", "co.kr", "com.sg", "com.hk"}
    if len(parts) >= 3 and ".".join(parts[-2:]) in two_part_tlds:
        return ".".join(parts[-3:])
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return full_domain


def guess_org_name(core_token: str) -> str:
    """Clean up a domain's core token into a readable org name guess:
    strip common corporate suffixes, title-case it."""
    token = core_token
    while "-" in token and token.rpartition("-")[2] in CORPORATE_SUFFIXES_TO_STRIP:
        token = token.rpartition("-")[0]
    for suffix in JOINED_SUFFIXES:
        if token.endswith(suffix) and len(token) > len(suffix) + 2:
            token = token[: -len(suffix)]
            break
    return token.strip("-_").title() if token else core_token.title()


def infer_organization(domain: str):
    """Returns (org_name_guess, is_likely_intermediary, confidence, note)."""
    domain = domain.lower().strip()
    root = registrable_domain(domain)

    if domain in KNOWN_DUAL_ROLE_PLATFORMS or root in KNOWN_DUAL_ROLE_PLATFORMS:
        platform_name = KNOWN_DUAL_ROLE_PLATFORMS.get(domain) or KNOWN_DUAL_ROLE_PLATFORMS.get(root)
        return (
            platform_name,
            True,
            "medium",
            f"{platform_name} is both a real organization AND relays mail on behalf of "
            f"third parties (e.g. employers posting jobs) — verify which applies here.",
        )

    if domain in SUBDOMAIN_CARRIES_ORG_NAME or root in SUBDOMAIN_CARRIES_ORG_NAME:
        parts = domain.split(".")
        if len(parts) > 2:
            prefix_candidate = parts[0]
            if prefix_candidate.lower() not in NOISE_SUBDOMAIN_PREFIXES:
                return (
                    guess_org_name(prefix_candidate),
                    True,
                    "medium",
                    f"Known ATS/platform domain ({root}); org guess taken from subdomain prefix '{prefix_candidate}' — verify manually.",
                )
        return (
            None,
            True,
            "low",
            f"Known ATS/platform domain ({root}); no org-identifying subdomain token found.",
        )

    if domain in PURE_INFRASTRUCTURE_DOMAINS or root in PURE_INFRASTRUCTURE_DOMAINS:
        return (
            None,
            True,
            "low",
            f"Pure infrastructure/relay domain ({root}) — no organization identity of its own.",
        )

    # Not a known intermediary — treat root domain's core token as the
    # organization name candidate.
    root_parts = root.split(".")
    core_token = root_parts[0] if root_parts else root
    return (
        guess_org_name(core_token),
        False,
        "medium",
        f"Domain not in known-intermediary list; treating '{core_token}' as the likely organization name — verify manually, especially for uncommon TLDs.",
    )


# Anyone can have an address at these, so the domain says nothing about an organization.
SHARED_MAIL_DOMAINS = {
    "gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "live.com", "msn.com", "yahoo.com", "aol.com",
    "icloud.com", "me.com", "proton.me", "protonmail.com", "comcast.net",
}
MIN_NAME = 4             # a shorter company name turns up inside ordinary text


@dataclass
class Behind:
    """Which organization a message seems to be for. Always a guess: a sender can write any name and any Reply-To."""
    organization: str
    domain: str
    known: bool                                  # the owner has mail from this domain
    confidence: str                              # low or medium, never more
    clues: list = field(default_factory=list)    # where it was found, not what it says


def is_intermediary(domain: str) -> bool:
    return bool({domain, registrable_domain(domain)} & KNOWN_INTERMEDIARY_DOMAINS)


def _calendar_organizer(msg):
    """(name, address) of the ORGANIZER in an attached invitation."""
    for part in msg.walk():
        if part.get_content_type() == "text/calendar":
            text = re.sub(r"\r?\n[ \t]", "", (part.get_payload(decode=True) or b"").decode("utf-8", "replace"))
            found = re.search(r"^ORGANIZER([^\r\n]*?):mailto:([^\s\r\n]+)", text, re.I | re.M)
            if found:
                name = re.search(r';CN=(?:"([^"]*)"|([^;:]*))', found.group(1), re.I)
                return (name.group(1) or name.group(2) or "") if name else "", found.group(2).lower()
    return "", ""


def organization_behind(raw, known, own=()):
    """The organization a message is sent for, or None. It is asked only when the From domain is a known intermediary or
    one that is not in `known`, the domains the owner already has mail from. `own` is the owner's domains.

    Clues that name a domain (Reply-To, a calendar invitation's organizer) count 3, a company name in the sender's or the
    organizer's name 2, and a link, an address or a name in the subject or body 1. The confidence is medium only when one
    organization has two kinds of clue, one of them not from the body, and leads every other by 2.
    """
    sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "verify"))
    import checks as C
    import message_checks as M
    from email.utils import getaddresses

    parsed = C.Parsed(raw) if isinstance(raw, bytes) else raw      # verify/checks.Parsed, if it was read already
    sender = C._from_domain(parsed) or ""
    root = registrable_domain(sender)
    known = {registrable_domain(d) for d in known} - {""}
    if "." not in sender or root in SHARED_MAIL_DOMAINS or (root in known and not is_intermediary(sender)):
        return None
    skip = {root, ""} | {registrable_domain(d) for d in own} | SHARED_MAIL_DOMAINS

    def usable(domain):
        domain = registrable_domain(domain.lower().strip("."))
        return "" if domain in skip or is_intermediary(domain) or "." not in domain else domain

    score, clues = {}, {}

    def add(domain, points, clue):
        if domain and clue not in clues.setdefault(domain, []):
            clues[domain].append(clue)
            score[domain] = score.get(domain, 0) + points

    organizer_name, organizer = _calendar_organizer(parsed.msg)
    for address in C._addresses(parsed, "Reply-To"):
        add(usable(address.rpartition("@")[2]), 3, "Reply-To")
    add(usable(organizer.rpartition("@")[2]), 3, "calendar organizer")

    shown = " ".join(n for n, _ in getaddresses([str(v) for v in parsed.msg.get_all("From", [])]))
    text = M.body(parsed)
    linked = {usable((M.urlparse(h).hostname or "")) for h, _ in M.links(parsed)}
    linked |= {usable(d) for d in re.findall(r"https?://([\w.-]+)", text)} | {usable(d) for d in re.findall(r"[\w.+-]+@([\w-]+(?:\.[\w-]+)+)", text)}
    for domain in known:
        if not usable(domain):
            continue
        name = infer_organization(domain)[0] or ""
        if len(name) >= MIN_NAME:
            word = re.compile(rf"(?<![\w@./-]){re.escape(name[0])}(?i:{re.escape(name[1:])})(?![\w@/-]|\.\w)")   # as a name: with a capital
            for where, points, value in (("sender's name", 2, shown), ("calendar organizer's name", 2, organizer_name),
                                         ("subject", 1, str(parsed.msg.get("Subject") or "")), ("body", 1, text)):
                if word.search(value):
                    add(domain, points, where)
        if domain in linked:
            add(domain, 1, "link or address in the body")
    if not score:
        return None
    ranked = sorted(score, key=lambda d: (-score[d], d not in known, d))
    best, second = ranked[0], score[ranked[1]] if len(ranked) > 1 else 0
    if score[best] == second:
        return None                                  # several fit equally well: naming one would be a coin toss
    outside_body = set(clues[best]) - {"body", "link or address in the body"}
    sure = len(clues[best]) >= 2 and outside_body and score[best] - second >= 2
    return Behind(infer_organization(best)[0] or best, best, best in known, "medium" if sure else "low", clues[best])


def main() -> int:
    parser = argparse.ArgumentParser(description="Add organization-guess columns to a sender_report.csv")
    parser.add_argument("report_csv", help="Path to sender_report.csv from mbox_sender_analysis.py")
    parser.add_argument("--out", default="report_with_org.csv", help="Output CSV path")
    parser.add_argument("--message", metavar="FILE.eml", help="say which organization this message seems to be for, and write no file")
    args = parser.parse_args()

    try:
        with open(args.report_csv, newline="", encoding="utf-8-sig") as f:
            reader = csv.DictReader(f)
            rows = list(reader)
    except OSError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if "domain" not in (reader.fieldnames or []):
        print("error: this is not a CSV report from mbox_sender_analysis.py: it has no domain column", file=sys.stderr)
        return 2
    if args.message:
        try:
            with open(args.message, "rb") as f:
                behind = organization_behind(f.read(), {row.get("domain") or "" for row in rows})
        except OSError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        if behind is None:
            print("Nothing to add: the sender is not an intermediary or a stranger, or no single organization stands out.")
        else:
            print(f"Seems to be for {behind.organization} ({behind.domain}), confidence {behind.confidence}; "
                  f"{'you have' if behind.known else 'you have no'} mail from them; found in: {', '.join(behind.clues)}")
            print("This is a guess. A sender can write any name, so check with the organization before you rely on it.")
        return 0
    fieldnames = reader.fieldnames + ["org_guess", "is_likely_intermediary", "org_guess_confidence", "org_guess_note"]

    for row in rows:
        org_guess, is_intermediary, confidence, note = infer_organization(row.get("domain") or "")
        row["org_guess"] = org_guess or ""
        row["is_likely_intermediary"] = is_intermediary
        row["org_guess_confidence"] = confidence
        row["org_guess_note"] = note

    with open(args.out, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)

    print(f"Wrote {len(rows)} rows with organization guesses to {args.out}")
    print("Every row is a SUGGESTION for manual review — not a final answer.")
    print("Extend KNOWN_INTERMEDIARY_DOMAINS and NOISE_SUBDOMAIN_PREFIXES in this script as you find gaps.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
