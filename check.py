#!/usr/bin/env python3
"""Run every automated check in the repo and print one line per check. Exit code 1 if any fail.

    python check.py

Needs code/TrustedSenderService/requirements-dev.txt for the DynamoDB and contract tests (they skip without it).
The browser test (code/TransFormeR/tests/dom_test.js) runs only if Node is installed and `npm install` was run in that folder.
The trust classifier tests run only with dkimpy installed (requirements.txt in code/EmailAnalysis) and the `openssl` command.
Not covered: anything that calls AWS (the setup scripts, race_check.py) and tls_audit.py.
"""
import importlib.util
import os
import shutil
import subprocess
import sys

ROOT = os.path.dirname(os.path.abspath(__file__))
PY = sys.executable
DISCOVER = [PY, "-m", "unittest", "discover", "-s", "tests"]  # each component keeps its tests in its own tests/ folder
CHECKS = [
    ("dictionary lint", "code/data-dictionary", [PY, "dictlint.py"]),
    ("artifact sets", "code/data-dictionary", [PY, "setcheck.py"]),
    ("set checker tests", "code/data-dictionary", DISCOVER),
    ("TrustedSenderService tests", "code/TrustedSenderService", DISCOVER),
    ("TrustedSenderPreferences API tests", "code/TrustedSenderPreferences", DISCOVER),
    ("Rewards-Seeker example", "code/examples/rewards_seeker", DISCOVER),
    ("TransFormeR tests", "code/TransFormeR", DISCOVER),
    ("AWS gate and fork request shapes", "config/implementation_guides/aws/gate", DISCOVER),
    ("SNS intake tests", "code/EmailAnalysis/intake", DISCOVER),
    ("Message comparison tests", "code/EmailAnalysis", DISCOVER + ["-p", "test_compare_eml.py"]),
    ("Mailbox report tests", "code/EmailAnalysis", DISCOVER + ["-p", "test_mailbox_reports.py"]),
    ("Analysis verification tests", "code/EmailAnalysis/verify", DISCOVER),
]


CLASSIFIER = [  # plain functions with their own runner, then unittest classes; both need dkimpy and the openssl command
    ("Trust classifier tests", [PY, "tests/test_trust_classifier.py"]),
    ("Trust classifier attack tests", DISCOVER + ["-p", "test_trust_classifier_extra.py"]),
]


def run(name: str, folder: str, cmd: list) -> int:
    p = subprocess.run(cmd, cwd=os.path.join(ROOT, folder), capture_output=True, text=True)
    lines = [l for l in (p.stdout + p.stderr).strip().splitlines() if l.strip()]
    print(f"{'ok  ' if p.returncode == 0 else 'FAIL'} {name}: {lines[-1] if lines else ''}")
    if p.returncode != 0:
        print("\n".join(lines[-25:]))
    return 1 if p.returncode != 0 else 0


def main() -> int:
    failed = 0
    for name, folder, cmd in CHECKS:
        failed += run(name, folder, cmd)
    if importlib.util.find_spec("dkim") and shutil.which("openssl"):
        for name, cmd in CLASSIFIER:
            failed += run(name, "code/EmailAnalysis", cmd)
    else:
        print("skip trust classifier tests: needs dkimpy (code/EmailAnalysis/requirements.txt) and the `openssl` command")
    folder = os.path.join(ROOT, "code", "TransFormeR")
    if shutil.which("node") and os.path.isdir(os.path.join(folder, "node_modules", "jsdom")):
        p = subprocess.run(["node", "tests/dom_test.js"], cwd=folder, capture_output=True, text=True)
        print(f"{'ok  ' if p.returncode == 0 else 'FAIL'} TransFormeR browser test: {(p.stdout + p.stderr).strip().splitlines()[-1][:80]}")
        failed += 0 if p.returncode == 0 else 1
    else:
        print("skip TransFormeR browser test: needs Node and `npm install` in code/TransFormeR")
    print("\nAll checks passed." if not failed else f"\n{failed} check(s) failed.")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
