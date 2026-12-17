#!/usr/bin/env python3
"""Run every automated check in the repo and print one line per check. Exit code 1 if any fail.

    python check.py

Needs code/TrustedSenderService/requirements-dev.txt for the DynamoDB and contract tests (they skip without it).
The browser test (code/TransFormeR/tests/dom_test.js) runs only if Node is installed and `npm install` was run in that folder.
Not covered: anything that calls AWS (the setup scripts, race_check.py), tls_audit.py, and the
trust classifier tests (trust_classifier.py is not in the repo).
"""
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
    # by name: test_trust_classifier.py stays out until trust_classifier.py is in the repo (BACKLOG.md)
    ("Message comparison tests", "code/EmailAnalysis", DISCOVER + ["-p", "test_compare_eml.py"]),
]


def main() -> int:
    failed = 0
    for name, folder, cmd in CHECKS:
        p = subprocess.run(cmd, cwd=os.path.join(ROOT, folder), capture_output=True, text=True)
        lines = [l for l in (p.stdout + p.stderr).strip().splitlines() if l.strip()]
        print(f"{'ok  ' if p.returncode == 0 else 'FAIL'} {name}: {lines[-1] if lines else ''}")
        if p.returncode != 0:
            failed += 1
            print("\n".join(lines[-25:]))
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
