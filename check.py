#!/usr/bin/env python3
"""Run every automated check in the repo and print one line per check. Exit code 1 if any fail.

    python check.py

Needs code/TrustedSenderService/requirements-dev.txt for the DynamoDB and contract tests (they skip without it).
The browser test (code/FormRenderer/dom_test.js) runs only if Node is installed and `npm install` was run in that folder.
Not covered: anything that calls AWS (the setup scripts, race_check.py), and EmailAnalysis.
"""
import os
import shutil
import subprocess
import sys

ROOT = os.path.dirname(os.path.abspath(__file__))
PY = sys.executable
CHECKS = [
    ("dictionary lint", "code/data-dictionary", [PY, "dictlint.py"]),
    ("TrustedSenderService tests", "code/TrustedSenderService",
     [PY, "-m", "unittest", "test_trusted_sender_service", "test_dynamodb_store", "test_forwarder"]),
    ("FormRenderer tests", "code/FormRenderer", [PY, "test_render.py"]),
    ("AWS gate and fork request shapes", "config/implementation_guides/aws/gate",
     [PY, "-m", "unittest", "test_gate_mailmanager", "test_fork_test_mailmanager"]),
    ("SNS intake tests", "code/EmailAnalysis/intake", [PY, "-m", "unittest", "test_sns_intake"]),
    ("Message comparison tests", "code/EmailAnalysis", [PY, "-m", "unittest", "test_compare_eml"]),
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
    folder = os.path.join(ROOT, "code", "FormRenderer")
    if shutil.which("node") and os.path.isdir(os.path.join(folder, "node_modules", "jsdom")):
        p = subprocess.run(["node", "dom_test.js"], cwd=folder, capture_output=True, text=True)
        print(f"{'ok  ' if p.returncode == 0 else 'FAIL'} FormRenderer browser test: {(p.stdout + p.stderr).strip().splitlines()[-1][:80]}")
        failed += 0 if p.returncode == 0 else 1
    else:
        print("skip FormRenderer browser test: needs Node and `npm install` in code/FormRenderer")
    print("\nAll checks passed." if not failed else f"\n{failed} check(s) failed.")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
