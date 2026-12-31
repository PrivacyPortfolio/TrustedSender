#!/usr/bin/env python3
"""Run every automated check in the repo and print one line per check. Exit code 1 if any fail.

    python check.py --setup          once, and after an update: install everything the checks need (pip and npm)
    python check.py
    python check.py --allow-missing  run what can be run; the result says what was left out

Nothing is skipped quietly. If something the checks need is not installed, it stops at the start and says so. If a test skips
all the same, its reason is printed and the result is a failure.
Not covered: anything that calls AWS (the setup scripts, race_check.py) and tls_audit.py.
"""
import argparse
import importlib.util
import os
import re
import shutil
import subprocess
import sys

ROOT = os.path.dirname(os.path.abspath(__file__))
PY = sys.executable
DISCOVER = [PY, "-m", "unittest", "discover", "-s", "tests"]  # each component keeps its tests in its own tests/ folder
CHECKS = [
    ("Private content check tests", ".", DISCOVER),
    ("dictionary lint", "code/data-dictionary", [PY, "dictlint.py"]),
    ("artifact sets", "code/data-dictionary", [PY, "setcheck.py"]),
    ("set checker tests", "code/data-dictionary", DISCOVER),
    ("TrustedSenderService tests", "code/TrustedSenderService", DISCOVER),
    ("TrustedSenderPreferences API tests", "code/TrustedSenderPreferences", DISCOVER),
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


TRANSFORMER = os.path.join(ROOT, "code", "TransFormeR")
REQUIREMENTS = ["code/TrustedSenderService/requirements-dev.txt", "code/TrustedSenderService/requirements.txt",
                "code/TransFormeR/requirements.txt", "code/EmailAnalysis/requirements.txt"]
MODULES = {"boto3": "boto3", "moto": "moto", "jsonschema": "jsonschema", "jwt": "PyJWT", "cryptography": "cryptography",
           "dkim": "dkimpy", "dns": "dnspython", "segno": "segno", "webauthn": "webauthn"}      # what the tests import: the package that has it


def missing() -> list:
    out = [package for module, package in MODULES.items() if importlib.util.find_spec(module) is None]
    if not shutil.which("node"):
        out.append("Node (install it from nodejs.org)")
    elif not os.path.isdir(os.path.join(TRANSFORMER, "node_modules", "jsdom")):
        out.append("jsdom")
    return out


def setup() -> int:
    pip = [PY, "-m", "pip", "install"]
    for path in REQUIREMENTS:
        pip += ["-r", os.path.join(ROOT, *path.split("/"))]
    failed = subprocess.run(pip).returncode
    npm = shutil.which("npm")           # on Windows this is npm.cmd, which only its full path starts
    if npm:
        failed += subprocess.run([npm, "ci"], cwd=TRANSFORMER).returncode
    left = missing()
    print("\nReady: run python check.py" if not left and not failed else f"\nNot ready. Still missing: {', '.join(left) or 'see the error above'}")
    return 1 if left or failed else 0


SKIPPED = []
EXAMPLES = os.path.join("code", "examples")


def examples() -> list:
    """Every folder in code/examples is a scenario, and its tests run. An implementer adds one by adding a folder.
    A folder with only leftovers in it, such as one that was renamed, is not a scenario."""
    there = os.path.join(ROOT, EXAMPLES)
    return sorted(n for n in os.listdir(there) if any(f.endswith(".py") for _, _, files in os.walk(os.path.join(there, n)) for f in files))


def run(name: str, folder: str, cmd: list) -> int:
    if cmd[:3] == DISCOVER[:3]:
        cmd = [*cmd, "-v"]              # only the long form names a skipped test and its reason
    p = subprocess.run(cmd, cwd=os.path.join(ROOT, folder), capture_output=True, text=True)
    SKIPPED.extend(f"{name}: {line.strip()}" for line in p.stderr.splitlines() if re.search(r"\.\.\. skipped ", line))
    lines = [l for l in (p.stdout + p.stderr).strip().splitlines() if l.strip()]
    print(f"{'ok  ' if p.returncode == 0 else 'FAIL'} {name}: {lines[-1] if lines else ''}")
    if p.returncode != 0:
        print("\n".join(lines[-25:]))
    return 1 if p.returncode != 0 else 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Run every automated check in the repo.")
    ap.add_argument("--setup", action="store_true", help="install what the checks need, then stop")
    ap.add_argument("--allow-missing", action="store_true", help="run what can be run without what is not installed")
    args = ap.parse_args(argv)
    if args.setup:
        return setup()
    lacking = missing()
    if lacking and not args.allow_missing:
        print(f"Not run. Missing: {', '.join(lacking)}\nInstall it with: python check.py --setup")
        return 1
    failed = 0
    for name, folder, cmd in CHECKS:
        failed += run(name, folder, cmd)
    for scenario in examples():
        if os.path.isdir(os.path.join(ROOT, EXAMPLES, scenario, "tests")):
            failed += run(f"Examples: {scenario}", os.path.join(EXAMPLES, scenario), DISCOVER)
        else:
            SKIPPED.append(f"Examples: {scenario} has no tests folder")
    if importlib.util.find_spec("dkim") and importlib.util.find_spec("cryptography"):
        for name, cmd in CLASSIFIER:
            failed += run(name, "code/EmailAnalysis", cmd)
    else:
        SKIPPED.append("Trust classifier tests")
    if shutil.which("node") and os.path.isdir(os.path.join(TRANSFORMER, "node_modules", "jsdom")):
        p = subprocess.run(["node", "tests/dom_test.js"], cwd=TRANSFORMER, capture_output=True, text=True)
        print(f"{'ok  ' if p.returncode == 0 else 'FAIL'} TransFormeR browser test: {(p.stdout + p.stderr).strip().splitlines()[-1][:80]}")
        failed += 0 if p.returncode == 0 else 1
    else:
        SKIPPED.append("TransFormeR browser test")
    for line in SKIPPED:
        print("skip " + line)
    import check_private
    for where, what in check_private.in_repository():       # advice, not a failure: the pre-push hook is what stops it
        print(f"look {where}: {what}")
    covered = subprocess.run([PY, "coverage.py"], cwd=os.path.join(ROOT, "code", "data-dictionary"), capture_output=True, text=True)
    for line in covered.stdout.splitlines() if covered.returncode == 0 else ["could not be worked out: " + (covered.stderr.strip().splitlines() or ["?"])[-1]]:
        print("built " + line)                              # advice too: what is planned and not built, by what the code does
    if failed:
        print(f"\n{failed} check(s) failed.")
    elif SKIPPED:
        print(f"\nWhat ran passed, but {len(SKIPPED)} did not run: this is not a full pass.")
    else:
        print("\nAll checks passed. Nothing was skipped.")
    return 1 if failed or (SKIPPED and not args.allow_missing) else 0


if __name__ == "__main__":
    sys.exit(main())
