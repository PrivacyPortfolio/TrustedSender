#!/usr/bin/env python3
"""Merge a dictionary patch. Shows what would change; writes only with --apply.

    python dictpatch.py <name>.patch.json
    python dictpatch.py <name>.patch.json --apply
    python dictpatch.py <name>.patch.json --apply --major   # needed if the patch removes anything

A patch is an object of {"dotted.path": value}. Each value replaces what is at that path, or adds it. "$remove" is a list of
dotted paths to take out.
--apply also gives the dictionary its new version: MINOR, or MAJOR with --major. A leftover "-draft" is
dropped instead, so 2.0.0-draft becomes 2.0.0. It runs check.py before and after. If the patch causes a new lint error or breaks a check that
passed, the dictionary is put back. Otherwise it adds a changelog entry, regenerates generated-keys.json,
worksheet.md and the event contract, updates draft sets and moves the patch to patches/applied/.
"""
import glob
import hashlib
import json
import os
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
os.environ["PYTHONUTF8"] = "1"  # for the scripts run below, on Windows
ROOT = os.path.dirname(os.path.dirname(HERE))


def merge(dictionary, patch):
    """Apply patch to dictionary in place. Returns one line per change."""
    changes = []
    for path in patch.get("$remove", []):
        *parents, last = path.split(".")
        node = dictionary
        for key in parents:
            node = node.get(key) if isinstance(node, dict) else None
        if not isinstance(node, dict) or last not in node:
            raise SystemExit(f"{path}: cannot be removed, because it is not in the dictionary")
        del node[last]
        changes.append(f"remove   {path}   REMOVES it")
    for path, value in patch.items():
        if path.startswith("$"):
            continue
        *parents, last = path.split(".")
        node = dictionary
        for key in parents:
            if not isinstance(node.get(key), dict):
                raise SystemExit(f"{path}: '{key}' is not in the dictionary")
            node = node[key]
        if last not in node:
            changes.append(f"add      {path}")
        elif node[last] != value:
            old = node[last]
            lost = [x if len(str(x)) <= 60 else str(x)[:57] + "..." for x in old if x not in value] if isinstance(old, (list, dict)) and type(old) is type(value) else []
            changes.append(f"replace  {path}" + (f"   REMOVES {lost}" if lost else ""))
        node[last] = value
    return changes


def next_version(current, major):
    if current.endswith("-draft"):
        return current[: -len("-draft")]
    x, y, _ = (int(n) for n in current.split("."))
    return f"{x + 1}.0.0" if major else f"{x}.{y + 1}.0"


def worksheet():
    """worksheet.md, which a check compares with the dictionary."""
    subprocess.run([sys.executable, "worksheet.py", "dictionary.source.json", "--values", "general-unsubscribe.values.csv"], cwd=HERE, capture_output=True, check=True)


def regenerate():
    """Files that carry the dictionary version."""
    subprocess.run([sys.executable, "dictlint.py", "--emit", "generated-keys.json"], cwd=HERE, capture_output=True, check=False)
    service = os.path.join(ROOT, "code", "TrustedSenderService")
    p = subprocess.run([sys.executable, "trusted_sender_service.py", os.path.join(HERE, "dictionary.source.json")],
                       cwd=service, capture_output=True, check=True)
    with open(os.path.join(service, "contract", "trusted-sender-event.schema.json"), "wb") as f:
        f.write(p.stdout.replace(b"\r\n", b"\n"))


def failures():
    """What is wrong now: each lint error, and the name of each other check that fails."""
    lint = subprocess.run([sys.executable, "dictlint.py"], cwd=HERE, capture_output=True, text=True, encoding="utf-8", errors="replace")
    found = {line for line in lint.stdout.splitlines() if line.startswith("ERROR")}
    if lint.returncode != 0 and not found:
        found.add("dictlint.py crashed: " + lint.stderr.strip().splitlines()[-1])
    checks = subprocess.run([sys.executable, os.path.join(ROOT, "check.py")], capture_output=True, text=True, encoding="utf-8", errors="replace")
    for line in checks.stdout.splitlines():
        # the lint is counted error by error above; set hashes are updated after the checks
        if line.startswith("FAIL ") and "dictionary lint" not in line and "artifact sets" not in line:
            found.add(line.split(":")[0])
    return found


def rehash_drafts(content, version):
    for path in glob.glob(os.path.join(HERE, "sets", "*.manifest.json")):
        with open(path, encoding="utf-8") as f:
            manifest = json.load(f)
        member = manifest["members"].get("dictionary")
        if manifest["status"] == "draft" and member:
            member["sha256"] = hashlib.sha256(content).hexdigest()
            member["version"] = version
            with open(path, "w", encoding="utf-8", newline="\n") as f:
                f.write(json.dumps(manifest, indent=2) + "\n")


def main(argv):
    if not argv or argv[1:] not in ([], ["--apply"], ["--apply", "--major"]):
        print(__doc__)
        return 2
    source = os.path.join(HERE, "dictionary.source.json")
    with open(source, "rb") as f:
        original = f.read()
    dictionary = json.loads(original)
    with open(argv[0], encoding="utf-8") as f:
        patch = json.load(f)
    changes = merge(dictionary, patch)
    print("\n".join(changes) or "nothing to change")
    if not changes or "--apply" not in argv:
        return 0

    major = "--major" in argv
    if any("REMOVES" in c for c in changes) and not major:
        print("refused: the patch removes something. That is a breaking change; add --major.")
        return 1
    before = failures()
    version = next_version(dictionary["dictionaryVersion"], major)
    dictionary["dictionaryVersion"] = version
    dictionary["changelog"].append({"version": dictionary["dictionaryVersion"],
                                    "changes": [f"Merged {os.path.basename(argv[0])}: {len(changes)} change(s)."]
                                    + [" ".join(c.split()) for c in changes]})
    # same layout as the file already has, so the git diff shows only real changes
    text = json.dumps(dictionary, indent=2, ensure_ascii=False) + ("\n" if original.endswith(b"\n") else "")
    content = text.replace("\n", "\r\n" if b"\r\n" in original else "\n").encode("utf-8")
    with open(source, "wb") as f:
        f.write(content)
    worksheet()                                    # before the checks: with the old one, one of them fails and no patch would ever be merged
    after = failures()
    if after - before:
        with open(source, "wb") as f:
            f.write(original)
        worksheet()
        print("refused, dictionary unchanged. It would cause:\n" + "\n".join(sorted(after - before)))
        return 1
    regenerate()
    rehash_drafts(content, version)
    applied = os.path.join(HERE, "patches", "applied")
    os.makedirs(applied, exist_ok=True)
    shutil.move(argv[0], os.path.join(applied, os.path.basename(argv[0])))
    print(f"applied as {version}. problems: {len(before)} before, {len(after)} after")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
