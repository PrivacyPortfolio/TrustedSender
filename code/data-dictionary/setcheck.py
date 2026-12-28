#!/usr/bin/env python3
"""Check, release and restore artifact sets (sets/<set>@<version>.manifest.json).

    python setcheck.py                          check every set
    python setcheck.py hash    <set>@<version>  fill in the SHA-256s of a draft; a member that changed gets a new artifact_id
    python setcheck.py release <set>@<version>  mark a draft released, then commit and tag it
    python setcheck.py restore <set>@<version> <empty folder>   write out exactly the released files

The artifact_id of a page or template is also in its x-artifact tag, so `hash` writes it there first. A submission carries that id,
and so leads back to the exact page it was filled in on. A file in two sets has one id.

A draft is checked against the working tree. A released set is checked against its git tag,
set/<set>@<version>, so later edits to a file do not break the record of an earlier release.
"""
import glob
import hashlib
import json
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SUFFIX = ".manifest.json"
TAG = re.compile(rb'(<meta name="x-artifact" content=")([^"]*)(">)')
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "TrustedSenderService"))
import idmint  # noqa: E402


def manifest_path(root, name):
    return os.path.join(root, "code", "data-dictionary", "sets", name + SUFFIX)


def load(root, name):
    with open(manifest_path(root, name), encoding="utf-8") as f:
        return json.load(f)


def save(root, name, manifest):
    with open(manifest_path(root, name), "w", encoding="utf-8", newline="\n") as f:
        f.write(json.dumps(manifest, indent=2) + "\n")


def tag_of(name):
    return "set/" + name


def has_tag(root, name):
    return subprocess.run(["git", "rev-parse", "-q", "--verify", f"refs/tags/{tag_of(name)}"],
                          cwd=root, capture_output=True).returncode == 0


def read(root, name, manifest, path):
    """Bytes of a member: from the release tag if there is one, else the working tree. None if absent."""
    if manifest["status"] == "released" and has_tag(root, name):
        p = subprocess.run(["git", "show", f"{tag_of(name)}:{path}"], cwd=root, capture_output=True)
        return p.stdout if p.returncode == 0 else None
    try:
        with open(os.path.join(root, path), "rb") as f:
            return f.read()
    except FileNotFoundError:
        return None


def sha(data):
    return hashlib.sha256(data).hexdigest()


def problems(root, name):
    m = load(root, name)
    out = []
    if f"{m['set']}@{m['version']}" != name:
        out.append(f"{name}: filename does not match set and version inside")
    if m["status"] not in ("draft", "released"):
        out.append(f"{name}: status must be draft or released")
    for role, member in m["members"].items():
        data = read(root, name, m, member["path"])
        if data is None:
            out.append(f"{name} {role}: missing {member['path']}")
        elif sha(data) != member.get("sha256"):
            out.append(f"{name} {role}: {member['path']} does not match its recorded hash")
        else:
            tag = TAG.search(data)
            if tag and tag.group(2).decode() != member.get("artifact_id"):
                out.append(f"{name} {role}: the x-artifact tag of {member['path']} is not its artifact_id")
    return out


def all_names(root):
    return sorted(os.path.basename(p)[:-len(SUFFIX)] for p in glob.glob(manifest_path(root, "*")))


def check(root):
    out, seen = [], {}
    for name in all_names(root):
        out += problems(root, name)
        # one file version means one content, across every set
        for member in load(root, name)["members"].values():
            key = (member["path"], member["version"])
            first = seen.setdefault(key, (member.get("sha256"), name, member.get("artifact_id")))
            if first[0] != member.get("sha256"):
                out.append(f"{name}: {key[0]} version {key[1]} differs from the one in {first[1]}; "
                           "give the changed file a new version")
            elif member.get("artifact_id") and first[2] and first[2] != member["artifact_id"]:
                out.append(f"{name}: {key[0]} has another artifact_id in {first[1]}")
    return out


def fill_hashes(root, name):
    m = load(root, name)
    if m["status"] != "draft":
        raise SystemExit(f"{name} is released and cannot change. Make a new set version.")
    for member in m["members"].values():
        data = read(root, name, m, member["path"])
        if data is None:
            raise SystemExit(f"missing {member['path']}")
        if sha(data) != member.get("sha256") or "artifact_id" not in member:
            same = [o["artifact_id"] for other in all_names(root) if other != name for o in load(root, other)["members"].values()
                    if o["path"] == member["path"] and o.get("sha256") == sha(data) and "artifact_id" in o]
            member["artifact_id"] = same[0] if same else idmint.mint_event_id()[0]
            if not same and len(TAG.findall(data)) == 1:
                data = TAG.sub(lambda t: t.group(1) + member["artifact_id"].encode() + t.group(3), data)
                with open(os.path.join(root, member["path"]), "wb") as f:
                    f.write(data)
        member["sha256"] = sha(data)
    save(root, name, m)


def release(root, name):
    m = load(root, name)
    if m["status"] != "draft":
        raise SystemExit(f"{name} is already released.")
    found = check(root)
    if found:
        raise SystemExit("\n".join(found))
    m["status"] = "released"
    save(root, name, m)


def restore(root, name, target):
    m = load(root, name)
    if m["status"] != "released" or not has_tag(root, name):
        raise SystemExit(f"{name} can be restored only once it is released and tagged {tag_of(name)}.")
    found = problems(root, name)
    if found:
        raise SystemExit("\n".join(found))
    if os.path.exists(target) and os.listdir(target):
        raise SystemExit(f"{target} is not empty.")
    for member in m["members"].values():
        # servedAs puts a file where the page expects to find it
        out = os.path.join(target, member.get("servedAs", member["path"]))
        os.makedirs(os.path.dirname(out) or ".", exist_ok=True)
        with open(out, "wb") as f:
            f.write(read(root, name, m, member["path"]))


def main(argv):
    if not argv:
        found = check(ROOT)
        print("\n".join(found + [f"{len(all_names(ROOT))} set(s), {len(found)} problem(s)"]))
        return 1 if found else 0
    cmd, args = argv[0], argv[1:]
    if cmd == "hash" and len(args) == 1:
        fill_hashes(ROOT, args[0])
    elif cmd == "release" and len(args) == 1:
        release(ROOT, args[0])
        print(f'Now commit, then: git tag -a {tag_of(args[0])} -m "{args[0]}"')
    elif cmd == "restore" and len(args) == 2:
        restore(ROOT, args[0], args[1])
    else:
        print(__doc__)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
