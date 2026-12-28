#!/usr/bin/env python3
"""artifact_store: keep every version of a page, form, script and template, and which of them were in use together.

    python artifact_store.py --store FOLDER capture SET FILE [FILE ...] [--from URL] [--at TIME]
    python artifact_store.py --store FOLDER list [SET]
    python artifact_store.py --store FOLDER find ARTIFACT_ID             what it is, and when it was in use
    python artifact_store.py --store FOLDER restore SET[@VERSION] EMPTY_FOLDER [--at TIME]
    python artifact_store.py --store FOLDER verify

Capturing a page makes one artifact for the page itself, one for each form in it (the fields it collects and where it sends
them) and one for each script, whether it is in the page or in a file next to it. Any other file given is added as it is: the
script that receives the form, the email template that is sent. An artifact that changed gets a new artifact_id and the next
version; one that did not keeps both. A set gets a new version when any member changes, so a set version says exactly what was
rendered, what was collected and what processed it. `restore` writes back the bytes, not a copy made from a description.

A cookie export (cookies.txt or JSON) given with the page is turned into a list of what each cookie is and does. Its values are
credentials, so they are never kept: see cookie_report.py. Everything else is kept as it is, so a page that was saved while signed
in still holds what it showed.

What it cannot rebuild it says: a file that was not given, or one that the page loads from another site, is listed in the set
as missing or external. The values filled into one person's email are not kept here.

Each set version holds the hash of the one before, and `verify` checks the chain and every file. Someone who can write to the
store could still rebuild the whole chain, so note the newest hash that
`list` shows somewhere else if that matters.

The store holds other people's pages and is private: keep it out of the repository. Nothing here is fetched from the web."""
import argparse
import hashlib
import json
import os
import re
import sys
from datetime import datetime, timezone
from urllib.parse import unquote, urlsplit

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.realpath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, os.path.join(HERE, "..", "TrustedSenderService"))
import cookie_report  # noqa: E402
import idmint  # noqa: E402
import page_parts  # noqa: E402

KINDS = {".js": "script", ".mjs": "script", ".css": "style", ".gs": "handler", ".py": "handler", ".php": "handler", ".json": "schema"}
NAME = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")


class StoreError(ValueError):
    pass


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def dump(doc) -> bytes:
    return (json.dumps(doc, indent=1, sort_keys=True, ensure_ascii=False) + "\n").encode()


def when(value=None) -> str:
    """An RFC 3339 time in UTC, always written the same way, so that times sort as text."""
    try:
        t = datetime.now(timezone.utc) if value is None else datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        raise StoreError(f"not a time: {value}")
    if t.tzinfo is None:
        raise StoreError("a time needs a zone, for example 2027-01-31T09:00:00Z")
    return t.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def is_html(name: str) -> bool:
    return name.lower().endswith((".html", ".htm"))


class Store:
    def __init__(self, folder: str):
        self.folder = os.path.realpath(folder)
        if (os.path.normcase(self.folder) + os.sep).startswith(os.path.normcase(REPO) + os.sep):
            raise StoreError("keep the store outside the repository: the repository is public")

    # ---- files ----
    def _path(self, *parts):
        return os.path.join(self.folder, *parts)

    def _write_new(self, path: str, data: bytes) -> None:
        """Nothing in a store is ever written over."""
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "xb") as f:
            f.write(data)

    def cookie_key(self) -> bytes:
        """A secret of this store, so that the marks of cookie values mean nothing anywhere else."""
        path = self._path("cookie.key")
        if not os.path.exists(path):
            self._write_new(path, os.urandom(32))
        with open(path, "rb") as f:
            return f.read()

    def _json(self, *parts):
        with open(self._path(*parts), encoding="utf-8") as f:
            return json.load(f)

    def _names(self, *parts):
        return sorted(os.listdir(self._path(*parts))) if os.path.isdir(self._path(*parts)) else []

    def _keep(self, data: bytes) -> str:
        digest = sha(data)
        path = self._path("objects", digest[:2], digest)
        if not os.path.exists(path):
            self._write_new(path, data)
        return digest

    def bytes_of(self, digest: str) -> bytes:
        with open(self._path("objects", digest[:2], digest), "rb") as f:
            data = f.read()
        if sha(data) != digest:
            raise StoreError(f"the stored file {digest[:12]} was changed")
        return data

    # ---- artifacts and sets ----
    def artifact(self, artifact_id: str) -> dict:
        if not re.fullmatch(r"[0-9a-f-]{36}", artifact_id):
            raise StoreError("not an artifact id")
        try:
            return self._json("artifacts", artifact_id + ".json")
        except FileNotFoundError:
            raise StoreError(f"no artifact {artifact_id}")

    def sets(self) -> list:
        return self._names("sets")

    def versions(self, name: str) -> list:
        """Every version of a set, oldest first."""
        if not NAME.fullmatch(name):
            raise StoreError("a set name has lower-case letters, digits and hyphens")
        numbers = sorted(int(f[:-5]) for f in self._names("sets", name) if re.fullmatch(r"\d+\.json", f))
        return [self._json("sets", name, f"{n}.json") for n in numbers]

    def version(self, name: str, number: int | None = None, at: str | None = None) -> dict:
        """One version of a set: the numbered one, the one in use at a time, or the newest."""
        found = self.versions(name)
        if number is not None:
            found = [v for v in found if v["version"] == number]
        if at is not None:
            found = [v for v in found if v["in_use_from"] <= when(at)]
        if not found:
            raise StoreError(f"no such version of {name}")
        return found[-1]

    def add(self, set_name: str, members: list, *, at=None, source="", missing=(), external=(), dictionary=None) -> tuple[dict, bool]:
        """members: [{"role","kind","data", optional "file","details","artifact_id","derived_from"}].
        Returns (the set version, whether it is new)."""
        moment, before = when(at), self.versions(set_name)
        last = before[-1] if before else None
        if last and moment < last["in_use_from"]:
            raise StoreError(f"{set_name} already has a version from {last['in_use_from']}; a capture cannot be put before it")
        roles = [m["role"] for m in members]
        if not members or len(set(roles)) != len(roles):
            raise StoreError("a set needs members, each with a role of its own")
        now, out, records = when(), {}, []
        for m in members:
            digest = self._keep(m["data"])
            history = [v["members"][m["role"]] for v in before if m["role"] in v["members"]]
            if last and m["role"] in last["members"] and last["members"][m["role"]]["sha256"] == digest:
                out[m["role"]] = last["members"][m["role"]]
                continue
            record = {"artifact_id": m.get("artifact_id") or idmint.mint_event_id()[0], "name": f"{set_name}/{m['role']}", "kind": m["kind"],
                      "version": 1 + max((h["version"] for h in history), default=0), "sha256": digest, "bytes": len(m["data"]),
                      "captured_at": moment, "recorded_at": now, "source": source, "details": m.get("details", {})}
            if history:
                record["replaces"] = history[-1]["artifact_id"]
            for key in ("file", "derived_from"):
                if m.get(key):
                    record[key] = m[key]
            if dictionary:
                record["dictionary"] = dictionary
            records.append(record)
            out[m["role"]] = {k: record[k] for k in ("artifact_id", "kind", "version", "sha256", "file") if k in record}
        gaps = {"missing": sorted(set(missing)), "external": sorted(set(external))}
        if last and last["members"] == out and {k: last[k] for k in gaps} == gaps:
            return last, False
        manifest = {"set": set_name, "version": last["version"] + 1 if last else 1, "in_use_from": moment, "recorded_at": now,
                    "members": out, **gaps,
                    "previous_sha256": sha(dump(last)) if last else None}
        for record in records:
            self._write_new(self._path("artifacts", record["artifact_id"] + ".json"), dump(record))
        self._write_new(self._path("sets", set_name, f"{manifest['version']}.json"), dump(manifest))     # last: a set never points at nothing
        return manifest, True

    def uses(self, artifact_id: str) -> list:
        """[{"set","version","from","until"}]: every set version it was in, and when. until None means still in use."""
        self.artifact(artifact_id)
        out = []
        for name in self.sets():
            all_versions = self.versions(name)
            for i, v in enumerate(all_versions):
                if any(m["artifact_id"] == artifact_id for m in v["members"].values()):
                    until = all_versions[i + 1]["in_use_from"] if i + 1 < len(all_versions) else None
                    out.append({"set": name, "version": v["version"], "from": v["in_use_from"], "until": until})
        return out

    def restore(self, manifest: dict, target: str) -> list:
        """Write the files of a set version into an empty folder. Forms and scripts cut from a page are in the page already;
        they are written next to it, in parts/."""
        if os.path.isdir(target) and os.listdir(target):
            raise StoreError(f"{target} is not empty")
        base, written = os.path.realpath(target), []
        for role, m in sorted(manifest["members"].items()):
            name = m.get("file") or "parts/" + re.sub(r"[^\w.-]+", "_", role) + (".json" if m["kind"] == "form" else ".txt")
            path = os.path.realpath(os.path.join(base, *name.split("/")))
            if not path.startswith(base + os.sep):
                raise StoreError(f"{name} would be written outside the folder")
            self._write_new(path, self.bytes_of(m["sha256"]))
            written.append(name)
        return written

    def verify(self) -> list:
        """What is wrong with the store. Empty if every file and the chain of every set still match."""
        out = []
        for name in self.sets():
            before = None
            for n, v in enumerate(self.versions(name), 1):
                here = f"{name}@{v['version']}"
                if v["version"] != n or v["previous_sha256"] != (sha(dump(before)) if before else None):
                    out.append(f"{here}: does not follow the version before it")
                for role, m in v["members"].items():
                    try:
                        self.bytes_of(m["sha256"])
                        record = self.artifact(m["artifact_id"])
                        if any(record.get(k) != m[k] for k in m):
                            out.append(f"{here} {role}: its record says something else")
                    except (StoreError, FileNotFoundError) as e:
                        out.append(f"{here} {role}: {e if isinstance(e, StoreError) else 'a stored file is gone'}")
                before = v
        return out


# ---- capture ----------------------------------------------------------------------------

def _describe_form(form: dict, page_file: str) -> bytes:
    return dump({"page": page_file, **form})


def parts_of(data: bytes, file: str, stem: str) -> tuple[list, page_parts.Parts]:
    """The members one page makes: itself, its forms and its inline scripts. The page's own bytes are what counts; the text
    read from them is only for finding the parts."""
    text = data.decode("utf-8", errors="replace")
    p = page_parts.read(text)
    kind = "template" if p.placeholders or p.logic else "page"
    details = {"title": p.title, "tags": {k: v for k, v in p.meta.items() if k.startswith("x-")},
               "placeholders": p.placeholders, "event_attributes": p.handlers, "tracking_pixels": p.pixels}
    out = [{"role": f"{kind}:{stem}", "kind": kind, "data": data, "file": file, "details": details}]
    names = {}
    for form in p.forms:
        label = re.sub(r"[^\w-]+", "-", form["id"] or form["name"] or "form").strip("-") or "form"
        names[label] = names.get(label, 0) + 1
        out.append({"role": f"form:{stem}/{label}" + (f"-{names[label]}" if names[label] > 1 else ""), "kind": "form",
                    "data": _describe_form(form, file),
                    "details": {"sends_to": form["endpoint"] if form["endpoint"] is not None else form["action"],
                                "fields": [f["name"] for f in form["fields"]]}})
    for i, part in enumerate((x for x in p.inline if x["kind"] == "script"), 1):
        out.append({"role": f"script:{stem}/inline-{i}", "kind": "script", "data": part["text"].encode(),
                    "details": {"urls": sorted(set(re.findall(r"https?://[^\s'\"<>)]+", part["text"])))}})
    return out, p


def capture(store: Store, set_name: str, files: list, *, source="", at=None) -> tuple[dict, bool]:
    """Read files from disk, with the scripts, styles and images the pages load from next to them, and keep them as a set version."""
    files = [os.path.realpath(f) for f in files]
    root = os.path.commonpath([os.path.dirname(f) for f in files]) if len({os.path.splitdrive(f)[0] for f in files}) == 1 else None
    if root is None:
        raise StoreError("the files of one set must be on one drive")
    members, missing, external, taken = [], [], [], set()

    def relative(path):
        return os.path.relpath(path, root).replace(os.sep, "/")

    def take(path, kind=None):
        name = relative(path)
        if name in taken:
            return
        taken.add(name)
        with open(path, "rb") as f:
            data = f.read()
        cookies = cookie_report.read(data)
        if cookies is not None:
            stem = os.path.splitext(name)[0]
            site = urlsplit(source).hostname or ""
            found = cookie_report.describe(cookies, store.cookie_key(), site, datetime.fromisoformat(when(at).replace("Z", "+00:00")).timestamp())
            members.append({"role": f"cookies:{stem}", "kind": "cookies", "file": f"parts/{stem}.cookies.json", "data": dump(found),
                            "details": cookie_report.summary(found)})
            return
        if not is_html(name):
            members.append({"role": f"{kind or KINDS.get(os.path.splitext(name)[1].lower(), 'file')}:{name}", "file": name, "data": data,
                            "kind": kind or KINDS.get(os.path.splitext(name)[1].lower(), "file")})
            return
        found, p = parts_of(data, name, os.path.splitext(name)[0])
        members.extend(found)
        for ref in p.refs:
            url = urlsplit(ref["href"])
            if url.scheme == "data":
                continue
            if url.scheme or url.netloc:
                external.append(f"{ref['kind']}: {ref['href']}")
                continue
            local = os.path.realpath(os.path.join(os.path.dirname(path), *unquote(url.path).split("/")))
            if not url.path or url.path.startswith("/") or not local.startswith(os.path.join(root, "")) or not os.path.isfile(local):
                missing.append(f"{ref['kind']}: {ref['href']}")
            else:
                take(local, ref["kind"])

    for f in files:
        take(f)
    return store.add(set_name, members, at=at, source=source, missing=missing, external=external)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--store", required=True, help="a folder outside the repository")
    sub = ap.add_subparsers(dest="command", required=True)
    c = sub.add_parser("capture")
    c.add_argument("set")
    c.add_argument("files", nargs="+")
    c.add_argument("--from", dest="source", default="", help="the address the page was saved from")
    c.add_argument("--at", help="when it was in use, if not now")
    sub.add_parser("list").add_argument("set", nargs="?")
    sub.add_parser("find").add_argument("artifact_id")
    r = sub.add_parser("restore")
    r.add_argument("set")
    r.add_argument("folder")
    r.add_argument("--at")
    sub.add_parser("verify")
    a = ap.parse_args(argv)
    try:
        store = Store(a.store)
        if a.command == "capture":
            m, new = capture(store, a.set, a.files, source=a.source, at=a.at)
            print(f"{m['set']}@{m['version']} " + ("captured" if new else "is unchanged: nothing new was kept"))
            _show(m)
        elif a.command == "list":
            for name in [a.set] if a.set else store.sets():
                for v in store.versions(name):
                    print(f"{name}@{v['version']}  in use from {v['in_use_from']}  {len(v['members'])} artifacts  sha256 {sha(dump(v))}")
            if a.set:
                _show(store.version(a.set))
        elif a.command == "find":
            print(dump(store.artifact(a.artifact_id)).decode())
            for u in store.uses(a.artifact_id):
                print(f"in {u['set']}@{u['version']} from {u['from']} until {u['until'] or 'now'}")
        elif a.command == "restore":
            name, _, number = a.set.partition("@")
            m = store.version(name, int(number) if number else None, a.at)
            print(f"{name}@{m['version']}: wrote {len(store.restore(m, a.folder))} files to {a.folder}")
            _show(m, gaps_only=True)
        else:
            found = store.verify()
            print("\n".join(found) if found else "every file and every set version is as it was recorded")
            return 1 if found else 0
    except (StoreError, FileNotFoundError, FileExistsError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    return 0


def _show(m, gaps_only=False):
    if not gaps_only:
        for role, x in sorted(m["members"].items()):
            print(f"  v{x['version']}  {x['artifact_id']}  {role}")
    for word in ("missing", "external"):
        for ref in m[word]:
            print(f"  {word}, so not kept: {ref}")


if __name__ == "__main__":
    sys.exit(main())
