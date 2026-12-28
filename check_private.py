#!/usr/bin/env python3
"""Look for things that must not become public: the repository is public, and a push is a publication that cannot be taken back.

    python check_private.py --make-folder FOLDER   make a private folder outside the repository, with a place for each thing
    python check_private.py --install-hook         look at everything a push would publish, before it leaves this computer
    python check_private.py                        look at every file in the repository now (check.py does this too)
    python check_private.py --tree                 what the private folder holds, as counts, with no file names

What it looks for: mail, cookies, keys, office documents and captured pages, by name and by content; AWS account numbers; and
your own private words, one per line in words.txt in the private folder: your address, a provider's name, a project's name. That list is never in
the repository, and a finding gives the number of the line, not the word.

The hook reads the content of every new commit, not only the last one: a file added and then deleted is still published. It
stops the push. If the finding is wrong, `git push --no-verify` goes ahead: you decide, not the tool.

It cannot know what it was not told. A name that is not in words.txt, or something in a picture, gets through."""
import argparse
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.abspath(__file__))
SETTING = "trustedsender.privatefolder"           # kept in .git/config, which is never pushed
PLACES = {
    "store": "Captured pages, forms, scripts and cookies: code/TransFormeR/artifact_store.py --store",
    "mappings": "Mapping files for code/TransFormeR/importer.py: they name real organizations",
    "agreements": "Signed agreements and drafts: terms, NDA, DPA, BAA",
    "mail": "Mail exports and the reports made from them",
    "downloads": "Pages, cookie exports and scripts as they came, before they are captured",
    "templates": "Templates that are not in the repository, and your filled-in pages",
}
BY_NAME = [
    ("mail", r"\.(mbox|eml|msg|pst|ost)$"),
    ("a browser recording, which holds cookies", r"\.har$"),
    ("a cookie export", r"(^|/)[^/]*cookies?[^/]*\.(txt|json|sqlite)$"),
    ("a key or password file", r"(\.(pem|key|p12|pfx|kdbx|ppk)|(^|/)\.env(\.[^/]+)?|(^|/)id_(rsa|ed25519|ecdsa)|(^|/)trustedsender-host[^/]*\.json)$"),
    ("an office document", r"\.(docx?|xlsx?|pptx?|pdf|odt)$"),
]
BY_CONTENT = [
    ("a private key", rb"-----BEGIN [A-Z ]*PRIVATE KEY-----\r?\n[A-Za-z0-9+/=]{20}"),
    ("an AWS access key", rb"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"),
    ("a cookie export", rb"\A(?:# (?:Netscape )?HTTP Cookie File)"),
    ("a record of the artifact store", rb'"(?:in_use_from|captured_at)": "\d{4}-'),
]
ACCOUNT = re.compile(rb"arn:aws[\w-]*:[\w-]*:[\w-]*:(\d{12}):|\b(\d{12})\.dkr\.ecr\.")
MADE_UP = {b"123456789012", b"210987654321"}


def git(*args, data=None, root=ROOT) -> bytes:
    p = subprocess.run(["git", *args], cwd=root, input=data, capture_output=True)
    if p.returncode:
        raise SystemExit(f"git {args[0]}: {p.stderr.decode(errors='replace').strip()}")
    return p.stdout


def private_folder(root=ROOT) -> str | None:
    p = subprocess.run(["git", "config", "--get", SETTING], cwd=root, capture_output=True, text=True)
    return p.stdout.strip() or None


def words(root=ROOT) -> list:
    """[(line number, word)] from words.txt. A word shorter than four letters would be found everywhere, so it is left out."""
    folder = private_folder(root)
    if not folder or not os.path.isfile(os.path.join(folder, "words.txt")):
        return []
    with open(os.path.join(folder, "words.txt"), encoding="utf-8-sig") as f:
        lines = [(n, line.strip()) for n, line in enumerate(f, 1)]
    return [(n, w) for n, w in lines if len(w) >= 4 and not w.startswith("#")]


def look(name: str, data: bytes, private_words: list) -> list:
    """What is wrong with one file: a list of short descriptions, never the content."""
    out = [f"{what}, by its name" for what, pattern in BY_NAME if re.search(pattern, name, re.I)]
    out += [what for what, pattern in BY_CONTENT if re.search(pattern, data)]
    accounts = {a or b for a, b in ACCOUNT.findall(data)} - MADE_UP
    if any(len(set(a)) > 1 for a in accounts):               # 000000000000 and the like are made up
        out.append("an AWS account number")
    text = " ".join((name + "\n" + data.decode("utf-8", errors="ignore")).casefold().split())
    out += [f"your private word on line {n} of words.txt" for n, w in private_words
            if re.search(r"(?<!\w)" + re.escape(" ".join(w.casefold().split())) + r"(?!\w)", text)]
    return out


def in_repository(root=ROOT) -> list:
    """[(file, finding)] for every file git keeps."""
    private_words, out = words(root), []
    for name in git("ls-files", "-z", root=root).decode().split("\0"):
        path = os.path.join(root, name)
        if name and os.path.isfile(path):
            with open(path, "rb") as f:
                out += [(name, what) for what in look(name, f.read(), private_words)]
    return out


def in_push(lines: list, root=ROOT) -> list:
    """[(where, finding)] in the commits a push would publish. lines: what git gives a pre-push hook."""
    private_words, out = words(root), []
    for line in lines:
        _, sha, _, theirs = line.split()
        if set(sha) == {"0"}:                               # a branch is being deleted: nothing is published
            continue
        known = subprocess.run(["git", "cat-file", "-e", theirs], cwd=root, capture_output=True).returncode == 0
        new = [sha, "--not", "--remotes", *([theirs] if known else [])]
        for commit in git("rev-list", *new, root=root).decode().split():
            message = git("show", "-s", "--format=%B", commit, root=root)
            out += [(f"the message of commit {commit[:7]}", what) for what in look("", message, private_words)]
        for entry in git("rev-list", "--objects", *new, root=root).decode(errors="replace").splitlines():
            blob, _, name = entry.partition(" ")
            if name and git("cat-file", "-t", blob, root=root).strip() == b"blob":
                out += [(name, what) for what in look(name, git("cat-file", "blob", blob, root=root), private_words)]
    return sorted(set(out))


def make_folder(folder: str, root=ROOT) -> None:
    folder = os.path.realpath(folder)
    if (os.path.normcase(folder) + os.sep).startswith(os.path.normcase(os.path.realpath(root)) + os.sep):
        raise SystemExit("Choose a folder outside the repository: a zip of the repository would take it along.")
    for name, about in PLACES.items():
        os.makedirs(os.path.join(folder, name), exist_ok=True)
        note = os.path.join(folder, name, "_what-goes-here.txt") if name != "store" else os.path.join(folder, "_store.txt")
        if not os.path.exists(note):
            with open(note, "w", encoding="utf-8") as f:
                f.write(about + "\n")
    path = os.path.join(folder, "words.txt")
    if not os.path.exists(path):
        with open(path, "w", encoding="utf-8") as f:
            f.write("# One private word or phrase per line, at least 4 letters: an address, a name, a provider, a project.\n")
    git("config", SETTING, folder.replace("\\", "/"), root=root)
    print(f"Ready: {folder}\nPut your private words in {path}, one per line.")
    if re.search(r"onedrive|dropbox|google drive|icloud", folder, re.I):
        print("Note: this folder is copied to a cloud service. Choose another place if that is not what you want.")


def tree(root=ROOT) -> None:
    folder = private_folder(root)
    if not folder or not os.path.isdir(folder):
        raise SystemExit("There is no private folder yet: python check_private.py --make-folder FOLDER")
    for name in sorted(os.listdir(folder)):
        path = os.path.join(folder, name)
        if os.path.isdir(path):
            files = sum(1 for _, _, names in os.walk(path) for n in names if not n.startswith("_what-goes"))
            print(f"{name + '/' if name in PLACES else '(another folder)':<18} {files} files")
    print(f"{'words.txt':<18} {len(words(root))} words")


def install_hook(root=ROOT) -> None:
    path = os.path.join(root, git("rev-parse", "--git-path", "hooks/pre-push", root=root).decode().strip())
    mine = "# made by check_private.py"
    if os.path.exists(path):
        with open(path, encoding="utf-8") as f:
            if mine not in f.read():
                raise SystemExit(f"There is another pre-push hook already: {path}")
    os.makedirs(os.path.dirname(path), exist_ok=True)
    python = sys.executable.replace("\\", "/")
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(f'#!/bin/sh\n{mine}\nexec "{python}" check_private.py --pre-push\n')
    os.chmod(path, 0o755)
    print("Every push from this computer is now looked at first.")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    one = ap.add_mutually_exclusive_group()
    one.add_argument("--make-folder", metavar="FOLDER")
    one.add_argument("--install-hook", action="store_true")
    one.add_argument("--tree", action="store_true")
    one.add_argument("--pre-push", action="store_true", help=argparse.SUPPRESS)
    a = ap.parse_args(argv)
    if a.make_folder:
        make_folder(a.make_folder)
    elif a.install_hook:
        install_hook()
    elif a.tree:
        tree()
    else:
        found = in_push(sys.stdin.read().splitlines()) if a.pre_push else in_repository()
        for where, what in found:
            print(f"  {where}: {what}")
        if a.pre_push and found:
            print("\nNothing was pushed. Take these out of the commits, or if this is wrong: git push --no-verify")
        elif not a.pre_push:
            print(f"{len(found)} finding(s)" + ("" if words() else "; there are no private words to look for yet"))
        return 1 if a.pre_push and found else 0
    return 0


if __name__ == "__main__":
    sys.exit(main())
