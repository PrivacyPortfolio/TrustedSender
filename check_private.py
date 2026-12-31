#!/usr/bin/env python3
"""Look for things that must not become public: the repository is public, and a push is a publication that cannot be taken back.

    python check_private.py --make-folder FOLDER   make a private folder outside the repository, with a place for each thing
    python check_private.py --install-hook         look at everything a push would publish, before it leaves this computer
    python check_private.py                        look at every file in the repository now (check.py does this too)
    python check_private.py --tree                 what the private folder holds, as counts, with no file names

What it looks for: mail, cookies, keys, office documents and captured pages, by name and by content; AWS account numbers; and
your own private words, one per line in words.txt in the private folder: your address, a provider's name, a project's name. That list is never in
the repository, and a finding gives the number of the line, not the word. Put "note:" before something you publish on purpose,
such as your own address: you see each place it is in, and no push is stopped for it. patterns.txt beside it takes regular
expressions in the same way.

The hook reads the content of every new commit, not only the last one: a file added and then deleted is still published. It
stops the push. If the finding is wrong, `git push --no-verify` goes ahead: you decide, not the tool.

It also knows your list of stop words (stop-words/stop_words.txt in the private folder): by its name, and by its lines in a file of any name.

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
    "stop-words": "stop_words.txt: the words that keep a message away from agents. Begin with a copy of code/EmailAnalysis/intake/stop_words.sample.txt",
    "templates": "Templates that are not in the repository, and your filled-in pages",
}
BY_NAME = [
    ("mail", r"\.(mbox|eml|msg|pst|ost)$"),
    ("a browser recording, which holds cookies", r"\.har$"),
    ("a cookie export", r"(^|/)[^/]*cookies?[^/]*\.(txt|json|sqlite)$"),
    ("a key or password file", r"(\.(pem|key|p12|pfx|kdbx|ppk)|(^|/)\.env(\.[^/]+)?|(^|/)id_(rsa|ed25519|ecdsa)|(^|/)trustedsender-host[^/]*\.json)$"),
    ("a list of stop words", r"(^|/)(?!stop_words\.sample\.txt$)[^/]*stop[ _-]?words?[^/]*\.(txt|csv|md|json)$"),
    ("an office document", r"\.(docx?|xlsx?|pptx?|pdf|odt)$"),
]
BY_CONTENT = [
    ("a private key", rb"-----BEGIN [A-Z ]*PRIVATE KEY-----\r?\n[A-Za-z0-9+/=]{20}"),
    ("an AWS access key", rb"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"),
    ("a cookie export", rb"\A(?:# (?:Netscape )?HTTP Cookie File)"),
    ("a record of the artifact store", rb'"(?:in_use_from|captured_at)": "\d{4}-'),
]
ACCOUNT = re.compile(rb"arn:aws[\w-]*:[\w-]*:[\w-]*:(\d{12}):|\b(\d{12})\.dkr\.ecr\.")
SAMPLE_WORDS = {"diagnos*", "prescription", "medication", "lab results", "test results", "biopsy", "surgery", "therapist", "health insurance",
                "explanation of benefits", "medical record*", "patient portal"}      # stop_words.sample.txt, which is public
SHORT = 4
TOO_SLOW_S = 5
TRY = (r"import re,sys" "\n" r"for p in sys.stdin.read().splitlines():" "\n" r"  for t in ('a'*40+'!','0'*40+'!',' '*40+'!','a1.-_@'*12+'!','a.'*30+'!'): re.search(p,t,re.M)")
NOTE = "something you publish on purpose,"
DOMAIN_ENDS = "com|org|net|edu|gov|mil|int|info|biz|health|care|clinic|hospital|med|io|ai|co|us|uk|ca|eu|de"
MADE_UP = {b"123456789012", b"210987654321"}


def git(*args, data=None, root=ROOT) -> bytes:
    p = subprocess.run(["git", *args], cwd=root, input=data, capture_output=True)
    if p.returncode:
        raise SystemExit(f"git {args[0]}: {p.stderr.decode(errors='replace').strip()}")
    return p.stdout


def private_folder(root=ROOT) -> str | None:
    p = subprocess.run(["git", "config", "--get", SETTING], cwd=root, capture_output=True, text=True)
    return p.stdout.strip() or None


def _lines(folder: str, name: str) -> list:
    """[(line number, text, whether it stops a push)]. "note:" in front means the person publishes it on purpose: it is
    pointed out and never stops a push."""
    path, out = os.path.join(folder, name), []
    if os.path.isfile(path):
        with open(path, encoding="utf-8-sig") as f:
            for n, line in enumerate(f, 1):
                text = line.strip()
                note = text.lower().startswith("note:")
                text = text[5:].strip() if note else text
                if text and not text.startswith("#"):
                    out.append((n, text, not note))
    return out


def private_words(root=ROOT) -> list:
    """[(where it is written, compiled pattern, whether it stops a push)] from words.txt and patterns.txt. A single letter would be
    found everywhere, so it is left out."""
    folder = private_folder(root)
    if not folder:
        return []
    out = [(f"line {n} of words.txt", pattern(" ".join(w.split())), stops) for n, w, stops in _lines(folder, "words.txt") if len(w) >= 2]
    given = _lines(folder, "patterns.txt")
    for n, text, stops in given:
        try:
            p = re.compile(text, re.M)
        except re.error as e:
            raise SystemExit(f"line {n} of patterns.txt is not a regular expression: {e.msg}. Nothing was checked.")
        if p.search(""):
            raise SystemExit(f"line {n} of patterns.txt matches nothing at all, so it would be found everywhere. Nothing was checked.")
        out.append((f"line {n} of patterns.txt", p, stops))
    if given:
        _try_out(given)
    return out


def _try_out(given: list) -> None:
    """Some patterns take for ever on some texts, and a push would hang. Try them on the usual bad ones, in a program that can be
    stopped. It gets the patterns on its input, so that they are in no list of running programs."""
    try:
        subprocess.run([sys.executable, "-c", TRY], input="\n".join(t for _, t, _ in given), encoding="utf-8", timeout=TOO_SLOW_S, check=True, capture_output=True,
                       env={**os.environ, "PYTHONIOENCODING": "utf-8"})
    except subprocess.TimeoutExpired:
        raise SystemExit("A line of patterns.txt is too slow. Look for a repeat inside a repeat, such as (a+)+. Nothing was checked.")


def pattern(word: str) -> re.Pattern:
    """How a word is looked for. A name of several words is found however it is joined: First Last, first-last, FirstLast.
    A word of two or three letters is found as it was typed, and in any case as a part of a web or mail domain."""
    if len(word) >= SHORT:
        parts = [re.escape(p) for p in word.split()]
        return re.compile(r"(?<![^\W_])" + r"[\s\-_.]*".join(parts) + r"(?![^\W_])", re.I)
    w = re.escape(word)
    return re.compile(rf"(?<![\w+/=]){w}(?![\w+/=])|(?i:(?<![a-z0-9]){w}(?![a-z0-9])[a-z0-9.-]*\.(?:{DOMAIN_ENDS})(?![\w-]))")


def stop_words(root=ROOT) -> set:
    """The lines of the private list of stop words, without those that the public sample has too."""
    folder = private_folder(root)
    path = os.path.join(folder, "stop-words", "stop_words.txt") if folder else ""
    if not os.path.isfile(path):
        return set()
    with open(path, encoding="utf-8-sig", errors="replace") as f:
        return {" ".join(line.lower().split()) for line in f if line.strip() and not line.lstrip().startswith(("#", "["))} - SAMPLE_WORDS


def look(name: str, data: bytes, private: list, stops_list=frozenset()) -> list:
    """What is wrong with one file: a list of short descriptions, never the content. stops_list: what stop_words gave."""
    out = [f"{what}, by its name" for what, pattern in BY_NAME if re.search(pattern, name, re.I)]
    out += [what for what, pattern in BY_CONTENT if re.search(pattern, data)]
    accounts = {a or b for a, b in ACCOUNT.findall(data)} - MADE_UP
    if any(len(set(a)) > 1 for a in accounts):               # 000000000000 and the like are made up
        out.append("an AWS account number")
    text = data.decode("utf-8", errors="ignore")
    if stops_list and len({" ".join(line.lower().split()) for line in text.splitlines()} & stops_list) >= min(3, len(stops_list)):
        out.append("lines of your private list of stop words")
    for source, p, stops in private:
        where = sorted({text.count("\n", 0, m.start()) + 1 for m in p.finditer(text)})
        if where or p.search(name):
            place = f", at line {', '.join(map(str, where[:8]))}{' and more' if len(where) > 8 else ''}" if where else ", in the file name"
            out.append(f"{'your private word' if stops else NOTE} on {source}{place}")
    return out


def in_repository(root=ROOT) -> list:
    """[(file, finding)] for every file git keeps."""
    private, listed, out = private_words(root), stop_words(root), []
    for name in git("ls-files", "-z", root=root).decode().split("\0"):
        path = os.path.join(root, name)
        if name and os.path.isfile(path):
            with open(path, "rb") as f:
                out += [(name, what) for what in look(name, f.read(), private, listed)]
    return out


def in_push(lines: list, root=ROOT) -> list:
    """[(where, finding)] in the commits a push would publish. lines: what git gives a pre-push hook."""
    private, listed, out = private_words(root), stop_words(root), []
    for line in lines:
        _, sha, _, theirs = line.split()
        if set(sha) == {"0"}:                               # a branch is being deleted: nothing is published
            continue
        known = subprocess.run(["git", "cat-file", "-e", theirs], cwd=root, capture_output=True).returncode == 0
        new = [sha, "--not", "--remotes", *([theirs] if known else [])]
        for commit in git("rev-list", *new, root=root).decode().split():
            message = git("show", "-s", "--format=%B", commit, root=root)
            out += [(f"the message of commit {commit[:7]}", what) for what in look("", message, private)]
        for entry in git("rev-list", "--objects", *new, root=root).decode(errors="replace").splitlines():
            blob, _, name = entry.partition(" ")
            if name and git("cat-file", "-t", blob, root=root).strip() == b"blob":
                out += [(name, what) for what in look(name, git("cat-file", "blob", blob, root=root), private, listed)]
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
            f.write("# One private word or phrase per line: an address, a name, a provider, a project.\n"
                    "# A name of several words is found however it is joined: First Last, first-last, firstlast.\n"
                    "# A word of 2 or 3 letters is found as you type it, capitals included, and in any case inside a domain.\n"
                    "# note: before a word means you publish it on purpose. You are shown where, and no push is stopped.\n")
    git("config", SETTING, folder.replace("\\", "/"), root=root)
    path_2 = os.path.join(folder, "patterns.txt")
    if not os.path.exists(path_2):
        with open(path_2, "w", encoding="utf-8") as f:
            f.write("# One regular expression per line, for what a plain word cannot say. Capitals count: put (?i) in front if they should not.\n"
                    "# ^ and $ are the start and end of a line. note: before one means you publish it on purpose.\n"
                    "# Example, a record number:  \\bMRN[ :#-]*\\d{6,10}\\b\n")
    print(f"Ready: {folder}\nPut your private words in {path}, one per line, and regular expressions in patterns.txt beside it.")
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
    for name, what in (("words.txt", "words"), ("patterns.txt", "patterns")):
        print(f"{name:<18} {len(_lines(folder, name))} {what}")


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
        stopped = [what for _, what in found if not what.startswith(NOTE)]
        if a.pre_push and stopped:
            print("\nNothing was pushed. Take these out of the commits, or if this is wrong: git push --no-verify")
        elif not a.pre_push:
            print(f"{len(found)} finding(s)" + ("" if private_words() else "; there are no private words to look for yet"))
        return 1 if a.pre_push and stopped else 0
    return 0


if __name__ == "__main__":
    sys.exit(main())
