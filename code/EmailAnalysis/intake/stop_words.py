#!/usr/bin/env python3
"""stop_words: the words that keep a message away from agents, health information among them. The owner still gets it.

    python stop_words.py check                        is the private list all right? How many words, never which
    python stop_words.py try FILE                     would this saved message (.eml) match? The number of the line in the list, not the word
    python stop_words.py put --bucket B [--kms-key K]  calls AWS: keep the list, encrypted, where the classify step reads it

Words about health stand below a line that says [health], and all others above it or below [other]. For incoming mail that makes no difference. A message
that is to go out, with health words and no other, may go to somebody with whom a business associate agreement is in force (stops.py).

The list is stop-words/stop_words.txt in the private folder (check_private.py --make-folder). Only stop_words.sample.txt is in the repository.

    words = parse(text)
    words.found_in(safe_copy.read(raw))   ->  True or False

It looks at the sender's name and address, the subject, the text and the names of the attachments, as safe_copy.read gives them: an agent gets
nothing that was not looked at. No match proves nothing: a misspelt word, a picture and the inside of an attachment are not found. Neither is a word in a
language that is written without spaces, unless it stands alone.

Whether something was found is kept. Which word it was is not logged or told to anybody."""
from __future__ import annotations

import argparse
import hmac
import os
import re
import sys
import unicodedata

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "TrustedSenderService"))      # flat in a Lambda package; harmless there

import safe_copy  # noqa: E402

KEY = "stop-words/stop_words.txt"          # in the bucket, and in the private folder
MAX_LIST, MAX_WORDS, SHORTEST = 1_000_000, 20_000, 3
_JOINED = re.compile(r"(?<=[a-z])(?=[A-Z])|(?<=[^\W\d_])(?=\d)|(?<=\d)(?=[^\W\d_])")      # LabResults2026 is three words
_WORD, _TERM = re.compile(r"[^\W_]+"), re.compile(r"([^\W_]+)(\*?)")


class BadList(ValueError):
    """The message names lines, never words."""


def _simple(text: str) -> str:
    """Capitals, accents and other ways to write the same letter do not count."""
    text = unicodedata.normalize("NFKD", text.replace("[.]", ".")).casefold()        # safe_copy writes the dots of a web address as [.]
    return "".join(c for c in unicodedata.normalize("NFKD", text) if not unicodedata.combining(c))


class StopWords:
    def __init__(self, terms: list):
        """terms: [(line, ((word, whether any ending will do), ...), whether it is about health)]"""
        self._terms, self._whole, self._begins = terms, {}, {}
        self._health = {line for line, _, health in terms if health}
        for line, words, _ in terms:
            first, any_ending = words[0]
            (self._begins if any_ending else self._whole).setdefault(first, []).append((line, words[1:]))
        self._lengths = sorted({len(w) for w in self._begins})

    @property
    def about_health(self) -> int:
        return len(self._health)

    def __len__(self):
        return len(self._terms)

    def fingerprint(self, key: bytes) -> str:
        """Tells one list from another. With a key, so that nobody can try words until it fits."""
        return hmac.new(key, repr([(words, health) for _, words, health in self._terms]).encode(), "sha256").hexdigest()

    def lines(self, copy: dict) -> list:
        """The lines of the list that are found in a message. copy: what safe_copy.read gave."""
        found = set()
        for piece in (copy["from"], copy["subject"], copy["text"], *(n for a in copy["attachments"] for n in (a["name"], _JOINED.sub(" ", a["name"])))):
            text = _WORD.findall(_simple(piece))
            for at, word in enumerate(text):
                for line, rest in (*self._whole.get(word, ()), *(t for n in self._lengths if n <= len(word) for t in self._begins.get(word[:n], ()))):
                    after = text[at + 1:at + 1 + len(rest)]
                    if len(after) == len(rest) and all(w.startswith(r) if any_ending else w == r for w, (r, any_ending) in zip(after, rest)):
                        found.add(line)
        return sorted(found)

    def found_in(self, copy: dict) -> bool:
        return bool(self.lines(copy))

    def health_only(self, copy: dict) -> bool:
        """Something was found, and all of it is about health."""
        found = set(self.lines(copy))
        return bool(found) and found <= self._health


def parse(text: str) -> StopWords:
    """One word or phrase on a line; # begins a comment. A line that cannot work is refused, because nobody would notice that it finds nothing."""
    terms, bad, health = [], [], False
    for number, line in enumerate(text.lstrip("\ufeff").splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("["):
            if line.lower() in ("[health]", "[other]"):
                health = line.lower() == "[health]"
            else:
                bad.append(str(number))
            continue
        words = tuple((w, bool(star)) for w, star in _TERM.findall(_simple(line)))
        stars = line.count("*")
        if not words or re.search(r"\*\S", line) or stars != sum(star for _, star in words) or any(star and len(w) < SHORTEST for w, star in words):
            bad.append(str(number))
        else:
            terms.append((number, words, health))
    if bad:
        raise BadList(f"these lines cannot be used: {', '.join(bad[:20])}. A line needs a letter or number, and a * stands at the end of a word, with {SHORTEST} letters before it")
    if not terms:
        raise BadList("the list is empty")
    if len(terms) > MAX_WORDS:
        raise BadList(f"the list has more than {MAX_WORDS} lines")
    return StopWords(terms)


class S3StopWords:
    """Called, gives the list as it is now, or None if none was ever put there: then nothing is for agents. Any other trouble is raised, so that the message
    waits and is tried again. Without s3:ListBucket, S3 says that access is denied when there is no list, and that is raised too."""

    def __init__(self, s3, bucket: str, key: str = KEY):
        self._s3, self._bucket, self._key = s3, bucket, key

    def __call__(self) -> StopWords | None:
        try:
            body = self._s3.get_object(Bucket=self._bucket, Key=self._key)["Body"].read(MAX_LIST + 1)
        except Exception as exc:
            if getattr(exc, "response", {}).get("Error", {}).get("Code") in ("NoSuchKey", "404", "NotFound"):
                return None
            raise
        if len(body) > MAX_LIST:
            raise BadList("the list is too long")
        return parse(body.decode("utf-8"))


def put(s3, bucket: str, text: str, kms_key: str | None = None, key: str = KEY) -> int:
    words = parse(text)                                                     # a list that cannot be used never replaces one that can
    how = {"ServerSideEncryption": "aws:kms", "SSEKMSKeyId": kms_key} if kms_key else {"ServerSideEncryption": "AES256"}
    s3.put_object(Bucket=bucket, Key=key, Body=text.encode("utf-8"), ContentType="text/plain; charset=utf-8", **how)
    return len(words)


def private_list() -> str:
    sys.path.insert(0, os.path.join(HERE, "..", "..", ".."))
    import check_private
    folder = check_private.private_folder()
    if not folder:
        raise SystemExit("Make the private folder first: python check_private.py --make-folder FOLDER, in the top folder of the repository")
    path = os.path.join(folder, *KEY.split("/"))
    if not os.path.isfile(path):
        raise SystemExit("There is no list yet. Copy stop_words.sample.txt to stop-words, in your private folder, as stop_words.txt and change it there.")
    with open(path, encoding="utf-8-sig") as f:
        return f.read()


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="what", required=True)
    sub.add_parser("check")
    sub.add_parser("try").add_argument("file")
    p = sub.add_parser("put")
    p.add_argument("--bucket", required=True)
    p.add_argument("--kms-key")
    a = ap.parse_args(argv)
    text = private_list()
    try:
        words = parse(text)
    except BadList as exc:
        raise SystemExit(f"stop_words.txt: {exc}.") from None
    if a.what == "check":
        print(f"The list is all right: {len(words)} words or phrases, {words.about_health} of them about health.")
    elif a.what == "try":
        with open(a.file, "rb") as f:
            try:
                copy = safe_copy.read(f.read())
            except safe_copy.Unreadable:
                copy = None
        if copy is None or copy["unread"]:
            print("Not all of this message can be read, so it would be held.")
        lines = words.lines(copy) if copy else []
        print(f"It matches line {', '.join(map(str, lines))} of your list: only you would read it." if lines else "Nothing on your list was found.")
    else:
        import boto3
        print(f"{put(boto3.client('s3'), a.bucket, text, a.kms_key)} words or phrases are kept there, encrypted.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
