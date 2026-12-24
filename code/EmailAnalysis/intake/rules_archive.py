#!/usr/bin/env python3
"""rules_archive.py -- keep the exact rules a decision was made with, under their hash (BACKLOG 71).

    S3RulesArchive(s3, bucket, prefix="rules/")(sha256, document)

The step calls this before it logs MessageClassified, so no event names rules that were not kept. An object is named by
the SHA-256 of its bytes and is never overwritten; keeping the same rules twice is harmless. The bucket should have
versioning and default encryption. The document holds list entries (addresses, domains and reasons), so it is
private: it is never logged, and the event carries only the hash.
"""
from __future__ import annotations

import hashlib
import re

_SHA = re.compile(r"^[0-9a-f]{64}$")


class ArchiveError(Exception):
    pass


class S3RulesArchive:
    def __init__(self, s3, bucket: str, prefix: str = "rules/"):
        if not prefix.endswith("/"):
            raise ValueError("the prefix must end with /")
        self._s3, self._bucket, self._prefix = s3, bucket, prefix

    def key(self, sha256: str) -> str:
        return f"{self._prefix}{sha256}.json"

    def __call__(self, sha256: str, document: bytes) -> None:
        if not _SHA.match(sha256 or "") or hashlib.sha256(document).hexdigest() != sha256:
            raise ArchiveError("the document does not hash to the name it would be kept under")
        key = self.key(sha256)
        try:
            self._s3.head_object(Bucket=self._bucket, Key=key)
            return
        except Exception as exc:
            if getattr(exc, "response", {}).get("Error", {}).get("Code") not in ("404", "NoSuchKey", "NotFound"):
                raise ArchiveError(f"the archive could not be checked ({type(exc).__name__})") from None
        try:
            self._s3.put_object(Bucket=self._bucket, Key=key, Body=document, ContentType="application/json")
        except Exception as exc:
            raise ArchiveError(f"the rules could not be kept ({type(exc).__name__})") from None
