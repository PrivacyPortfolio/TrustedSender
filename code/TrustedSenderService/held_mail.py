#!/usr/bin/env python3
"""held_mail: messages that were to go out, and wait until a person of the Host's has looked at them.

    python held_mail.py waiting --stack ts-api            which ones, since when and why
    python held_mail.py show EVENT-ID --stack ts-api      the words, on your own screen
    python held_mail.py drop EVENT-ID --stack ts-api      it is never sent, and its copy is deleted

To let one go, ask for ReleaseMessage with its event-id, signed in (POST /trusted-sender/action): then the log says who did.

stops.Stops.allowed puts a message here if it has a stop word. The whole message is kept in a bucket, encrypted there, and a row in the table of
the requests has where it is and its hash. OUT -> MSG#<SendWithheld event-id>; OUT#<event-id> -> END, written once: released or dropped, whichever
came first. SENT follows a release. After DAYS nobody can let it go any more, and clean() drops it.

deliver() sends what was let go. It asks stops.py again, because the address may have been stopped or closed since, and only the words are not
looked at a second time. Whatever sends for the Host has to call it."""
import argparse
import dataclasses
import hashlib
import json
import os
import sys
import time

import safe_copy
from registry import Exists

RELEASED, DROPPED, WAITING = "released", "dropped", "waiting"
DAYS, DAY = 14, 86_400_000
PREFIX = "held-out/"


class Changed(Exception):
    """What is kept is not what was put there."""


class HeldMail:
    def __init__(self, items, s3, bucket: str, kms_key: str | None = None, clock_ms=lambda: time.time_ns() // 1_000_000):
        self._items, self._s3, self._bucket, self._kms, self._now = items, s3, bucket, kms_key, clock_ms

    # ------------------------------------------------------------------ keeping
    def hold(self, request, how: dict, reason: str, log) -> str:
        """Keeps it, then logs it with log(), then notes it. Safe to repeat. how: what stops.allowed was told about it. Returns the event-id."""
        doc = {k: v for k, v in dataclasses.asdict(request).items() if k not in ("cleared", "agreement")}
        body = json.dumps({"request": doc, "how": how}, ensure_ascii=False, sort_keys=True).encode()
        key = f"{PREFIX}{request.message_id}.json"
        encrypted = {"ServerSideEncryption": "aws:kms", "SSEKMSKeyId": self._kms} if self._kms else {"ServerSideEncryption": "AES256"}
        put = self._s3.put_object(Bucket=self._bucket, Key=key, Body=body, ContentType="application/json", **encrypted)
        event_id = log()
        try:
            self._items.put(("OUT", f"MSG#{event_id}", {"key": key, "version": put.get("VersionId"), "sha256": hashlib.sha256(body).hexdigest(),
                                                        "reason": reason, "at": str(self._now())}),
                            ("OUT-MESSAGE", request.message_id, {"event_id": event_id}), new=True)
        except Exists:                                                 # held before. The copy that was just made is one too many
            if put.get("VersionId"):
                self._s3.delete_object(Bucket=self._bucket, Key=key, VersionId=put["VersionId"])
        return event_id

    def holds(self, message_id: str) -> bool:
        """It was held once. Then only what a person decided counts, whatever has changed since: trying again does not send it."""
        return self._items.get("OUT-MESSAGE", message_id) is not None

    def row(self, event_id: str):
        return self._items.get("OUT", f"MSG#{event_id}")

    def state(self, event_id: str) -> str:
        end = self._items.get(f"OUT#{event_id}", "END")
        if end:
            return end["state"]
        return DROPPED if self._now() - int(self.row(event_id)["at"]) > DAYS * DAY else WAITING

    def waiting(self) -> list:
        """[{event_id, reason, at}], the oldest first."""
        ids = [(r["sk"][4:], r) for r in self._items.query("OUT", "MSG#")]
        return [{"event_id": i, "reason": r["reason"], "at": int(r["at"])} for i, r in ids if self.state(i) == WAITING]

    def read(self, event_id: str) -> dict:
        row = self.row(event_id)
        where = {"Bucket": self._bucket, "Key": row["key"], **({"VersionId": row["version"]} if row.get("version") else {})}
        body = self._s3.get_object(**where)["Body"].read()
        if hashlib.sha256(body).hexdigest() != row["sha256"]:
            raise Changed("the message that is kept is not the one that was held")
        return json.loads(body)

    def words(self, event_id: str) -> dict:
        """For a person who decides about it."""
        r = self.read(event_id)["request"]
        copy = safe_copy.outgoing(r["sender"], r["subject"], r["text"], r["html"])
        return {"from": copy["from"], "to": [*r["to"], *r["cc"], *r["bcc"]], "subject": copy["subject"], "date": "",
                "text": copy["text"][:safe_copy.MAX_TEXT], "truncated": len(copy["text"]) > safe_copy.MAX_TEXT, "attachments": 0}

    # ------------------------------------------------------------------ deciding, once
    def end(self, event_id: str, state: str, cause: str | None = None) -> str:
        """What became of it: the first who decided wins."""
        try:
            self._items.put((f"OUT#{event_id}", "END", {"state": state, "cause": cause, "at": str(self._now())}), new=True)
        except Exists:
            pass
        now = self.state(event_id)
        if now == DROPPED:
            self._delete(event_id)
        return now

    def _delete(self, event_id):
        row = self.row(event_id)
        self._s3.delete_object(Bucket=self._bucket, Key=row["key"], **({"VersionId": row["version"]} if row.get("version") else {}))

    def lets_go(self, event_id: str, request) -> bool:
        """A person let this go, and it is the same message. Fewer recipients are fine: some may have been stopped since."""
        if not self.row(event_id) or self.state(event_id) != RELEASED:
            return False
        kept = self.read(event_id)["request"]
        return (all(getattr(request, k) == kept[k] for k in ("message_id", "sender", "subject", "text", "html"))
                and {*request.to, *request.cc, *request.bcc} <= {*kept["to"], *kept["cc"], *kept["bcc"]})

    # ------------------------------------------------------------------ sending what was let go
    def deliver(self, request_type, send) -> dict:
        """send(request, how, event_id): stops.allowed with released=event_id, and then the adapter. What fails is tried again the next time; the adapter
        sends nothing twice. Returns what was done, as numbers."""
        done = {"sent": 0, "failed": 0}
        for row in self._items.query("OUT", "MSG#"):
            event_id = row["sk"][4:]
            if self.state(event_id) != RELEASED or self._items.get(f"OUT#{event_id}", "SENT"):
                continue
            try:
                doc = self.read(event_id)
                send(request_type(**doc["request"]), doc["how"], event_id)
                self._items.put((f"OUT#{event_id}", "SENT", {"at": str(self._now())}))
                self._delete(event_id)
                done["sent"] += 1
            except Exception as exc:
                done["failed"] += 1
                print(json.dumps({"level": "error", "msg": "released_mail_not_sent", "error": type(exc).__name__, "eventId": event_id}))
        return done

    def clean(self) -> int:
        """Drops what waited too long."""
        old = [r["sk"][4:] for r in self._items.query("OUT", "MSG#") if not self._items.get(f"OUT#{r['sk'][4:]}", "END") and self.state(r["sk"][4:]) == DROPPED]
        for event_id in old:
            self.end(event_id, DROPPED)
        return len(old)


def main(argv=None, session=None) -> int:
    import registry as rg
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("what", choices=("waiting", "show", "drop"))
    ap.add_argument("event_id", nargs="?")
    ap.add_argument("--stack", required=True, help="the API stack")
    args = ap.parse_args(argv)
    if (args.event_id is None) != (args.what == "waiting"):
        ap.error("show and drop need an event-id, and waiting has none")
    if session is None:  # pragma: no cover - needs AWS
        import boto3
        session = boto3.Session()
    found = session.client("cloudformation").describe_stacks(StackName=args.stack)["Stacks"][0]
    out = {o["OutputKey"]: o["OutputValue"] for o in found["Outputs"]}
    held = HeldMail(rg.DynamoItems(session.client("dynamodb"), out["RequestsTableName"]), session.client("s3"), out["PolicyBucketName"])
    if args.what == "waiting":
        for m in held.waiting():
            print(f"  {m['event_id']}  since {time.strftime('%Y-%m-%d %H:%M', time.localtime(m['at'] / 1000))}  {m['reason']}")
        return 0
    if not held.row(args.event_id):
        print("No outgoing message is held under that event-id.")
        return 1
    if args.what == "drop":
        now = held.end(args.event_id, DROPPED)
        print("Dropped. It is not sent, and its copy is deleted." if now == DROPPED else "Too late: somebody let it go already.")
        return 0 if now == DROPPED else 1
    if held.state(args.event_id) != WAITING:
        print(f"It does not wait any more: {held.state(args.event_id)}.")
        return 1
    copy = held.words(args.event_id)
    print(f"From: {copy['from']}\nTo: {', '.join(copy['to'])}\nSubject: {copy['subject']}\n\n{copy['text']}")
    return 0


if __name__ == "__main__":
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    sys.exit(main())
