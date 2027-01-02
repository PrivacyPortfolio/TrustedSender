#!/usr/bin/env python3
"""Shows what TrustedSender has in your AWS account, in plain words: each stack and table, its real name, what it is for, how many entries it has,
and what a change that is waiting would do. It only reads, and changes nothing.

    python what_is_here.py                  # everything
    python what_is_here.py --stack ts-api   # one stack

It shows what was built as a stack. The mail gate is not one, so it is not in the list.
It shows no account number and nothing that is in a table, so what it prints can be shared. If a change is waiting, it says whether anything would be
removed or replaced, and gives the command that applies it only if not."""
import argparse
import glob
import os
import re
import sys
import textwrap

HERE = os.path.dirname(os.path.abspath(__file__))
# By the name a part has in its template. A test sees that every table, bucket, key, secret, queue, function and API is here.
PURPOSE = {
    "EventsTable": "the diary: everything that happens gets a line, and no line is changed",
    "RequestsTable": "the to-do file: who asked for what, and every answer",
    "RegistryTable": "the address book: who the TrustedSenders are",
    "StateTable": "the key cabinet: who can sign in, and with which role",
    "SendStoreTable": "which messages were sent already, so that none goes twice. Entries end by themselves",
    "LimitsTable": "counts visitors of the registration page, to stop floods. Entries end by themselves",
    "PolicyBucket": "the versions of your mail rules",
    "CaptureBucket": "a copy of each message you sent",
    "TokenSigningKey": "the stamp that proves that a sign-in is real",
    "CaptureKey": "locks the copies of sent mail, and the key of your authenticator app",
    "AddressHashKey": "turns an address into a code nobody can read back. Never change or delete it",
    "AddressCopyKey": "locks the readable copy of a registered address",
    "HttpApi": "the front door: the web address of the API",
    "PublicApi": "the front door of the registration pages",
    "ApiFunction": "answers the API's requests",
    "TokenFunction": "gives a short pass to whoever proves who they are",
    "SignInFunction": "signs TrustedSenders in with a passkey",
    "AuthorizerFunction": "checks the pass at the front door",
    "ApplierFunction": "carries a changed mail rule to the mail gateway",
    "ArchiveFunction": "notes in the diary that a sent message was stored",
    "FeedbackFunction": "notes bounces and spam reports in the diary",
    "RegisterFunction": "takes a registration and sends the link",
    "ConfirmFunction": "accepts a registration when its link is used",
    "NoticeFunction": "tells people once a day at most that something waits",
    "CaptureQueue": "sent messages that wait to be noted",
    "FeedbackQueue": "bounces and spam reports that wait to be noted",
    "CaptureDeadLetterQueue": "what could not be noted. It should be empty",
    "FeedbackDeadLetterQueue": "what could not be noted. It should be empty",
    "ApplierDeadLetterQueue": "what could not be carried out. It should be empty",
}
KINDS = {"AWS::DynamoDB::Table": "table", "AWS::S3::Bucket": "bucket", "AWS::KMS::Key": "key", "AWS::SecretsManager::Secret": "secret",
         "AWS::ApiGatewayV2::Api": "API", "AWS::Serverless::HttpApi": "API", "AWS::Lambda::Function": "program", "AWS::Serverless::Function": "program",
         "AWS::SQS::Queue": "queue"}
KEEP = ("table", "bucket", "key", "secret", "API")          # replacing one of these loses what is in it, or its address
COUNT_UP_TO = 10_000                                        # a bigger table is not counted: AWS's own number, hours old, is shown instead
AT_REST = {"CREATE_COMPLETE": "built, and not changed since", "UPDATE_COMPLETE": "built, and updated",
           "UPDATE_ROLLBACK_COMPLETE": "LOOK AT THIS: the last change failed, and AWS put everything back as it was"}
OURS = "TrustedSender "


def _safe(text) -> str:
    """Without account numbers, and without the long names that have one in them."""
    return re.sub(r"\b\d{12}\b", "(account)", re.sub(r"arn:\S+", "(arn)", str(text)))


def _what(description) -> str:
    """"TrustedSender event log: the DynamoDB table ..." -> "event log". It is how a stack and its template are matched, whatever the stack is called."""
    return " ".join((description or "").split()).removeprefix(OURS).split(":")[0]


def _all(call, key, **args) -> list:
    found, token = [], {}
    while True:
        page = call(**args, **token)
        found += page.get(key, [])
        if not page.get("NextToken"):
            return found
        token = {"NextToken": page["NextToken"]}


class Account:
    def __init__(self, session):
        self._cfn, self._db = session.client("cloudformation"), session.client("dynamodb")

    def stacks(self) -> list:
        return sorted((s for s in _all(self._cfn.describe_stacks, "Stacks") if (s.get("Description") or "").startswith(OURS)), key=lambda s: s["StackName"])

    def parts(self, stack: str) -> list:
        """[(name in the template, kind or None, real name)]"""
        rows = _all(self._cfn.list_stack_resources, "StackResourceSummaries", StackName=stack)
        return [(r["LogicalResourceId"], KINDS.get(r["ResourceType"]), r.get("PhysicalResourceId", "")) for r in rows]

    def table(self, name: str) -> tuple:
        """(how many entries, {index: status}). It asks for a number only: no entry leaves the table."""
        t = self._db.describe_table(TableName=name)["Table"]
        indexes = {i["IndexName"]: i["IndexStatus"] for i in t.get("GlobalSecondaryIndexes", [])}
        if t.get("ItemCount", 0) > COUNT_UP_TO:
            return f"about {t['ItemCount']:,}", indexes
        n, start = 0, {}
        while True:
            page = self._db.scan(TableName=name, Select="COUNT", **start)
            n += page["Count"]
            if n > COUNT_UP_TO:
                return f"more than {COUNT_UP_TO:,}", indexes
            if not page.get("LastEvaluatedKey"):
                return f"{n:,}", indexes
            start = {"ExclusiveStartKey": page["LastEvaluatedKey"]}

    def waiting(self, stack: str) -> tuple:
        """(the name of the newest change that is ready, [(what happens, name in the template, kind, replaced)]), or (None, [])"""
        ready = [c for c in _all(self._cfn.list_change_sets, "Summaries", StackName=stack) if c.get("ExecutionStatus") == "AVAILABLE"]
        if not ready:
            return None, []
        name = max(ready, key=lambda c: c["CreationTime"])["ChangeSetName"]
        return name, self.changes(stack, name)

    def changes(self, stack: str, name: str) -> list:
        rows = _all(self._cfn.describe_change_set, "Changes", StackName=stack, ChangeSetName=name)
        return [(r["Action"], r["LogicalResourceId"], KINDS.get(r["ResourceType"]), r.get("Replacement", "False")) for r in (c["ResourceChange"] for c in rows)]


def wrong_with(changes: list) -> list:
    """Why a change must not be applied yet. Empty if nothing that matters is removed or replaced."""
    found = []
    for action, name, kind, replaced in changes:
        if action not in ("Add", "Modify"):
            found.append(f"{name} would be removed" if action == "Remove" else f"{name}: AWS says {action}, which this program does not know")
        elif action == "Modify" and replaced != "False" and kind in KEEP:
            found.append(f"{name} would be replaced by a new, empty one" if replaced == "True" else f"{name} might be replaced: AWS cannot tell yet")
    return found


def templates() -> dict:
    """{what it is: file name} for each template that is next to this file."""
    out = {}
    for path in sorted(glob.glob(os.path.join(HERE, "*template.yaml"))):
        with open(path, encoding="utf-8") as f:
            found = re.search(r"^Description:\s*(?:>-?\s*\n)?\s*(.+)$", f.read(), re.M)
        if found:
            out[_what(found.group(1))] = os.path.basename(path)
    return out


def _say(text="", indent=""):
    print(textwrap.fill(_safe(text), 110, initial_indent=indent, subsequent_indent=indent + "  ") if text else "")


def _parts(account, parts) -> list:
    """Prints them and gives the indexes that are not ready."""
    building, small = [], 0
    for name, kind, real in sorted(parts, key=lambda p: (list(KINDS.values()).index(p[1]) if p[1] else 99, p[0])):
        if kind is None:
            small += 1
            continue
        _say(f"{kind}  {name}: {PURPOSE.get(name, 'no explanation here yet')}", "  ")
        if kind == "table":
            entries, indexes = account.table(real)
            _say(f"real name {real}, {entries} {'entry' if entries == '1' else 'entries'}", "         ")
            for index, status in indexes.items():
                _say(f"index {index}: {'ready' if status == 'ACTIVE' else status.lower() + ', not ready yet'}", "         ")
                building += [] if status == "ACTIVE" else [index]
    if small:
        _say(f"and {small} small parts that connect these: permissions, logs, alarms and routes", "  ")
    return building


def would(changes):
    for action, verb in (("Add", "add"), ("Modify", "change"), ("Remove", "REMOVE")):
        rows = [(n, kind) for a, n, kind, _ in changes if a == action]
        for n, _ in sorted(r for r in rows if r[1]):
            _say(f"{verb} {n}: {PURPOSE.get(n, 'no explanation here yet')}", "    ")
        small = sum(1 for r in rows if not r[1])
        if small:
            _say(f"{verb} {small} small part{'s' if small > 1 else ''}", "    ")


def problems_with(changes, building, busy) -> list:
    return wrong_with(changes) + [f"the index {i} is not ready yet: wait a few minutes and run this again" for i in building] \
        + [f"the stack {s} is not at rest: another change is running, or one failed" for s in busy]


def _change(stack, name, changes, building, busy):
    _say("A change is waiting. Nothing of it has happened yet. It would:", "  ")
    would(changes)
    problems = problems_with(changes, building, busy)
    if problems:
        _say("STOP, do not apply it:", "  ")
        for p in problems:
            _say(f"- {p}", "    ")
        return
    _say("Nothing is removed, and no table, bucket, key or address is replaced. To apply it:", "  ")
    print(f"\n    aws cloudformation execute-change-set --stack-name {stack} --change-set-name {name}\n")
    _say("It prints nothing. Then run this program again: the stack should say that it is being updated.", "  ")


def show(account, only=None) -> int:
    stacks, known = account.stacks(), templates()
    if only and only not in [s["StackName"] for s in stacks]:
        raise SystemExit(f"There is no TrustedSender stack {only} here. Is it the right region? There are: {', '.join(s['StackName'] for s in stacks) or 'none'}.")
    _say("A stack is a group of parts that AWS builds together from one file. A table is a database in your account.")
    building, waiting, busy = [], [], [s["StackName"] for s in stacks if s["StackStatus"] not in AT_REST]
    for s in stacks:
        name, status = s["StackName"], s["StackStatus"]
        shown = not only or only == name
        if shown:
            print(f"\n{name}  ({_safe(_what(s['Description']))})")
            _say(AT_REST.get(status) or
                 ("being changed now: run this again in a few minutes" if status.endswith("_IN_PROGRESS") else f"LOOK AT THIS: AWS says {status}"), "  ")
            building += _parts(account, account.parts(name))
        else:                                                          # a change in one stack can need an index in another
            building += [i for _, kind, real in account.parts(name) if kind == "table" for i, state in account.table(real)[1].items() if state != "ACTIVE"]
        if shown:
            waiting.append((name, *account.waiting(name)))
    for name, change, changes in waiting:
        if change:
            print(f"\n{name}")
            _change(name, change, changes, building, busy)
    if not any(change for _, change, _ in waiting):
        print(f"\nNo change is waiting{' for ' + only if only else ''}. To update the API, run update_api.py: it prepares one and asks before it applies it.")
    here = {_what(s["Description"]) for s in stacks}
    missing = [f"{what} ({file})" for what, file in known.items() if what not in here]
    if missing and not only:
        print("\nNot here, or in another region:")
        for m in missing:
            _say(m, "  ")
    return 0


def main(argv=None, session=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--stack", help="show this one only")
    ap.add_argument("--region", default="us-east-1")
    args = ap.parse_args(argv)
    if session is None:  # pragma: no cover - needs AWS
        import boto3
        session = boto3.Session(region_name=args.region)
    return show(Account(session), args.stack)


if __name__ == "__main__":
    sys.exit(main())
