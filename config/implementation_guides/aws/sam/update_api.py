#!/usr/bin/env python3
"""Updates the API that is in your AWS account to the code on this computer. It says what it does, shows what would change, and asks once.

    python update_api.py
    python update_api.py --site https://app.host.example --passkey-domain host.example     # once: it is kept

Until you type yes, the API stays as it is. If anything would be removed, or a table, bucket, key or address replaced, it stops and does not ask.
It does what these do one after the other: package_lambda.py, api_parameters.py, `aws cloudformation package` and `deploy`. For the first
installation use those, because there is nothing to update yet. It can be stopped at any moment with Ctrl+C and started again."""
import argparse
import contextlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import time

import api_parameters
import package_lambda
import what_is_here as here

HERE = os.path.dirname(os.path.abspath(__file__))
NEVER_CHANGES = ("OwnerEntityId", "SystemEntityId", "EventsTableName")           # the Host's id, the system's, and which diary
EVERY_S, STARTS_WITHIN_S, AT_MOST_S = 10, 120, 45 * 60


class Stop(Exception):
    """Something is not right. The message is for the person who runs it."""


def say(text="", indent=""):
    here._say(text, indent)
    sys.stdout.flush()


class Update:
    def __init__(self, session, args, run=subprocess.run, ask=input, wait=time.sleep):
        self._cfn, self._session, self._args, self._run, self._ask, self._wait = session.client("cloudformation"), session, args, run, ask, wait
        self._account = here.Account(session)
        self._build = os.path.join(HERE, "build")

    # ------------------------------------------------------------------ before anything
    def not_ready(self) -> tuple:
        """(indexes that are not ready, stacks that are not at rest)"""
        stacks = self._account.stacks()
        if self._args.stack not in [s["StackName"] for s in stacks]:
            raise Stop(f"There is no stack {self._args.stack} here. Is it the right region? For a first installation see template.yaml.")
        building = [i for s in stacks for _, kind, real in self._account.parts(s["StackName"]) if kind == "table"
                    for i, state in self._account.table(real)[1].items() if state != "ACTIVE"]
        return building, [s["StackName"] for s in stacks if s["StackStatus"] not in here.AT_REST]

    def bucket(self) -> str:
        """Where the code went the last time, as the deployed stack says itself."""
        if self._args.bucket:
            return self._args.bucket
        body = self._cfn.get_template(StackName=self._args.stack, TemplateStage="Original")["TemplateBody"]
        found = sorted(set(re.findall(r"s3://([a-z0-9][a-z0-9.-]+)/", body if isinstance(body, str) else json.dumps(body, default=str))))
        if len(found) != 1:
            raise Stop("I cannot tell which bucket the code went to the last time. Add --bucket and its name.")
        return found[0]

    def stack(self) -> dict:
        return self._cfn.describe_stacks(StackName=self._args.stack)["Stacks"][0]

    # ------------------------------------------------------------------ preparing
    def settings(self) -> str:
        """Writes the settings and gives the file."""
        a, path = self._args, os.path.join(self._build, "api-parameters.json")
        printed = io.StringIO()
        with contextlib.redirect_stdout(printed):
            api_parameters.main(["--stack", a.stack, "--events-stack", a.events_stack, "--archive-stack", a.archive_stack, "--region", a.region, "--out", path,
                                 *(["--site", *a.site] if a.site else []), *(["--passkey-domain", a.passkey_domain] if a.passkey_domain else [])], session=self._session)
        with open(path, encoding="utf-8") as f:
            new = dict(line.split("=", 1) for line in json.load(f))
        now = {p["ParameterKey"]: p["ParameterValue"] for p in self.stack().get("Parameters", [])}
        for name in NEVER_CHANGES:
            if new.get(name) != now.get(name):
                raise Stop(f"The setting {name} would change. It never may: what is stored belongs to it.")
        for line in printed.getvalue().splitlines():
            if line.startswith(("Passkeys", "CAREFUL")):
                say(line, "  ")
        if not new.get("SiteOrigin"):
            say("No site is set, so nobody can sign in with a passkey yet. Everything else works. To set one: --site and --passkey-domain.", "  ")
        return path

    def aws(self, *args) -> str:
        """Runs the AWS command line and gives what it printed. Nothing is shown unless it fails, and then without account numbers."""
        program = shutil.which("aws")
        if not program:
            raise Stop("The AWS command line is not on this computer, or not in this window's path.")
        done = self._run([program, *args, "--region", self._args.region], cwd=HERE, capture_output=True, text=True, encoding="utf-8", errors="replace")
        if done.returncode:
            raise Stop("AWS did not accept it: " + here._safe((done.stderr or done.stdout or "").strip()[-900:]))
        return done.stdout + done.stderr

    def prepare(self, bucket: str) -> str | None:
        """The name of the prepared change, or None if there is nothing to change."""
        packaged = os.path.join(self._build, "packaged.yaml")
        say("3 of 5  Uploading the code to your bucket. Nothing uses it yet.")
        self.aws("cloudformation", "package", "--template-file", "template.yaml", "--s3-bucket", bucket, "--output-template-file", packaged)
        say("4 of 5  Asking AWS what would change. This changes nothing.")
        answer = self.aws("cloudformation", "deploy", "--template-file", packaged, "--stack-name", self._args.stack,
                          "--parameter-overrides", "file://build/api-parameters.json", "--capabilities", "CAPABILITY_IAM", "CAPABILITY_AUTO_EXPAND",
                          "--no-execute-changeset", "--no-fail-on-empty-changeset")
        found = re.findall(r"changeSet/([A-Za-z][A-Za-z0-9-]*)/", answer)
        if found:
            return found[-1]
        if "No changes to deploy" in answer:
            return None
        raise Stop("AWS gave no name for the change, so I do not go on. Nothing was changed.")

    # ------------------------------------------------------------------ applying
    def apply(self, name: str) -> None:
        before = self.stack().get("LastUpdatedTime")
        self._cfn.execute_change_set(StackName=self._args.stack, ChangeSetName=name)
        say("5 of 5  AWS is applying it. This takes a few minutes. Ctrl+C stops only this window, and not the update.")
        passed = 0
        while True:
            stack = self.stack()
            status, started = stack["StackStatus"], stack.get("LastUpdatedTime") != before
            if started and status == "UPDATE_COMPLETE":
                return
            if status.endswith("_IN_PROGRESS"):
                started = True
            elif started:
                raise Stop(f"The update did not work, and AWS says {status}. {self._why()}")
            if not started and passed >= STARTS_WITHIN_S:
                raise Stop("The update has not started. Run what_is_here.py to see what is waiting.")
            if passed >= AT_MOST_S:
                raise Stop("It is still running. That is not wrong, but I stop watching. Run what_is_here.py later to see how it ended.")
            if passed and passed % 60 == 0:
                say(f"still working, {passed // 60} min", "  ")
            self._wait(EVERY_S)
            passed += EVERY_S

    def _why(self) -> str:
        """The first thing that failed in the newest update. The others are mostly stopped because of it."""
        first = None
        for e in self._cfn.describe_stack_events(StackName=self._args.stack)["StackEvents"]:                # the newest comes first
            if e["ResourceStatus"].endswith("_FAILED"):
                first = e
            if e["LogicalResourceId"] == self._args.stack and e["ResourceStatus"] == "UPDATE_IN_PROGRESS":
                break
        return f"The first thing that failed is {first['LogicalResourceId']}: {first.get('ResourceStatusReason', 'no reason given')}" if first else "It gives no reason."

    # ------------------------------------------------------------------ all of it
    def go(self) -> None:
        say(f"This updates {self._args.stack}, the API, to the code on this computer. It asks before it changes anything.")
        building, busy = self.not_ready()
        problems = here.problems_with([], building, busy)
        if problems:
            raise Stop("This is not the moment: " + "; ".join(problems) + ".")
        bucket = self.bucket()
        say("1 of 5  Collecting the code and downloading its libraries. This can take a few minutes, and nothing moves meanwhile.")
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                package_lambda.main([])
        except subprocess.CalledProcessError:
            raise Stop("The libraries could not be downloaded. What is printed above says why. Mostly it is the network, a VPN or a virus scanner.") from None
        say("2 of 5  Writing the settings.")
        self.settings()
        name = self.prepare(bucket)
        if name is None:
            say("The API is up to date already. There is nothing to change.")
            return
        changes = self._account.changes(self._args.stack, name)
        say()
        say("It would:")
        here.would(changes)
        problems = here.problems_with(changes, *self.not_ready()) if changes else ["AWS shows no changes, and that is not right"]
        if problems:
            raise Stop("I do not apply this: " + "; ".join(problems) + ".")
        say("Nothing is removed, and no table, bucket, key or address is replaced.")
        say()
        if self._ask("Type yes to apply it, or anything else to leave the API as it is: ").strip().lower() != "yes":
            say("Nothing was changed. The prepared change stays in AWS and does nothing by itself.")
            return
        self.apply(name)
        say()
        say("Done. The API is updated. What is there now: python what_is_here.py")
        say("Next, test it with a made-up TrustedSender, from the top folder of the repository:")
        print(f"\n    python code/TrustedSenderPreferences/first_request.py --stack {self._args.stack} --key-stack {self._args.key_stack}\n")


def main(argv=None, session=None, **parts) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--stack", default="ts-api")
    ap.add_argument("--events-stack", default="ts-events")
    ap.add_argument("--archive-stack", default="ts-sent-archive")
    ap.add_argument("--key-stack", default="ts-capture", help="only to show the command for the test")
    ap.add_argument("--bucket", help="where the code goes (default: where it went the last time)")
    ap.add_argument("--site", nargs="+", help="as for api_parameters.py")
    ap.add_argument("--passkey-domain", help="as for api_parameters.py")
    ap.add_argument("--region", default="us-east-1")
    args = ap.parse_args(argv)
    if session is None:  # pragma: no cover - needs AWS
        import boto3
        session = boto3.Session(region_name=args.region)
    try:
        Update(session, args, **parts).go()
    except Stop as stopped:
        say()
        say(f"STOPPED. {stopped}")
        return 1
    except KeyboardInterrupt:
        say()
        say("You stopped it. If you had typed yes already, AWS goes on with the update. Run what_is_here.py to see.")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
