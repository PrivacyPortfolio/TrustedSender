"""Fill in the parameters of feedback-lambda-template.yaml from the stacks that are already deployed. Changes nothing in AWS.

    python feedback_parameters.py --feedback-stack ts-feedback --send-store-stack ts-send-store --capture-stack ts-capture \\
        --events-stack ts-events --archive-stack ts-sent-archive [--api-stack ts-api --registration-stack ts-registration]

With the last two, whoever marks a message as spam is put on the stop list. Leave both out until ts-registration is deployed.

It writes build/feedback-parameters.json for `aws cloudformation deploy --parameter-overrides file://...`. The file holds
the capture address, so it stays in build/, which is not committed; this program does not print it."""
import argparse
import json
import os
import sys

from api_parameters import HERE, describe

# parameter: (the stack, 0 = its parameters or 1 = its outputs, the name there, the template to deploy if it is missing)
SOURCES = {"FeedbackQueueArn": ("feedback", 1, "FeedbackQueueArn", "feedback-template.yaml"),
           "SendStoreTableName": ("send_store", 1, "SendStoreTableName", "send-store-template.yaml"),
           "CaptureAddress": ("capture", 0, "CaptureAddress", "capture-template.yaml"),
           "EventsTableName": ("events", 1, "EventsTableName", "events-table-template.yaml"),
           "SystemEntityId": ("archive", 0, "SystemEntityId", "sent-archive-template.yaml")}
TO_STOP = {"RegistryTableName": ("api", 1, "RegistryTableName", "template.yaml"),
           "AddressHashKeyArn": ("registration", 1, "AddressHashKeyArn", "registration-template.yaml")}


def work_out(cfn, stacks: dict) -> dict:
    found = {name: describe(cfn, stack) for name, stack in stacks.items()}
    out = {}
    for parameter, (name, where, there, template) in {**SOURCES, **(TO_STOP if "api" in stacks else {})}.items():
        value = (found[name][where] if found[name] else {}).get(there)
        if not value:
            raise SystemExit(f"stack {stacks[name]} has no {there}: deploy {template} first (again, if it is an older version)")
        out[parameter] = value
    return out


def main(argv=None, cfn=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    for name in ("feedback", "send-store", "capture", "events", "archive"):
        ap.add_argument(f"--{name}-stack", required=True)
    for name in ("api", "registration"):
        ap.add_argument(f"--{name}-stack")
    ap.add_argument("--region", default="us-east-1")
    ap.add_argument("--out", default=os.path.join(HERE, "build", "feedback-parameters.json"))
    args = ap.parse_args(argv)
    if bool(args.api_stack) != bool(args.registration_stack):
        ap.error("give both --api-stack and --registration-stack, or neither")
    if cfn is None:  # pragma: no cover - needs AWS
        import boto3
        cfn = boto3.client("cloudformation", region_name=args.region)
    params = work_out(cfn, {n: getattr(args, f"{n}_stack") for n in ("feedback", "send_store", "capture", "events", "archive", "api", "registration") if getattr(args, f"{n}_stack")})
    os.makedirs(os.path.dirname(args.out), exist_ok=True)
    with open(args.out, "w", encoding="utf-8", newline="\n") as f:
        json.dump([f"{k}={v}" for k, v in params.items()], f, indent=1)
    print(f"wrote {args.out}: {', '.join(params)}\nDeploy feedback-lambda-template.yaml with this file.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
