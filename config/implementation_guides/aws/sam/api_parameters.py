"""Fill in the parameters of template.yaml, so that nothing has to be pasted. Reads AWS, changes nothing there.

    python api_parameters.py --stack ts-api --events-stack ts-events --archive-stack ts-sent-archive

Run it before each of the two deploys. It writes build/api-parameters.json for `aws cloudformation deploy
--parameter-overrides file://...`:
  before the first   a new id for the Host, the system's id as the archive stack already uses it, the event table's name,
                     and addresses that lead nowhere, because the API has none yet
  after it           the API's real address and the public half of its token-signing key; everything else stays as deployed
The file holds internal ids and no secrets. build/ is not committed."""
import argparse
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "..", "..", "code", "TrustedSenderService"))
import idmint  # noqa: E402
from oauth_tokens import KmsSigner  # noqa: E402

NOWHERE = "https://not-deployed-yet.invalid"


def describe(cfn, name):
    """(parameters, outputs, status) of a stack, or None if there is none."""
    try:
        stack = cfn.describe_stacks(StackName=name)["Stacks"][0]
    except cfn.exceptions.ClientError as e:
        if "does not exist" in str(e):
            return None
        raise
    return ({p["ParameterKey"]: p["ParameterValue"] for p in stack.get("Parameters", [])},
            {o["OutputKey"]: o["OutputValue"] for o in stack.get("Outputs", [])}, stack["StackStatus"])


def addresses(base, jwks):
    return {"TokenIssuer": base, "TokenAudience": base + "/trusted-sender", "TokenUrl": base + "/oauth/token",
            "TokenPublicJwks": json.dumps(jwks, separators=(",", ":"))}


def work_out(cfn, kms, stack, events_stack, archive_stack, before: dict) -> tuple[dict, str]:
    """(parameters, what to do next). before: what an earlier run wrote, so that a failed deploy keeps the Host's id."""
    deployed = describe(cfn, stack)
    if deployed and "ApiEndpoint" in deployed[1]:
        params, outputs, _ = deployed
        new = {**params, **addresses(outputs["ApiEndpoint"], [KmsSigner(kms, outputs["TokenSigningKeyId"]).public_jwk()])}
        return new, "Nothing to change: the stack already has these." if new == params else "Deploy once more with this file. Then it is ready."
    events, archive = describe(cfn, events_stack), describe(cfn, archive_stack)
    if not events or "EventsTableName" not in events[1]:
        raise SystemExit(f"stack {events_stack} has no EventsTableName: deploy events-table-template.yaml first")
    if not archive or not archive[0].get("SystemEntityId"):
        raise SystemExit(f"stack {archive_stack} has no SystemEntityId: deploy sent-archive-template.yaml first")
    return {"EventsTableName": events[1]["EventsTableName"], "SystemEntityId": archive[0]["SystemEntityId"],
            "OwnerEntityId": before.get("OwnerEntityId") or idmint.mint_entity_id(), **addresses(NOWHERE, []),
            **{name: before[name] for name in ("SiteOrigin", "OtherSiteOrigin") if before.get(name)}}, \
        "Deploy with this file, then run this again."


def main(argv=None, session=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--stack", required=True)
    ap.add_argument("--events-stack", required=True)
    ap.add_argument("--archive-stack", required=True)
    ap.add_argument("--site", nargs="+", help="the site a TrustedSender may sign in from, for example https://www.host.example")
    ap.add_argument("--region", default="us-east-1")
    ap.add_argument("--out", default=os.path.join(HERE, "build", "api-parameters.json"))
    args = ap.parse_args(argv)
    if session is None:  # pragma: no cover - needs AWS
        import boto3
        session = boto3.Session(region_name=args.region)
    before = {}
    if os.path.exists(args.out):
        with open(args.out, encoding="utf-8") as f:
            before = dict(line.split("=", 1) for line in json.load(f))
    sites = dict(zip(("SiteOrigin", "OtherSiteOrigin"), args.site or []))
    if len(args.site or []) > 2 or not all(re.fullmatch(r"https://[a-z0-9.-]+", s) for s in sites.values()):
        raise SystemExit("--site is the https address of your site without a path, for example https://www.host.example. There can be two, with a space between")
    params, todo = work_out(session.client("cloudformation"), session.client("kms"), args.stack, args.events_stack, args.archive_stack, before)
    if any(params.get(k) != v for k, v in sites.items()):
        todo = "Deploy once more with this file. Then it is ready." if todo.startswith("Nothing") else todo
        params = {**params, **sites}
    os.makedirs(os.path.dirname(args.out), exist_ok=True)
    with open(args.out, "w", encoding="utf-8", newline="\n") as f:
        json.dump([f"{k}={v}" for k, v in sorted(params.items())], f, indent=1)
    print(f"wrote {args.out}\n{todo}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
