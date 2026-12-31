"""Set up registration without pasting anything: the parameters of registration-template.yaml, then the Host's own pages.

    python registration_setup.py parameters --site https://www.host.example/trustedsender     before the deploy
    python registration_setup.py pages                                                        after it

parameters  asks once for the Host's name, domain and contact address and keeps them in the private folder. Reads the other
            stacks, checks whether SES may send, and writes build/registration-parameters.json. Changes nothing in AWS.
pages       makes registration.html, registration-confirm.html and the script they use, with the Host's values and the addresses
            of the deployed stack, in the private folder. Put the three files at the --site address.

The files hold addresses, so they stay out of the repository: build/ is not committed, and the private folder is
check_private.py's. Neither program prints an address."""
import argparse
import json
import os
import shutil
import sys
from urllib.parse import urlsplit

from api_parameters import HERE, describe

REPO = os.path.realpath(os.path.join(HERE, "..", "..", "..", ".."))
sys.path[:0] = [REPO, os.path.join(REPO, "code", "TransFormeR")]
import check_private  # noqa: E402
import template_render  # noqa: E402

DATA = os.path.join(REPO, "code", "data-dictionary")
QUESTIONS = {"CP_org_name": "The name people know you by: ", "CP_domain": "Your domain, for example host.example: ",
             "CP_contact_email": "The address for questions, which the email also comes from: "}
PAGES = {"registration": "RegistrationEndpoint", "registration-confirm": "ConfirmEndpoint"}
SCRIPTS = [os.path.join(REPO, "code", "TransFormeR", name) for name in ("generic_form_submission_handler.js", "passkey_sign_in.js")]
ASKS = "data-ask-link"                              # sign-in.html: where to ask for a link after losing a device
SIGNS_IN = ("registration-confirm", "sign-in")      # the pages that also need the address of the API, if it takes a passkey
# parameter: (stack option, 0 = its parameters or 1 = its outputs, the name there)
SOURCES = {"RegistryTableName": ("api", 1, "RegistryTableName"), "RequestsTableName": ("api", 1, "RequestsTableName"), "AddressHashKeyArn": ("api", 1, "AddressHashKeyArn"),
           "AddressCopyKeyArn": ("api", 1, "AddressCopyKeyArn"), "EventsTableName": ("events", 1, "EventsTableName"),
           "SendStoreTableName": ("send_store", 1, "SendStoreTableName"), "SystemEntityId": ("archive", 0, "SystemEntityId"),
           "OwnerEntityId": ("api", 0, "OwnerEntityId"),
           "CaptureAddress": ("capture", 0, "CaptureAddress"), "ConfigurationSetName": ("feedback", 0, "ConfigurationSetName")}


def private_folder() -> str:
    folder = check_private.private_folder()
    if not folder or not os.path.isdir(folder):
        raise SystemExit("Make the private folder first: python check_private.py --make-folder FOLDER, in the top folder of the repository")
    return os.path.join(folder, "templates")


def host_values(folder: str, ask=input) -> dict:
    path = os.path.join(folder, "host-values.json")
    if os.path.exists(path):
        with open(path, encoding="utf-8") as f:
            values = json.load(f)
    else:
        values = {key: ask(question).strip() for key, question in QUESTIONS.items()}
    try:
        for key in QUESTIONS:
            template_render._check(key, values.get(key))
    except template_render.Refused as e:
        raise SystemExit(f"{e}. " + (f"Correct it in {path}" if os.path.exists(path) else "Start again."))
    if not os.path.exists(path):
        os.makedirs(folder, exist_ok=True)
        with open(path, "x", encoding="utf-8") as f:
            json.dump(values, f, indent=1)
        print(f"Kept in {path}")
    return {key: values[key] for key in QUESTIONS}


def site_address(site: str) -> tuple[str, str]:
    """(origin, the folder's address without a slash at the end)"""
    url = urlsplit(site)
    if url.scheme != "https" or not url.netloc or url.query or url.fragment or url.path.endswith(".html"):
        raise SystemExit("--site is the https address of the folder the pages will be in, for example https://www.host.example/trustedsender")
    return f"https://{url.netloc.lower()}", site.rstrip("/")


def work_out(cfn, stacks: dict, site: str, host: dict) -> dict:
    origin, folder = site_address(site)
    found = {name: describe(cfn, stack) for name, stack in stacks.items()}
    out = {}
    for parameter, (name, where, there) in SOURCES.items():
        out[parameter] = (found[name][where] if found[name] else {}).get(there)
        if not out[parameter]:
            raise SystemExit(f"stack {stacks[name]} has no {there}: is it deployed, and is that its name?")
    with open(os.path.join(DATA, "sets", "registration@1.0.0.manifest.json"), encoding="utf-8") as f:
        page = json.load(f)["members"]["page"]["artifact_id"]
    return {**out, "SiteOrigin": origin, "ConfirmUrl": folder + "/registration-confirm.html",
            "SignInUrl": folder + "/sign-in.html" if found["api"][0].get("SiteOrigin") else "", "HostValues": json.dumps(host, separators=(",", ":")),
            "Sender": host["CP_contact_email"], "KnownArtifacts": page, "AlarmTopicArn": found["feedback"][0].get("AlarmTopicArn", "")}


def can_send(ses, sender: str) -> list:
    """What would stop SES from sending a confirmation. Empty if nothing would."""
    out, domain = [], sender.rsplit("@", 1)[1]
    if not ses.get_account().get("ProductionAccessEnabled"):
        out.append("SES is still in its sandbox: it sends only to addresses you verified. Ask AWS for production access before you invite anyone.")
    parts, verified = domain.split("."), False
    names = {i["IdentityName"]: i.get("SendingEnabled") for page in _pages(ses) for i in page}
    for name in [sender, *(".".join(parts[i:]) for i in range(len(parts) - 1))]:
        verified = verified or bool(names.get(name))
    if not verified:
        out.append("SES may not send from the contact address's domain yet: verify the domain in SES.")
    return out


def _pages(ses):
    token = None
    while True:
        r = ses.list_email_identities(**({"NextToken": token} if token else {}))
        yield r.get("EmailIdentities", [])
        token = r.get("NextToken")
        if not token:
            return


def make_pages(cfn, stack: str, folder: str, api_stack: str = "ts-api") -> list:
    deployed = describe(cfn, stack)
    if not deployed or "RegistrationEndpoint" not in deployed[1]:
        raise SystemExit(f"stack {stack} has no RegistrationEndpoint: deploy registration-template.yaml first")
    host, target = json.loads(deployed[0]["HostValues"]), os.path.join(folder, "registration")
    os.makedirs(target, exist_ok=True)
    written, api = [], describe(cfn, api_stack)
    base = api[1].get("ApiEndpoint") if api and api[0].get("SiteOrigin") else None            # without a site it answers no browser
    for name, output in {**PAGES, **({"sign-in": None} if base else {})}.items():
        manifest, template = template_render.load(os.path.join(DATA, "manifests", f"page-{name}@1.0.0.manifest.json"))
        page = template_render.render(manifest, template, host=host)
        if output:
            page = template_render.with_endpoint(page, deployed[1][output])
        if base and name in SIGNS_IN:
            page = template_render.with_endpoint(page, base, "data-sign-in")
        if name == "sign-in" and "SignInLinkEndpoint" in deployed[1]:
            page = template_render.with_endpoint(page, deployed[1]["SignInLinkEndpoint"], ASKS)
        written.append(os.path.join(target, name + ".html"))
        with open(written[-1], "w", encoding="utf-8", newline="") as f:
            f.write(page)
    written += [shutil.copy2(script, target) for script in SCRIPTS]
    return written


def main(argv=None, session=None, ask=input) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("what", choices=["parameters", "pages"])
    ap.add_argument("--site", help="the https address of the folder the pages will be in")
    ap.add_argument("--stack", default="ts-registration")
    for name in ("api", "events", "send-store", "archive", "capture", "feedback"):
        ap.add_argument(f"--{name}-stack", default="ts-sent-archive" if name == "archive" else f"ts-{name}", help="default: %(default)s")
    ap.add_argument("--region", default="us-east-1")
    ap.add_argument("--out", default=os.path.join(HERE, "build", "registration-parameters.json"))
    args = ap.parse_args(argv)
    if session is None:  # pragma: no cover - needs AWS
        import boto3
        session = boto3.Session(region_name=args.region)
    cfn, folder = session.client("cloudformation"), private_folder()
    if args.what == "pages":
        for path in make_pages(cfn, args.stack, folder, args.api_stack):
            print(f"wrote {path}")
        print(f"Put these files at {describe(cfn, args.stack)[0]['ConfirmUrl'].rsplit('/', 1)[0]}/")
        return 0
    if not args.site:
        raise SystemExit("--site is needed: the https address of the folder the pages will be in")
    site_address(args.site)
    host = host_values(folder, ask)
    params = work_out(cfn, {n: getattr(args, f"{n}_stack") for n in ("api", "events", "send_store", "archive", "capture", "feedback")}, args.site, host)
    os.makedirs(os.path.dirname(args.out), exist_ok=True)
    with open(args.out, "w", encoding="utf-8", newline="\n") as f:
        json.dump([f"{k}={v}" for k, v in sorted(params.items())], f, indent=1)
    print(f"wrote {args.out}")
    for problem in can_send(session.client("sesv2"), host["CP_contact_email"]):
        print(f"NOTE: {problem}")
    print("Deploy registration-template.yaml with this file.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
