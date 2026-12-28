"""Creates the Host's own sign-in for the API: a person, with the owner role. Run by whoever runs the installation, with their AWS login.

    python sign_ins.py --stack ts-api --key-stack ts-capture

It asks for a passphrase and for two codes from an authenticator app. The Host's sign-in is the only one that can approve what
agents ask for, so it belongs to a person: no agent may have the file or the passphrase.

No API route gives a role or widens a scope, on purpose. This does it directly in the tables and logs it: RepresentativeChanged
under the Host's own authority, ClientChanged by the system."""
import argparse
import base64
import getpass
import json
import os
import sys
import tempfile
import time
import uuid
import webbrowser
from email.utils import parsedate_to_datetime

import api_client
import totp
import trusted_sender_service as tss
from onboarding import Onboarding, OnboardingError

SCOPES = ["preferences:read", "preferences:write"]
MIN_PASSPHRASE = 12
MAX_REFUSALS = 4             # one fewer than what locks a sign-in
MAX_CLOCK_OFF_S = 20         # the API accepts a signed request that is 30 seconds off
REPO = os.path.realpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))


class Installation:
    """The deployed stack, as the operator sees it."""

    def __init__(self, session, stack: str, key_stack: str, dictionary: dict | None = None):
        from dynamodb_store import DynamoDBStore
        from oauth_clients import DynamoClientStore
        from onboarding import KmsSealer
        from representation_store import DynamoRepresentations
        cfn = session.client("cloudformation")
        answer = cfn.describe_stacks(StackName=stack)
        date = answer.get("ResponseMetadata", {}).get("HTTPHeaders", {}).get("date")
        self.clock_off_s = time.time() - parsedate_to_datetime(date).timestamp() if date else 0.0
        found = answer["Stacks"][0]
        params = {p["ParameterKey"]: p["ParameterValue"] for p in found["Parameters"]}
        outputs = {o["OutputKey"]: o["OutputValue"] for o in found["Outputs"]}
        if dictionary is None:
            with open(os.path.join(REPO, "code", "data-dictionary", "dictionary.source.json"), encoding="utf-8") as f:
                dictionary = json.load(f)
        db = session.client("dynamodb")
        self.api, self.owner = outputs["ApiEndpoint"], params["OwnerEntityId"]
        self.ready = params["TokenUrl"] == self.api + "/oauth/token" and params["TokenPublicJwks"] != "[]"
        self.system = tss.Principal(params["SystemEntityId"], "system")
        self.clients = DynamoClientStore(db, outputs["StateTableName"])
        self.reps = DynamoRepresentations(db, outputs["StateTableName"])
        self.events = DynamoDBStore(db, params["EventsTableName"])
        self.service = tss.TrustedSenderService(dictionary, self.events, None, self.reps)
        seal_key = [o["OutputValue"] for o in cfn.describe_stacks(StackName=key_stack)["Stacks"][0].get("Outputs", [])
                    if o["OutputKey"] == "CaptureKeyArn"]
        if not seal_key:
            raise SystemExit(f"stack {key_stack} has no CaptureKeyArn: name the stack made with capture-template.yaml")
        self.sealer = KmsSealer(session.client("kms"), seal_key[0])

    def onboarding(self, **kw) -> Onboarding:
        return Onboarding(self.clients, self.reps, self.sealer, **kw)

    def log_client(self, client_id: str, change: str, **evidence) -> None:
        self.service.process_event({"type": "ClientChanged", "idempotency_key": str(uuid.uuid4()), "actor_type": "system",
                                    "actor": self.system.entity_id, "acted_for": self.owner, "subject": client_id,
                                    "evidence": {"change": change, "clientId": client_id, **evidence}}, principal=self.system)

    def widen(self, client_id: str, scopes: list, kid: str) -> None:
        client = self.clients.get(client_id)
        client.scopes = list(scopes)
        self.log_client(client_id, "onboarded", keyId=kid, scopes=sorted(scopes))
        self.clients.save(client)

    def make_owner(self, client_id: str, now_ms: int) -> None:
        host = tss.Principal(self.owner, "human")
        self.service.process_event({"type": "RepresentativeChanged", "idempotency_key": str(uuid.uuid4()), "actor_type": "human",
                                    "actor": self.owner, "acted_for": self.owner, "subject": client_id,
                                    "evidence": {"role": "owner", "change": "added"}}, principal=host)
        self.reps.add(client_id, self.owner, "owner", now_ms)


def _show_picture(uri: str):
    """Draw the QR code, open it, and return the function that deletes it. It holds the phone's key, so it is kept only while
    it is needed. None if there is no library to draw it or nothing to open it with: the key can be typed instead."""
    try:
        import segno
        handle, path = tempfile.mkstemp(suffix=".png", prefix="trustedsender-")
        os.close(handle)
    except (ImportError, OSError):
        return None

    def delete():
        try:
            os.remove(path)
        except FileNotFoundError:
            pass
        except OSError:
            print(f"Delete this picture yourself, it holds your phone's key: {path}")
    try:
        segno.make(uri, micro=False).save(path, scale=10)
        if sys.platform == "win32":  # pragma: no cover
            os.startfile(path)
        elif not webbrowser.open("file://" + path):
            raise OSError("nothing to open it with")
    except Exception:
        delete()
        return None
    return delete


def _why_not(secret: bytes, code: str, now_s: float, used: int) -> str:
    """What is wrong with a code that is not accepted, worked out here so that it costs none of the sign-in's tries."""
    if len(code) != totp.DIGITS or not code.isdigit():
        return "Type the 6 digits the app shows."
    step = totp.step_at(now_s)
    if used >= 0 and code == totp.hotp(secret, used):
        return "That is the code you already used. Wait until the app shows a different one."
    for away in range(totp.WINDOW + 1, 21):
        for other in (step - away, step + away):
            if code == totp.hotp(secret, other):
                return (f"The app has the right key, but the phone's clock and this computer's are about {away * totp.STEP_SECONDS} seconds "
                        "apart. Set both to automatic time, then type the code the app shows.")
    return ("That code is not from this entry. In the app, delete any older TrustedSender entry, add this one again, and type the code "
            "of the new entry.")


def _ask_code(prompt, secret, used, now_ms, attempt, ask):
    """Ask until the code is right. Returns (what attempt returned, the time step the code was for)."""
    for _ in range(MAX_REFUSALS):
        while True:
            code, now_s = "".join(ask(prompt).split()), now_ms() / 1000
            step = totp.verify(secret, code, now_s, used)
            if step is not None:
                break
            print(_why_not(secret, code, now_s, used))
        try:
            return attempt(code), step
        except OnboardingError as e:            # it ran out between the check here and the one that counts
            if e.code != "mfa_failed":
                raise
            print("That code has just run out. Type the next one.")
    raise SystemExit("The codes keep running out. Start again.")


def create_host_sign_in(inst: Installation, key_file: str, *, ask=input, ask_secret=getpass.getpass, now_ms=None, show=_show_picture) -> None:
    path = os.path.realpath(key_file)
    if (os.path.normcase(path) + os.sep).startswith(os.path.normcase(REPO) + os.sep):
        raise SystemExit("Choose a file outside the repository.")
    if os.path.exists(path):
        raise SystemExit("That file already exists. It may be a sign-in that works: choose another name.")
    if not inst.ready:
        raise SystemExit("The stack still needs its second deploy: run api_parameters.py and deploy again.")
    if abs(inst.clock_off_s) > MAX_CLOCK_OFF_S:
        raise SystemExit(f"This computer's clock is {abs(inst.clock_off_s):.0f} seconds {'ahead' if inst.clock_off_s > 0 else 'behind'}. "
                         "Set it to automatic time first (on Windows: Settings, Time & language, Date & time, Sync now).")
    print("Step 1 of 3: a passphrase for this sign-in. Nothing shows while you type.")
    passphrase = ask_secret(f"  At least {MIN_PASSPHRASE} characters: ")
    if len(passphrase) < MIN_PASSPHRASE or ask_secret("  The same again: ") != passphrase:
        raise SystemExit("Too short, or the two are not the same. Nothing was created.")
    now = now_ms or (lambda: int(time.time() * 1000))
    on = inst.onboarding(clock_ms=now)
    started = on.start(acted_for=inst.owner, actor_type="human", account_label="Host")
    client_id, typed = started["client_id"], started["totp_secret"]
    secret = base64.b32decode(typed + "=" * (-len(typed) % 8))
    delete = show(started["otpauth_uri"])
    try:
        print("\nStep 2 of 3: add this sign-in to the authenticator app on your phone.")
        if delete:
            print("  A picture has opened. In the app, add an account and scan it (Microsoft Authenticator: Other account).\n"
                  "  If you cannot scan it, choose to type a key instead:")
        else:
            print("  In the app, add an account and choose to type a key (Microsoft Authenticator: Other account):")
        print(f"    name:       TrustedSender Host\n    phone key:  {' '.join(typed[i:i + 4] for i in range(0, len(typed), 4))}\n"
              "    type:       time-based\n  The picture and the phone key are secret: do not share them or paste them anywhere else.\n")
        _, used = _ask_code("  The 6 digits the app shows now: ", secret, -1, now, lambda code: on.confirm_mfa(client_id, code), ask)
    finally:
        if delete:
            delete()
    print("  Right. The picture is deleted." if delete else "  Right.")
    print("\nStep 3 of 3: one more code. Wait until the app shows a different one, up to 30 seconds.")
    key, jwk = api_client.new_key()
    kid = _ask_code("  The next 6 digits: ", secret, used, now, lambda code: on.register_key(client_id, jwk, code), ask)[0]["kid"]
    with open(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w", encoding="utf-8") as f:   # before any power is given
        json.dump({"api": inst.api, "client_id": client_id, "key": api_client.lock(key, passphrase)}, f)
    inst.widen(client_id, SCOPES, kid)
    inst.make_owner(client_id, now())
    print(f"\nDone. Your sign-in is in {path}. Without the passphrase it is of no use, and nobody can recover either.\n"
          "Clear this window now (cls): the phone key is still on it.")


def add_arguments(ap) -> None:
    ap.add_argument("--stack", required=True)
    ap.add_argument("--key-stack", required=True, help="the stack whose output CaptureKeyArn is the KMS key that protects the phone's key")
    ap.add_argument("--key-file", default=os.path.join(os.path.expanduser("~"), "trustedsender-host.json"),
                    help="where the sign-in is kept, outside the repository (default: %(default)s)")
    ap.add_argument("--region", default="us-east-1")


def main(argv=None) -> int:  # pragma: no cover - needs AWS
    import boto3
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    add_arguments(ap)
    args = ap.parse_args(argv)
    create_host_sign_in(Installation(boto3.Session(region_name=args.region), args.stack, args.key_stack), args.key_file)
    return 0


if __name__ == "__main__":
    sys.exit(main())
