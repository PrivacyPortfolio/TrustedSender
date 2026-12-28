"""Creates the Host's own sign-in for the API: a person, with the owner role. Run by whoever runs the installation, with their AWS login.

    python sign_ins.py --stack ts-api --seal-key <a symmetric KMS key's ARN> --key-file <a new file outside the repository>

It asks for a passphrase and for two codes from an authenticator app. The Host's sign-in is the only one that can approve what
agents ask for, so it belongs to a person: no agent may have the file or the passphrase.

No API route gives a role or widens a scope, on purpose. This does it directly in the tables and logs it: RepresentativeChanged
under the Host's own authority, ClientChanged by the system."""
import argparse
import getpass
import json
import os
import sys
import time
import uuid

import api_client
import trusted_sender_service as tss
from onboarding import Onboarding, OnboardingError

SCOPES = ["preferences:read", "preferences:write"]
MIN_PASSPHRASE = 12
REPO = os.path.realpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))


class Installation:
    """The deployed stack, as the operator sees it."""

    def __init__(self, session, stack: str, seal_key: str, dictionary: dict | None = None):
        from dynamodb_store import DynamoDBStore
        from oauth_clients import DynamoClientStore
        from onboarding import KmsSealer
        from representation_store import DynamoRepresentations
        found = session.client("cloudformation").describe_stacks(StackName=stack)["Stacks"][0]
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
        self.sealer = KmsSealer(session.client("kms"), seal_key)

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


def _ask_code(step, attempt, ask):
    """Up to four tries: one fewer than what locks the sign-in."""
    for _ in range(4):
        try:
            return attempt(ask(step).strip().replace(" ", ""))
        except OnboardingError as e:
            if e.code != "mfa_failed":
                raise
            print("That code was not accepted. Wait for the next one and try again.")
    raise SystemExit("Too many wrong codes. Remove the entry from the app and start again.")


def create_host_sign_in(inst: Installation, key_file: str, *, ask=input, ask_secret=getpass.getpass, now_ms=None) -> None:
    path = os.path.realpath(key_file)
    if (os.path.normcase(path) + os.sep).startswith(os.path.normcase(REPO) + os.sep):
        raise SystemExit("Choose a file outside the repository.")
    if os.path.exists(path):
        raise SystemExit("That file already exists. It may be a sign-in that works: choose another name.")
    if not inst.ready:
        raise SystemExit("The stack still needs its second deploy: run api_parameters.py and deploy again.")
    passphrase = ask_secret(f"Choose a passphrase for this sign-in (at least {MIN_PASSPHRASE} characters): ")
    if len(passphrase) < MIN_PASSPHRASE or ask_secret("Again: ") != passphrase:
        raise SystemExit("Too short, or the two are not the same. Nothing was created.")
    now = now_ms or (lambda: int(time.time() * 1000))
    on = inst.onboarding(clock_ms=now)
    started = on.start(acted_for=inst.owner, actor_type="human", account_label="Host")
    client_id = started["client_id"]
    print("\nIn your authenticator app, add an account by hand:\n  name:  TrustedSender Host\n  key:   "
          f"{started['totp_secret']}\n  type:  time-based\nDo not share this key or paste it anywhere else.\n")
    _ask_code("The code it shows now: ", lambda code: on.confirm_mfa(client_id, code), ask)
    key, jwk = api_client.new_key()
    kid = _ask_code("Wait for the code to change, then the new one: ", lambda code: on.register_key(client_id, jwk, code), ask)["kid"]
    with open(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w", encoding="utf-8") as f:   # before any power is given
        json.dump({"api": inst.api, "client_id": client_id, "key": api_client.lock(key, passphrase)}, f)
    inst.widen(client_id, SCOPES, kid)
    inst.make_owner(client_id, now())
    print(f"\nDone. Your sign-in is in {path}. Without the passphrase it is of no use, and nobody can recover either.")


def main(argv=None) -> int:  # pragma: no cover - needs AWS
    import boto3
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--stack", required=True)
    ap.add_argument("--seal-key", required=True)
    ap.add_argument("--key-file", required=True)
    ap.add_argument("--region", default="us-east-1")
    args = ap.parse_args(argv)
    create_host_sign_in(Installation(boto3.Session(region_name=args.region), args.stack, args.seal_key), args.key_file)
    return 0


if __name__ == "__main__":
    sys.exit(main())
