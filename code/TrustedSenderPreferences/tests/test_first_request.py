"""The first end-to-end test and the tools before it, against a stand-in for the deployed stack: AWS is mocked with moto, and a
small web server does what API Gateway does (authorizer first, then the API; the token endpoint on its own)."""
import base64
import contextlib
import io
import json
import os
import re
import sys
import tempfile
import threading
import time
import unittest
from email.utils import formatdate
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock

import support as s

try:
    import boto3
    from moto import mock_aws
except ImportError:  # pragma: no cover
    boto3 = None

if boto3:
    import api_client
    import app
    import authorizer
    import dynamodb_store
    import first_request
    import idmint
    import oauth_clients
    import oauth_tokens
    import registry
    import sign_ins
    import totp
    sys.path.insert(0, os.path.join(sign_ins.REPO, "config", "implementation_guides", "aws", "sam"))
    import api_parameters

try:
    import segno
except ImportError:  # pragma: no cover
    segno = None

PASSPHRASE = "a long made-up passphrase"


class FakeCloudFormation:
    class exceptions:
        class ClientError(Exception):
            pass

    def __init__(self):
        self.stacks, self.ahead = {}, 0

    def describe_stacks(self, StackName):
        if StackName not in self.stacks:
            raise self.exceptions.ClientError(f"Stack with id {StackName} does not exist")
        params, outputs = self.stacks[StackName]
        date = formatdate(time.time() - self.ahead, usegmt=True)
        return {"ResponseMetadata": {"HTTPHeaders": {"date": date}}, "Stacks": [{"StackStatus": "CREATE_COMPLETE", "Parameters": [{"ParameterKey": k, "ParameterValue": v} for k, v in params.items()],
                            "Outputs": [{"OutputKey": k, "OutputValue": v} for k, v in outputs.items()]}]}


class Session:
    def __init__(self):
        self.cfn = FakeCloudFormation()

    def client(self, name):
        return self.cfn if name == "cloudformation" else boto3.client(name, region_name="us-east-1")


class Gateway(BaseHTTPRequestHandler):
    stack = None

    def _do(self):
        path, _, query = self.path.partition("?")
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
        event = {"version": "2.0", "rawPath": path, "rawQueryString": query, "headers": {k.lower(): v for k, v in self.headers.items()},
                 "queryStringParameters": dict(p.split("=", 1) for p in query.split("&") if p), "body": body or None, "isBase64Encoded": False,
                 "requestContext": {"requestId": "r", "http": {"method": self.command, "path": path}}}
        if path == "/oauth/token":
            out = oauth_tokens.token_handler(event, service=self.stack.tokens)
        else:
            allowed = authorizer.handler(event, deps=self.stack.auth) if "authorization" in event["headers"] else {"isAuthorized": False}
            if allowed["isAuthorized"]:
                event["requestContext"]["authorizer"] = {"lambda": allowed["context"]}
                out = app.handler(event, router=self.stack.router)
            else:
                out = {"statusCode": 403 if "authorization" in event["headers"] else 401, "headers": {}, "body": "{}"}
        data = out["body"].encode()
        self.send_response(out["statusCode"])
        for k, v in {**out["headers"], "Content-Length": str(len(data))}.items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    do_GET = do_POST = do_PUT = _do

    def log_message(self, *a):
        pass


class Stack:
    """What template.yaml makes, after the second deploy."""

    def __init__(self, session):
        self.session, ddb, self.kms = session, session.client("dynamodb"), session.client("kms")
        dynamodb_store.create_table(ddb, "events")
        oauth_clients.create_table(ddb, "state")
        registry.DynamoItems.create_table(ddb, "requests")
        self.ddb = ddb
        self.signing = self.kms.create_key(KeyUsage="SIGN_VERIFY", KeySpec="ECC_NIST_P256")["KeyMetadata"]["KeyId"]
        self.seal = self.kms.create_key()["KeyMetadata"]["Arn"]
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), type("G", (Gateway,), {"stack": self}))
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        self.system = idmint.mint_entity_id()
        cfn = session.cfn.stacks
        cfn["ev"] = ({}, {"EventsTableName": "events"})
        cfn["cap"] = ({}, {"CaptureKeyArn": self.seal})
        cfn["arch"] = ({"SystemEntityId": self.system}, {})

    def deploy(self, params):
        self.session.cfn.stacks["api"] = (params, {"ApiEndpoint": self.url, "StateTableName": "state", "TokenSigningKeyId": self.signing})
        where = {"issuer": params["TokenIssuer"], "audience": params["TokenAudience"]}
        clients = oauth_clients.DynamoClientStore(self.ddb, "state")
        self.tokens = oauth_tokens.TokenService(clients, oauth_tokens.KmsSigner(self.kms, self.signing), token_url=params["TokenUrl"], **where)
        self.auth = {"clients": clients, "jwks": json.loads(params["TokenPublicJwks"]), **where}
        self.router = app.build_router(app.build_deps(ddb=self.ddb, s3=None, events_table=params["EventsTableName"], state_table="state",
                                                      bucket="b", dictionary=s.DICTIONARY, requests_table="requests",
                                                      owner=params["OwnerEntityId"], system=params["SystemEntityId"], log=lambda line: None))


class Phone:
    """An authenticator app: reads the key off the screen, and gives a new code each time it is asked."""

    def __init__(self, screen, now_s):
        self.screen, self.start, self.n, self.wrong = screen, now_s, 0, []

    def now_ms(self):
        return (self.start + 30 * self.n) * 1000

    def __call__(self, prompt):
        if self.wrong:
            return self.wrong.pop(0)
        key = re.search(r"phone key:\s+([A-Z2-7 ]+)\n", self.screen.getvalue()).group(1).replace(" ", "")
        self.n += 1
        return totp.hotp(base64.b32decode(key + "=" * (-len(key) % 8)), (self.start + 30 * self.n) // 30)


@unittest.skipIf(boto3 is None, "needs boto3 and moto")
class World(unittest.TestCase):
    def setUp(self):
        env = mock.patch.dict(os.environ, {"AWS_ACCESS_KEY_ID": "x", "AWS_SECRET_ACCESS_KEY": "x", "NO_PROXY": "127.0.0.1", "no_proxy": "127.0.0.1"})
        env.start()
        self.addCleanup(env.stop)
        aws = mock_aws()
        aws.start()
        self.addCleanup(aws.stop)
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.session = Session()
        self.stack = Stack(self.session)
        self.addCleanup(self.stack.server.server_close)
        self.addCleanup(self.stack.server.shutdown)
        self.out = os.path.join(self.dir.name, "build", "p.json")
        self.screen = io.StringIO()

    def parameters(self, *more):
        with contextlib.redirect_stdout(self.screen):
            api_parameters.main(["--stack", "api", "--events-stack", "ev", "--archive-stack", "arch", "--out", self.out, *more], session=self.session)
        with open(self.out, encoding="utf-8") as f:
            return dict(line.split("=", 1) for line in json.load(f))

    def deploy_twice(self):
        self.stack.deploy(self.parameters())
        self.stack.deploy(self.parameters())
        self.inst = sign_ins.Installation(self.session, "api", "cap", s.DICTIONARY)

    def host_file(self, name="host.json", phrases=(PASSPHRASE, PASSPHRASE), wrong=(), show=lambda uri: None):
        path, phrases = os.path.join(self.dir.name, name), iter(phrases)
        self.phone = Phone(self.screen, int(time.time()) - 600)
        self.phone.wrong = list(wrong)
        with contextlib.redirect_stdout(self.screen):
            sign_ins.create_host_sign_in(self.inst, path, ask=self.phone, ask_secret=lambda _: next(phrases), now_ms=self.phone.now_ms, show=show)
        return path

    def host(self):
        return api_client.ApiClient.from_file(self.host_file(), PASSPHRASE)

    def run_it(self, host):
        with contextlib.redirect_stdout(self.screen):
            first_request.run(self.inst, host)

    def events(self, kind):
        found = [self.inst.events.get(i["pk"]["S"][6:]) for i in self.stack.ddb.scan(TableName="events")["Items"] if i["pk"]["S"].startswith("EVENT#")]
        return [e for e in found if e["type"] == kind]

    def clients(self):
        rows = self.stack.ddb.scan(TableName="state")["Items"]
        return {i["pk"]["S"][7:]: json.loads(i["doc"]["S"]) for i in rows if i["pk"]["S"].startswith("client#")}


class Parameters(World):
    def test_the_first_run_has_everything_but_addresses(self):
        p = self.parameters()
        self.assertEqual((p["EventsTableName"], p["SystemEntityId"], p["TokenPublicJwks"]), ("events", self.stack.system, "[]"))
        self.assertTrue(p["OwnerEntityId"].startswith("ent_"))
        self.assertIn(".invalid/", p["TokenUrl"])

    def test_the_hosts_id_never_changes(self):
        first = self.parameters()["OwnerEntityId"]
        self.assertEqual(self.parameters()["OwnerEntityId"], first)            # a first deploy that failed is tried again
        self.stack.deploy(self.parameters())
        os.remove(self.out)                                                    # the file is lost: the stack remembers
        self.assertEqual(self.parameters()["OwnerEntityId"], first)

    def test_the_second_run_has_the_real_address_and_key_and_no_secret(self):
        self.stack.deploy({**self.parameters(), "ApiRateLimit": "7"})
        p = self.parameters()
        self.assertEqual((p["TokenIssuer"], p["TokenUrl"], p["ApiRateLimit"]), (self.stack.url, self.stack.url + "/oauth/token", "7"))
        [key] = json.loads(p["TokenPublicJwks"])
        self.assertNotIn("d", key)
        self.stack.deploy(p)
        self.assertEqual(self.parameters(), p)
        self.assertIn("Nothing to change", self.screen.getvalue())

    def test_the_sites_are_given_once_and_kept(self):
        self.assertNotIn("SiteOrigin", self.parameters())
        sites = ["https://www.host.example", "https://app.host.example"]
        first = self.parameters("--site", *sites)
        self.assertEqual([first["SiteOrigin"], first["OtherSiteOrigin"]], sites)
        self.assertEqual(self.parameters(), first)                             # not said again, before the first deploy
        self.stack.deploy(first)
        self.stack.deploy(self.parameters())
        self.assertEqual(self.parameters()["SiteOrigin"], sites[0])
        changed = self.parameters("--site", sites[1])
        self.assertEqual(changed["SiteOrigin"], sites[1])
        self.assertIn("Deploy once more", self.screen.getvalue().splitlines()[-1])
        for wrong in (["http://www.host.example"], ["https://www.host.example/page"], [*sites, sites[0]]):
            with self.assertRaisesRegex(SystemExit, "--site is the https address"):
                self.parameters("--site", *wrong)

    def test_the_passkeys_belong_to_what_was_said_and_it_is_kept(self):
        site = ["--site", "https://app.host.example"]
        self.assertNotIn("PasskeyDomain", self.parameters(*site))
        self.assertIn("Passkeys belong to app.host.example.", self.screen.getvalue())
        self.assertEqual(self.parameters("--passkey-domain", "host.example")["PasskeyDomain"], "host.example")
        self.stack.deploy(self.parameters())
        self.assertEqual(self.parameters()["PasskeyDomain"], "host.example", "before and after the first deploy")
        self.stack.deploy(self.parameters())
        said = len(self.screen.getvalue())
        self.parameters()
        self.assertNotIn("CAREFUL", self.screen.getvalue()[said:])
        self.parameters("--passkey-domain", "app.host.example")
        self.assertIn("CAREFUL: they belonged to host.example.", self.screen.getvalue()[said:])

    def test_a_domain_that_would_let_nobody_in_is_refused_and_nothing_is_written(self):
        kept = self.parameters("--site", "https://app.host.example")
        for domain, words in (("other.example", "is not other.example or below it"), ("st.example", "is not st.example or below it"),
                              ("https://host.example", "without https://"), ("example", "without https://")):
            with self.assertRaisesRegex(SystemExit, words):
                self.parameters("--passkey-domain", domain)
        with self.assertRaisesRegex(SystemExit, "other.example is not"):
            self.parameters("--passkey-domain", "host.example", "--site", "https://app.host.example", "https://www.other.example")
        self.assertEqual(self.parameters(), kept)

    def test_it_says_what_the_sign_in_does(self):
        import sign_in
        for params in ({"SiteOrigin": "https://www.host.example"}, {"SiteOrigin": "https://app.host.example"}, {"SiteOrigin": "https://app.host.example", "PasskeyDomain": "host.example"}):
            made = sign_in.SignIns(None, mock.Mock(), None, None, "ent_1", [params["SiteOrigin"]], domain=params.get("PasskeyDomain"))
            self.assertEqual(api_parameters.passkeys_belong_to(params), made._site)
        self.assertIsNone(api_parameters.passkeys_belong_to({}))

    def test_a_missing_stack_is_named(self):
        for name in ("ev", "arch"):
            kept = self.session.cfn.stacks.pop(name)
            with self.assertRaisesRegex(SystemExit, f"stack {name} "):
                self.parameters()
            self.session.cfn.stacks[name] = kept


class HostSignIn(World):
    def setUp(self):
        super().setUp()
        self.deploy_twice()

    def test_it_is_a_person_with_the_owner_role_and_both_steps_are_logged(self):
        path = self.host_file()
        with open(path, encoding="utf-8") as f:
            doc = json.load(f)
        client = self.inst.clients.get(doc["client_id"])
        self.assertEqual((client.actor_type, client.acted_for, client.status, client.scopes), ("human", self.inst.owner, "active", sign_ins.SCOPES))
        self.assertIn("owner", self.inst.reps.roles(doc["client_id"], self.inst.owner, self.phone.now_ms()))
        [role], [change] = self.events("RepresentativeChanged"), self.events("ClientChanged")
        self.assertEqual((role["subject"], role["evidence"]["role"], role["actor_type"]), (doc["client_id"], "owner", "human"))
        self.assertEqual((change["subject"], change["evidence"]["scopes"], change["actor"]), (doc["client_id"], sign_ins.SCOPES, self.stack.system))

    def test_the_file_is_locked(self):
        path = self.host_file()
        with open(path, encoding="utf-8") as f:
            text = f.read()
        self.assertIn("ENCRYPTED PRIVATE KEY", text)
        self.assertNotIn(PASSPHRASE, text)
        self.assertNotIn(PASSPHRASE, self.screen.getvalue())
        with self.assertRaises(ValueError):
            api_client.ApiClient.from_file(path, "another passphrase")

    def test_nothing_is_created_when_it_should_not_be(self):
        for phrases in (("short", "short"), (PASSPHRASE, "a different passphrase")):
            with self.assertRaisesRegex(SystemExit, "Nothing was created"):
                self.host_file(phrases=phrases)
        inside = os.path.join(sign_ins.REPO, "host-key.json")
        self.addCleanup(lambda: os.path.exists(inside) and os.remove(inside))
        for bad in (inside, os.path.join(sign_ins.REPO, "code", "..", "host-key.json")):
            with self.assertRaisesRegex(SystemExit, "outside the repository"):
                sign_ins.create_host_sign_in(self.inst, bad, ask_secret=lambda _: PASSPHRASE)
        self.assertEqual(self.clients(), {})
        self.host_file()
        with self.assertRaisesRegex(SystemExit, "already exists"):
            self.host_file()
        self.assertEqual(len(self.clients()), 1)
        self.inst.ready = False
        with self.assertRaisesRegex(SystemExit, "second deploy"):
            self.host_file("other.json")

    def test_wrong_codes_cost_no_tries_and_say_what_to_do(self):
        with mock.patch.object(oauth_clients.DynamoClientStore, "save", autospec=True, side_effect=oauth_clients.DynamoClientStore.save) as save:
            self.host_file(wrong=["abc", "12345", *["000000"] * 6])
        self.assertEqual(save.call_count, 3)                                   # both codes and the scopes: no failure was counted
        self.assertEqual(self.screen.getvalue().count("Type the 6 digits"), 2)
        self.assertEqual(self.screen.getvalue().count("delete any older TrustedSender entry"), 6)

    def test_what_is_wrong_with_a_code_is_told_apart(self):
        secret, now = b"0123456789abcdefghij", 1_900_000_000
        step = totp.step_at(now)
        for code, used, words in ((totp.hotp(secret, step), step, "already used"), (totp.hotp(secret, step - 4), -1, "120 seconds"),
                                  (totp.hotp(secret, step + 3), step, "90 seconds"), (totp.hotp(b"another entry", step), -1, "not from this entry")):
            self.assertIn(words, sign_ins._why_not(secret, code, now, used))

    def test_the_same_code_twice_is_not_accepted(self):
        phone_calls, real = [], Phone.__call__

        def repeat(phone, prompt):
            phone_calls.append(phone_calls[0] if len(phone_calls) == 1 else real(phone, prompt))
            return phone_calls[-1]
        with mock.patch.object(Phone, "__call__", repeat):
            self.host_file()
        self.assertIn("already used", self.screen.getvalue())

    def test_a_code_that_runs_out_is_asked_for_again_but_not_for_ever(self):
        with mock.patch.object(sign_ins.Onboarding, "confirm_mfa", side_effect=sign_ins.OnboardingError("mfa_failed")) as tries, \
                self.assertRaisesRegex(SystemExit, "Start again"):
            self.host_file()
        self.assertLess(tries.call_count, 5)                                   # five would lock it
        self.assertEqual(self.events("RepresentativeChanged") + self.events("ClientChanged"), [])

    def test_a_clock_that_is_off_stops_it_before_anything_is_made(self):
        for ahead, word in ((45, "ahead"), (-45, "behind")):
            self.session.cfn.ahead = ahead
            self.inst = sign_ins.Installation(self.session, "api", "cap", s.DICTIONARY)
            with self.assertRaisesRegex(SystemExit, f"4[4-6] seconds {word}"):
                self.host_file()
        self.assertEqual(self.clients(), {})

    def test_the_picture_is_deleted_when_it_worked_and_when_it_did_not(self):
        shown, deleted = [], []

        def show(uri):
            shown.append(uri)
            return lambda: deleted.append(uri)
        self.host_file(show=show)
        with mock.patch.object(Phone, "__call__", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
            self.host_file("other.json", show=show)
        self.assertEqual((len(shown), deleted), (2, shown))
        self.assertTrue(shown[0].startswith("otpauth://totp/"))

    @unittest.skipIf(segno is None, "needs segno")
    def test_the_picture_is_a_real_file_only_until_it_is_deleted(self):
        opened = []

        def look(path):
            with open(path, "rb") as f:
                opened.append((path, f.read(8)))
            return True
        with mock.patch.object(sign_ins.sys, "platform", "linux"), \
                mock.patch.object(sign_ins.webbrowser, "open", side_effect=lambda url: look(url.removeprefix("file://"))):
            delete = sign_ins._show_picture("otpauth://totp/x?secret=ABCDEFGH")
            [(path, start)] = opened
            self.assertEqual(start, b"\x89PNG\r\n\x1a\n")
            self.assertTrue(os.path.exists(path))
            delete()
            self.assertFalse(os.path.exists(path))
        with mock.patch.object(sign_ins.sys, "platform", "linux"), \
                mock.patch.object(sign_ins.webbrowser, "open", side_effect=lambda url: opened.append((url.removeprefix("file://"), b""))):
            self.assertIsNone(sign_ins._show_picture("otpauth://totp/x?secret=ABCDEFGH"))      # nothing could open it
        self.assertFalse(os.path.exists(opened[-1][0]))

    def test_a_stack_without_the_key_is_named(self):
        with self.assertRaisesRegex(SystemExit, "stack ev has no CaptureKeyArn"):
            sign_ins.Installation(self.session, "api", "ev", s.DICTIONARY)

    def test_the_picture_library_stays_out_of_the_lambda(self):
        import package_lambda
        self.assertFalse([r for r in package_lambda.requirements() if r.startswith("segno")])

    def test_it_is_not_ready_after_one_deploy(self):
        self.session.cfn.stacks["api"][0]["TokenPublicJwks"] = "[]"
        self.assertFalse(sign_ins.Installation(self.session, "api", "cap", s.DICTIONARY).ready)


class FirstRequest(World):
    def setUp(self):
        super().setUp()
        self.deploy_twice()

    def test_one_request_and_one_response(self):
        self.run_it(self.host())
        self.assertIn("The first end-to-end test passed.", self.screen.getvalue())
        self.assertNotIn("FAIL", self.screen.getvalue())
        self.assertEqual(sorted(e["evidence"]["kind"] for e in self.events("RequestRecorded")), ["CorrectRecord", "LimitProcessing"])
        self.assertEqual(len(self.events("PreferencesChanged")), 1)
        self.assertEqual(sorted(e["evidence"]["change"] for e in self.events("ClientChanged")), ["onboarded", "onboarded", "removed"])
        self.assertEqual(sorted(c["status"] for c in self.clients().values()), ["active", "revoked"])

    def test_the_made_up_sender_is_revoked_even_when_it_fails(self):
        host = self.host()
        with mock.patch.object(host, "call", return_value=(500, {})), self.assertRaises(first_request.Failed):
            self.run_it(host)
        self.assertEqual(sorted(c["status"] for c in self.clients().values()), ["active", "revoked"])

    def test_the_made_up_sender_is_revoked_when_its_access_cannot_be_logged(self):
        host = self.host()
        with mock.patch.object(self.inst, "log_client", side_effect=[RuntimeError, None]), self.assertRaises(RuntimeError):
            self.run_it(host)
        self.assertEqual(sorted(c["status"] for c in self.clients().values()), ["active", "revoked"])

    def test_it_notices_when_a_step_is_missing(self):
        host = self.host()
        with mock.patch.object(self.inst, "events", mock.Mock(get=lambda _: None)), self.assertRaisesRegex(first_request.Failed, "event log"):
            self.run_it(host)
        self.stack.auth["jwks"] = []
        with self.assertRaises(first_request.Failed):
            self.run_it(host)

    def test_it_notices_what_does_not_work(self):
        host, desk = self.host(), self.stack.router._deps
        for part, words in (("preferences", "can be read"), ("limits", "asks for a limit|limit is in force"), ("activity", "what was logged")):
            kept = getattr(desk, part)
            setattr(desk, part, None)
            with self.assertRaisesRegex(first_request.Failed, words):
                self.run_it(host)
            setattr(desk, part, kept)

    def test_it_notices_what_says_yes_and_does_nothing(self):
        host, deps = self.host(), self.stack.router._deps
        with mock.patch.object(deps.preferences, "set", lambda *a, **k: {"value": "no"}), self.assertRaisesRegex(first_request.Failed, "it is kept"):
            self.run_it(host)
        with mock.patch.object(deps.limits, "read", lambda *a, **k: {}), self.assertRaisesRegex(first_request.Failed, "limit is in force"):
            self.run_it(host)

    def test_an_index_that_is_behind_is_waited_for_and_not_for_ever(self):
        host, real, calls = self.host(), self.stack.router._deps.activity.read, []

        def behind(*a, **k):
            calls.append(1)
            return real(*a, **k) if len(calls) > 2 else {"items": []}
        with mock.patch.object(first_request, "WAIT_S", 0):
            with mock.patch.object(self.stack.router._deps.activity, "read", behind):
                self.run_it(host)
            with mock.patch.object(self.stack.router._deps.activity, "read", lambda *a, **k: {"items": []}), self.assertRaisesRegex(first_request.Failed, "what was logged"):
                self.run_it(host)

    def test_a_wrong_key_gets_no_token(self):
        host = self.host()
        with self.assertRaises(PermissionError):
            api_client.ApiClient(self.inst.api, host._id, api_client.new_key()[0]).call("GET", "/trusted-sender/requests")


if __name__ == "__main__":
    unittest.main()
