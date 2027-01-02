"""The first end-to-end test: one request and one response, through the deployed API and into the real event log.

    python first_request.py --stack ts-api --key-stack ts-capture

A made-up TrustedSender asks the Host to correct a record; it waits on the Host; the Host accepts it and finishes it; the
TrustedSender reads the answer. Then every step is looked for in the event log. It also sets a preference, gives a limit and takes it back, and reads
its own activity. The TrustedSender is created for this and
revoked at the end, whatever happens. Its requests, its preference and the events stay, because the log is append-only."""
import argparse
import base64
import getpass
import os
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "TrustedSenderService"))
import api_client  # noqa: E402
import sign_ins  # noqa: E402
import totp  # noqa: E402


TRIES, WAIT_S = 10, 2            # for the index behind the activity list, which is a moment behind the log
PREFERENCE = "message-notices"


class Failed(Exception):
    pass


def _check(what, ok, detail=""):
    print(f"{'ok  ' if ok else 'FAIL'} {what}" + ("" if ok else f": {detail}"))
    if not ok:
        raise Failed(what)


class TestSender:
    """A TrustedSender that acts for itself. Nobody sees its authenticator codes, so the clock is moved on instead of waited for."""

    def __init__(self, inst):
        self._inst, self._ahead = inst, 0
        self._on = inst.onboarding(clock_ms=lambda: int(time.time() * 1000) + self._ahead)
        started = self._on.start(actor_type="human", account_label="first request")
        self.client_id, self._secret = started["client_id"], started["totp_secret"]
        self._on.confirm_mfa(self.client_id, self._code())
        self._key, jwk = api_client.new_key()
        kid = self._on.register_key(self.client_id, jwk, self._code())["kid"]
        try:
            inst.widen(self.client_id, sign_ins.SCOPES, kid)
        except Exception:
            self.revoke()
            raise

    def _code(self):
        self._ahead += totp.STEP_SECONDS * 1000
        secret = base64.b32decode(self._secret + "=" * (-len(self._secret) % 8))
        return totp.hotp(secret, int((time.time() + self._ahead / 1000) // totp.STEP_SECONDS))

    def api(self):
        return api_client.ApiClient(self._inst.api, self.client_id, self._key)

    def revoke(self):
        self._on.revoke_client(self.client_id, self._code())
        self._inst.log_client(self.client_id, "removed")


def _preference(theirs) -> None:
    status, before = theirs.call("GET", "/trusted-sender/preferences")
    _check("its preferences can be read", status == 200 and PREFERENCE in str(before), (status, before))
    status, answer = theirs.call("PUT", f"/trusted-sender/preferences/{PREFERENCE}", {"value": "no"})
    _check("it sets one", status == 200, (status, answer))
    status, after = theirs.call("GET", "/trusted-sender/preferences")
    _check("and it is kept", status == 200 and after != before, (status, after))


def _limit(theirs) -> None:
    status, made = theirs.call("POST", "/trusted-sender/action", {"action": "LimitProcessing", "parameters": {"channels": ["sms"]}})
    _check("it asks for a limit and it is in force at once", status == 200 and made.get("outcome") == "applied", (status, made))
    status, held = theirs.call("GET", "/trusted-sender/limits")
    _check("the limit is in force", status == 200 and made["requestId"] in str(held), (status, held))
    status, answer = theirs.call("POST", f"/trusted-sender/requests/{made['requestId']}/status", {"status": "withdrawn"})
    status_after, left = theirs.call("GET", "/trusted-sender/limits")
    _check("it takes the limit back", status == 200 and status_after == 200 and made["requestId"] not in str(left), (status, answer, left))


def _activity(theirs) -> None:
    for attempt in range(TRIES):
        status, seen = theirs.call("GET", "/trusted-sender/activity")
        if status != 200 or any(e.get("type") == "PreferencesChanged" for e in seen.get("items", [])):
            break
        time.sleep(WAIT_S)
    _check("it reads what was logged about it", status == 200 and any(e.get("type") == "PreferencesChanged" for e in seen.get("items", [])), (status, seen))


def run(inst, host) -> None:
    sender = None
    try:
        status, _ = api_client.ApiClient(inst.api, "x", api_client.new_key()[0])._send("GET", "/trusted-sender/requests")
        _check("nobody gets in without signing in", status == 401, status)
        sender = TestSender(inst)
        theirs = sender.api()
        status, made = theirs.call("POST", "/trusted-sender/action", {
            "action": "CorrectRecord", "parameters": {"record": "membership", "correction": "I never joined this chapter"}})
        _check("the TrustedSender asks", status == 202 and made.get("status") == "open", (status, made))
        path = f"/trusted-sender/requests/{made['requestId']}"
        status, waiting = host.call("GET", "/trusted-sender/requests?waiting_on=owner")
        _check("it is waiting on the Host", status == 200 and made["requestId"] in [i["requestId"] for i in waiting["items"]], (status, waiting))
        status, answer = theirs.call("POST", path + "/status", {"status": "accepted"})
        _check("the TrustedSender cannot accept its own request", status == 403, (status, answer))
        status, answer = host.call("POST", path + "/status", {"status": "accepted"})
        _check("the Host accepts it", status == 200 and answer.get("status") == "accepted", (status, answer))
        status, answer = host.call("POST", path + "/status", {"status": "done"})
        _check("the Host finishes it", status == 200 and answer.get("outcome") == "applied", (status, answer))
        status, seen = theirs.call("GET", path)
        _check("the TrustedSender reads the answer", status == 200 and [h["status"] for h in seen.get("history", [])] == ["accepted", "done"],
               (status, seen))
        logged = [inst.events.get(event_id) for event_id in seen["events"]]
        _check("every step is in the event log", [e and (e["type"], e["evidence"].get("toStatus")) for e in logged] == [
            ("RequestRecorded", None), ("RequestStatusChanged", "accepted"), ("RequestStatusChanged", "done")], "an event is missing")
        _check("the log does not hold the wording", "chapter" not in str(logged))
        _preference(theirs)
        _limit(theirs)
        _activity(theirs)
    finally:
        if sender:
            sender.revoke()
            print("     the made-up TrustedSender is revoked")
    try:
        sender.api().call("GET", "/trusted-sender/requests")
        _check("it can no longer sign in", False, "it still gets a token")
    except PermissionError:
        _check("it can no longer sign in", True)
    print("\nThe first end-to-end test passed.")


def main(argv=None) -> int:  # pragma: no cover - needs AWS
    import boto3
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sign_ins.add_arguments(ap)
    args = ap.parse_args(argv)
    if not os.path.exists(args.key_file):
        raise SystemExit(f"There is no sign-in at {args.key_file}: run sign_ins.py first, until it says Done.")
    try:
        host = api_client.ApiClient.from_file(args.key_file, getpass.getpass("Your passphrase: "))
    except ValueError:
        raise SystemExit("That passphrase does not open the file.")
    try:
        run(sign_ins.Installation(boto3.Session(region_name=args.region), args.stack, args.key_stack), host)
    except (Failed, PermissionError) as e:
        print(f"\nStopped: {e}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
