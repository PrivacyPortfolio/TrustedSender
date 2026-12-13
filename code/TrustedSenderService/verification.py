"""verification: prove the contact receives mail at the address before the registration is accepted.

request(tsid)   sends a single-use link that expires. Only a hash of its token is stored.
confirm(token)  accepts the registration. Call it only when a person or agent presses a button (an HTTP POST):
                mail scanners open links, and opening one must not confirm anything.

Nothing is sent from here. Pass in send(to, subject, body); stub_send collects messages instead.
The token travels after '#', so it is not sent to the web server or written to its access log.
"""
import hashlib
import secrets
from datetime import datetime, timedelta, timezone

import registry as rg

LIFETIME = timedelta(hours=48)
RESEND_AFTER = timedelta(hours=1)  # per address, so the form cannot be used to flood someone
PLACEHOLDER_URL = "https://example.invalid/verify"  # the page does not exist yet


def stub_send(outbox):
    return lambda to, subject, body: outbox.append({"to": to, "subject": subject, "body": body})


def _hash(token):
    return hashlib.sha256(token.encode()).hexdigest()


def _text(moment):
    return moment.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


class Verification:
    def __init__(self, intake, send, url=PLACEHOLDER_URL, clock=lambda: datetime.now(timezone.utc)):
        self.intake, self.send, self.url, self.clock = intake, send, url, clock
        self.items = intake.registry.items

    def _address(self, tsid):
        import json
        return json.loads(self.intake.registry.submission_of(tsid)["payload"])["contactEmail"]

    def request(self, tsid):
        """True if a message was handed to send()."""
        if self.intake.registry.status(tsid) != "pending":
            return False
        address, now = self._address(tsid), self.clock()
        pk = f"IDN#{self.intake.registry.find(address)}"
        last = self.items.get(pk, "VSENT")
        if last and _text(now - RESEND_AFTER) < last["at"]:
            return False
        token = secrets.token_urlsafe(32)
        self.items.put((f"VERIFY#{_hash(token)}", "-",
                        {"trusted_sender_id": tsid, "expires_at": _text(now + LIFETIME)}), new=True)
        # no submitted text in the message: anyone can type anything into the form
        self.send(rg.normalize_email(address), "Confirm your TrustedSender registration",
                  "Someone registered this email address with TrustedSender.\n\n"
                  f"If it was you, open this link within 48 hours and press Confirm:\n{self.url}#token={token}\n\n"
                  "If it was not you, do nothing. The registration will not be accepted.\n")
        self.items.put((pk, "VSENT", {"at": _text(now)}))
        self.intake._log("VerificationSent", tsid, _hash(token), {})
        return True

    def confirm(self, token):
        """True or False only, so a caller learns nothing about why a token was refused."""
        key = _hash(str(token))
        row = self.items.get(f"VERIFY#{key}", "-")
        if not row or self.items.get(f"VERIFY#{key}", "USED") or _text(self.clock()) >= row["expires_at"]:
            return False
        tsid = row["trusted_sender_id"]
        if self.intake.registry.status(tsid) not in ("pending", "accepted"):
            return False
        self.intake._log("VerificationConfirmed", tsid, key, {})
        self.intake.accept(tsid)
        try:  # marked last, so a failure above can be retried with the same link
            self.items.put((f"VERIFY#{key}", "USED", {"at": _text(self.clock())}), new=True)
        except rg.Exists:
            return False
        return True
