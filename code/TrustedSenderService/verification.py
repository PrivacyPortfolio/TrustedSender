"""verification: prove the contact receives mail at the address before the registration is accepted.

request(tsid)   sends a single-use link that expires. Only a hash of its token is stored.
confirm(token)  accepts the registration. Call it only when a person or agent presses a button (an HTTP POST):
                mail scanners open links, and opening one must not confirm anything.

Nothing is sent from here. Pass in send(message): {"to","message_id","subject","html","text","template"}. It returns the Message-ID the
recipient will see, or None if it cannot know. The words are the
versioned template registration-confirm-request.html; host is what it says about the Host.
The token travels after '#', so it is not sent to the web server or written to its access log.
"""
import hashlib
import os
import secrets
import sys
from datetime import datetime, timedelta, timezone

import idmint
import registry as rg
import sign_in_tickets
import stops
import trusted_sender_service as tss

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "TransFormeR"))
import template_render  # noqa: E402

TEMPLATE = "template-registration-confirm-request@1.0.0.manifest.json"
MADE_UP_HOST = {"CP_org_name": "Example Host", "CP_domain": "host.example", "CP_contact_email": "trustedsender@host.example"}

LIFETIME = timedelta(hours=48)
RESEND_AFTER = timedelta(hours=1)  # per address, so the form cannot be used to flood someone
PLACEHOLDER_URL = "https://example.invalid/verify"  # the page does not exist yet


def _hash(token):
    return hashlib.sha256(token.encode()).hexdigest()


def _text(moment):
    return moment.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


class Verification:
    def __init__(self, intake, send, url=PLACEHOLDER_URL, clock=lambda: datetime.now(timezone.utc), host=None,
                 manifests=os.path.join(HERE, "..", "data-dictionary", "manifests")):
        self.intake, self.send, self.url, self.clock = intake, send, url, clock
        self.items = intake.registry.items
        self.host, self.manifests = host or MADE_UP_HOST, manifests

    def _message(self, token):
        manifest, template = template_render.load(os.path.join(self.manifests, TEMPLATE))
        message_id = idmint.mint_event_id()[0]
        # no submitted text in the message: anyone can type anything into the form, and the template has no place for it
        return {"message_id": message_id, **template_render.message(manifest, template, host=self.host, system={
            "R_resource_url": f"{self.url}#token={token}", "M_message_uuid": message_id, "M_message_type": manifest["message_type"]})}

    def _address(self, tsid):
        import json
        return json.loads(self.intake.registry.submission_of(tsid)["payload"])["contactEmail"]

    def request(self, tsid):
        """True if a message was handed to send()."""
        status, address, now = self.intake.registry.status(tsid), self._address(tsid), self.clock()
        # somebody who is registered and whose mail was stopped asks for it again in the same way
        if status != "pending" and not (status == "accepted" and self.intake.stops.stopped(address)):
            return False
        pk = f"IDN#{self.intake.registry.find(address)}"
        last = self.items.get(pk, "VSENT")
        if last and _text(now - RESEND_AFTER) < last["at"]:
            return False
        token = secrets.token_urlsafe(32)
        message = self._message(token)                      # before anything is stored: a template that cannot be filled in changes nothing
        self.items.put((f"VERIFY#{_hash(token)}", "-",
                        {"trusted_sender_id": tsid, "expires_at": _text(now + LIFETIME)}), new=True)
        try:
            rfc_message_id = self.send({"to": rg.normalize_email(address), **message})
        except stops.Withheld:                             # a closed address. The page says the same as ever, and the limit on trying again counts
            self.items.put((pk, "VSENT", {"at": _text(now)}))
            return False
        self.items.put((pk, "VSENT", {"at": _text(now)}))
        self.intake._log("VerificationSent", tsid, _hash(token), {"rfcMessageId": rfc_message_id} if rfc_message_id else {})
        return True

    def confirm(self, token, artifact_id=None):
        """The trusted-sender-id, or False, so a caller learns nothing about why a token was refused. artifact_id: the page the button was on.
        What is logged first is just that: a form was submitted. What follows from it is logged after."""
        key = _hash(str(token))
        row = self.items.get(f"VERIFY#{key}", "-")
        if not row or self.items.get(f"VERIFY#{key}", "USED") or _text(self.clock()) >= row["expires_at"]:
            return False
        tsid = row["trusted_sender_id"]
        if self.intake.registry.status(tsid) not in ("pending", "accepted"):
            return False
        page = tss.artifact_evidence(artifact_id)
        self.intake._log("FormSubmitted", tsid, f"confirm:{key}:{page.get('artifactId', '')}", page)
        self.intake._log("VerificationConfirmed", tsid, key, {})
        self.intake.accept(tsid)
        try:  # marked last, so a failure above can be retried with the same link
            self.items.put((f"VERIFY#{key}", "USED", {"at": _text(self.clock())}), new=True)
        except rg.Exists:
            return False
        # the limit on sending protects a mailbox from strangers; its owner has just answered, and may register again within the hour
        self.items.put((f"IDN#{self.intake.registry.find(self._address(tsid))}", "VSENT", {"at": ""}))
        return tsid

    def ticket(self, tsid):
        """For whoever has just confirmed: it lets them set up a sign-in (sign_in.py)."""
        return sign_in_tickets.Tickets(self.items, lambda: self.clock().timestamp()).make(tsid)
