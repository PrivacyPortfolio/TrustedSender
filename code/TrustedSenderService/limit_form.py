"""limit_form: the public page where anybody limits what their sensitive information is used for. No account, no registration, no proof.

  submit(payload)      choice "limit": in force at once, for the one address that was entered, whoever entered it. Nobody has to answer.
                       choice "withdraw": sends a link that works once to that address, if there is a limit to take back.
  confirm(token)       takes the limit back when the button behind that link is pressed.

Giving a limit asks for nothing, because the worst that a stranger can do with somebody's address is close their messages to the
owner's agents. Taking it back opens them, so that needs the mailbox. The answer never shows whether an address is known.

It is a LimitProcessing request like one made through the API: it is in the owner's list, and it is logged. It belongs to the address, not to
a registration: registering, or leaving, does not end it. What it does is in limits.py and message_reader.py."""
import os
import secrets
import sys
from datetime import datetime, timedelta, timezone

import idmint
import registry as rg
import stops
import trusted_sender_service as tss
from unsubscribe import Rejected, _known, _text

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "TransFormeR"))
import template_render  # noqa: E402
import unsubscribe_token as ut  # noqa: E402

FORM = "limit-sensitive-information"
TEMPLATE = "template-limit-withdraw-request@1.0.0.manifest.json"
KEYS = {"formType", "choice", "email", "website"}
LIFETIME = timedelta(hours=1)
RESEND_AFTER = timedelta(minutes=10)      # per address, so that the page cannot be used to flood somebody


class LimitForm:
    def __init__(self, registry, service, desk, system_entity: str, send, *, confirm_url="https://example.invalid/limit-confirm", host=None,
                 clock=lambda: datetime.now(timezone.utc), manifests=os.path.join(HERE, "..", "data-dictionary", "manifests")):
        """desk: a request_desk.RequestDesk with limits. send(message): as for verification.py."""
        self._registry, self._items, self._svc, self._desk, self._system = registry, registry.items, service, desk, system_entity
        self._send, self._url, self._host, self._clock, self._manifests = send, confirm_url, host, clock, manifests

    def _submitted(self, key, page, identifier):
        return self._svc.process_event({"type": "FormSubmitted", "idempotency_key": key, "actor_type": "system", "actor": self._system,
                                        "acted_for": self._system, "identifier": identifier, "evidence": page},
                                       principal=tss.Principal(self._system, "system"))["event_id"]

    def submit(self, payload: dict) -> None:
        if payload.get("website"):                                    # a hidden field that only a robot fills in
            return
        page = tss.artifact_evidence(payload.get("artifactId"))       # a missing or odd page id is no reason to refuse this
        _known({k: v for k, v in payload.items() if k != "artifactId"}, KEYS)
        if payload.get("formType") != FORM or payload.get("choice") not in ("limit", "withdraw"):
            raise Rejected("not this form, or no choice")
        try:
            address = rg.normalize_email(payload.get("email", ""))
        except ValueError:
            raise Rejected("email is not an email address") from None
        if payload["choice"] == "withdraw":
            return self._send_link(address, page)
        identifier = self._registry.resolve_or_create(address)
        key = f"limit-form:{identifier}:{self._desk.limits.times_lifted(identifier)}:{page.get('artifactId', '')}"     # once for each limit
        self._desk.limit_address(identifier, self._submitted(key, page, identifier))

    def _send_link(self, address, page):
        identifier, now = self._registry.find(address), self._clock()
        if not identifier or not self._desk.limits.sensitive(identifier):
            return
        last = self._items.get(f"IDN#{identifier}", "LSENT")
        if last and _text(now - RESEND_AFTER) < last["at"]:
            return
        token, message_id = secrets.token_urlsafe(32), idmint.mint_event_id()[0]
        manifest, template = template_render.load(os.path.join(self._manifests, TEMPLATE))
        message = template_render.message(manifest, template, host=self._host, system={
            "R_resource_url": f"{self._url}#token={token}", "M_message_uuid": message_id, "M_message_type": manifest["message_type"]})
        self._items.put((f"LIMITLINK#{ut.token_hash(token)}", "-", {"identifier_id": identifier, "expires_at": _text(now + LIFETIME)}), new=True)
        try:
            self._send({"to": address, "message_id": message_id, **message})
        except stops.Withheld:                                        # the page says the same as ever
            return
        self._items.put((f"IDN#{identifier}", "LSENT", {"at": _text(now)}))
        self._submitted(f"limit-link:{ut.token_hash(token)}", page, identifier)

    def confirm(self, token: str, artifact_id: str | None = None) -> bool:
        """True or False only. Call it for a pressed button, never for an opened link: mail scanners open links."""
        key = f"LIMITLINK#{ut.token_hash(str(token))}"
        row = self._items.get(key, "-")
        if not row or self._items.get(key, "USED") or _text(self._clock()) >= row["expires_at"]:
            return False
        page = tss.artifact_evidence(artifact_id)
        self._submitted(f"limit-confirm:{key}:{page.get('artifactId', '')}", page, row["identifier_id"])
        self._desk.withdraw_address(row["identifier_id"])
        try:                                                          # last, so that a failure above can be tried again with the same link
            self._items.put((key, "USED", {"at": _text(self._clock())}), new=True)
        except rg.Exists:
            pass                                                      # the same button, pressed twice at once
        self._items.put((f"IDN#{row['identifier_id']}", "LSENT", {"at": ""}))      # its owner has just answered
        return True
