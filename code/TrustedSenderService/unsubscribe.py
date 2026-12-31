"""unsubscribe: the three ways to leave. Each is for somebody else, and none does another's work.

  one_click(token)          The link that a mail program follows for a person (RFC 8058). For mail that is not about the Program.
                            Stops the owner's mail to the one address the token was issued for.
  general(payload)          The page for everybody else. Stops the owner's mail to the address or phone number that was entered, at once:
                            a sender may not ask for more than that (16 CFR 316.5), so nothing has to be confirmed first.
  universal(payload)        For registered TrustedSenders only. Sends a link that works once to the contact address, and
  universal_confirm(token)  ends the registrations of that contact when the button behind it is pressed, and the owner's other mail to them.

A registered contact who uses one of the first two stays registered. The answer to general() and universal() never shows whether the
address is known. There is no way to undo any of them except to register again.

send() is the other half: it leaves out whoever asked to stop, and gives a message its one-click link."""
import hashlib
import json
import os
import re
import secrets
import sys
from dataclasses import replace
from datetime import datetime, timedelta, timezone

import idmint
import registry as rg
import sent_log
import stops
import trusted_sender_service as tss

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "TransFormeR"))
import template_render  # noqa: E402
import unsubscribe_token as ut  # noqa: E402

TEMPLATE = "template-universal-unsubscribe-request@1.0.0.manifest.json"
LIFETIME = timedelta(hours=1)
RESEND_AFTER = timedelta(minutes=10)      # per address, so that the page cannot be used to flood somebody
REASON = re.compile(r"[a-z0-9-]{1,60}")
GENERAL_KEYS = {"formType", "formVersion", "artifactId", "unsubscribeToken", "submitterEmail", "submitterPhone", "reasons", "submittedAt", "website"}
UNIVERSAL_KEYS = {"formType", "formVersion", "artifactId", "contactEmail", "website"}


class Rejected(ValueError):
    pass


class _Tokens:
    """The store that unsubscribe_token.py writes to, in the registry's table. Only hashes get here."""

    def __init__(self, items):
        self._items = items

    def __setitem__(self, hashed, record):
        self._items.put((f"UNSUB#{hashed}", "-", record), new=True)

    def get(self, hashed):
        return self._items.get(f"UNSUB#{hashed}", "-")


def _text(moment):
    return moment.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _known(payload, keys):
    if set(payload) - keys:
        raise Rejected("unknown fields")
    if not all(isinstance(payload[k], str) and len(payload[k]) <= 320 for k in keys - {"reasons"} if k in payload):
        raise Rejected("a field is not text, or too long")
    artifact = payload.get("artifactId")
    if artifact is not None and not re.fullmatch(tss.FORMATS["artifact-id"], artifact):
        raise Rejected("artifactId must say which page this was filled in on")


class Unsubscribe:
    def __init__(self, registry, service, system_entity: str, send=None, *, one_click_url="https://example.invalid/unsubscribe",
                 confirm_url="https://example.invalid/confirm", host=None, clock=lambda: datetime.now(timezone.utc),
                 manifests=os.path.join(HERE, "..", "data-dictionary", "manifests"), limits=None, states=None, stop_words=None, held=None):
        """send(message): as for verification.py. Only universal() uses it. host: what the email says about the Host.
        limits, states, stop_words, held: as for stops.Stops, asked before anything is sent."""
        self.registry, self.items, self.service, self.system = registry, registry.items, service, system_entity
        self.stops = stops.Stops(registry, service, system_entity, limits, states, stop_words, held)
        self._send, self._one_click, self._confirm = send, one_click_url, confirm_url
        self._host, self._clock, self._manifests, self._tokens = host, clock, manifests, _Tokens(self.items)

    # ------------------------------------------------------------------ sending
    def link(self, address: str, message_id: str) -> str:
        return f"{self._one_click}?token={ut.mint(self.registry.resolve_or_create(address), message_id, self._tokens, now=self._clock())}"

    def send(self, adapter, request, *, region: str, program: bool = False, template: dict | None = None, filled: list | None = None):
        """Sends to those who may be sent to, and logs who was left out. None if that was everybody. A message to one person that is not
        about the Program gets a one-click link. filled: as for stops.allowed. A message to several has none, because the link would not know who followed it."""
        request = self.stops.allowed(request, program=program, template=template, filled=filled, channel=adapter.channel, vendor=adapter.vendor)
        if request is None:
            return None
        everyone = [*request.to, *request.cc, *request.bcc]
        if not program and len(everyone) == 1:
            request = replace(request, one_click_url=self.link(stops.parseaddr(everyone[0])[1], request.message_id))
        return sent_log.send_and_log(adapter, self.service, request, system_entity=self.system, region=region, template=template)

    # ------------------------------------------------------------------ one click
    def _recipient(self, token):
        record = ut.resolve(ut.token_hash(str(token)), self._tokens, self._clock())
        return record if record and record["kind"] == "recipient" else None

    def one_click(self, token: str) -> bool:
        """False if there is no such token. A second click on the same link is as good as the first."""
        record = self._recipient(token)
        if not record:
            return False
        cause = self.stops.log("UnsubscribeTokenPosted", f"unsubscribe-token:{record['token_id']}", {},
                               identifier=record["identifier_id"], message=record["message_id"])
        self.stops.stop(record["identifier_id"], cause)
        return True

    # ------------------------------------------------------------------ the page for everybody else
    def general(self, payload: dict) -> None:
        if payload.get("website"):                                    # a hidden field that only a robot fills in
            return
        _known(payload, GENERAL_KEYS)
        reasons = payload.get("reasons", [])
        if not isinstance(reasons, list) or len(reasons) > 10 or not all(isinstance(r, str) and REASON.fullmatch(r) for r in reasons):
            raise Rejected("reasons must be the ones on the form")
        who = []
        try:
            who += [self.registry.resolve_or_create(payload[k]) for k in ("submitterEmail", "submitterPhone") if payload.get(k)
                    if rg.normalize(payload[k])[0] == {"submitterEmail": "email", "submitterPhone": "phone"}[k]]
        except ValueError:
            raise Rejected("not an email address or a phone number") from None
        record = self._recipient(payload.get("unsubscribeToken", ""))
        who += [record["identifier_id"]] if record else []
        if not who:
            raise Rejected("nobody to unsubscribe")
        evidence = {k: v for k, v in (("artifactId", payload.get("artifactId")), ("reasons", reasons)) if v}
        digest = hashlib.sha256(json.dumps(payload, sort_keys=True, ensure_ascii=False).encode()).hexdigest()
        for identifier in dict.fromkeys(who):
            self.stops.stop(identifier, self.stops.log("FormSubmitted", f"general-unsubscribe:{digest}:{identifier}", evidence, identifier=identifier))

    # ------------------------------------------------------------------ for registered TrustedSenders
    def universal(self, payload: dict) -> bool:
        """True if a link was sent. Never tell the caller."""
        if payload.get("website"):
            return False
        _known(payload, UNIVERSAL_KEYS)
        if payload.get("formType") != "universal-unsubscribe":
            raise Rejected("not a universal unsubscribe")
        try:
            address = rg.normalize_email(payload.get("contactEmail", ""))
        except ValueError:
            raise Rejected("contactEmail is not an email address") from None
        ending = self.registry.registrations_of(address)
        if not ending:
            return False
        identifier, now = self.registry.find(address), self._clock()
        last = self.items.get(f"IDN#{identifier}", "USENT")
        if last and _text(now - RESEND_AFTER) < last["at"]:
            return False
        token, message_id = secrets.token_urlsafe(32), idmint.mint_event_id()[0]
        manifest, template = template_render.load(os.path.join(self._manifests, TEMPLATE))
        message = template_render.message(manifest, template, host=self._host, system={
            "R_resource_url": f"{self._confirm}#token={token}", "M_message_uuid": message_id, "M_message_type": manifest["message_type"]})
        self.items.put((f"UNIV#{ut.token_hash(token)}", "-", {"identifier_id": identifier, "ends": " ".join(ending),
                                                               "expires_at": _text(now + LIFETIME)}), new=True)
        try:
            self._send({"to": address, "message_id": message_id, **message})
        except stops.Withheld:
            return False
        self.items.put((f"IDN#{identifier}", "USENT", {"at": _text(now)}))
        self.stops.log("FormSubmitted", f"universal-unsubscribe:{ut.token_hash(token)}",
                       {"artifactId": payload["artifactId"]} if payload.get("artifactId") else {}, identifier=identifier)
        return True

    def universal_confirm(self, token: str, artifact_id: str | None = None) -> bool:
        """True or False only. Call it for a pressed button, never for an opened link: mail scanners open links.
        artifact_id: the page the button was on."""
        key = f"UNIV#{ut.token_hash(str(token))}"
        row = self.items.get(key, "-")
        if not row or self.items.get(key, "USED") or _text(self._clock()) >= row["expires_at"]:
            return False
        page = tss.artifact_evidence(artifact_id)
        self.stops.log("FormSubmitted", f"universal-confirm:{key}:{page.get('artifactId', '')}", page, identifier=row["identifier_id"])
        cause = self.stops.log("UnsubscribeTokenPosted", f"universal-token:{key}", {}, identifier=row["identifier_id"])
        for tsid in row["ends"].split():
            before = self.registry.status(tsid)
            if before != "revoked":                                   # logged first, so that a crash in between is finished by the next try
                self.stops.log("RegistrationStatusChanged", f"RegistrationStatusChanged:{tsid}:revoked",
                               {"fromStatus": before, "toStatus": "revoked", "reason": "unsubscribe"}, program=tsid)
                self.registry.set_status(tsid, "revoked")
        self.stops.stop(row["identifier_id"], cause)
        try:                                                          # last, so that a failure above can be tried again with the same link
            self.items.put((key, "USED", {"at": _text(self._clock())}), new=True)
        except rg.Exists:
            pass                                                      # the same button, pressed twice at once
        return True
