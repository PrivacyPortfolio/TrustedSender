#!/usr/bin/env python3
"""Turn a submission from the registration page into a pending TrustedSender, then accept it.

    python registration_intake.py tests/fixtures/registrations/*.json     # in memory, nothing is sent

submit()  checks the payload, stores it as received, creates a pending TrustedSender and binds the contact address.
accept()  is for AFTER the contact has proved they receive mail at that address (verification.py). Without that,
          anyone could register someone else's address and have it treated as trusted.

Sending domains are kept in the raw record only: a domain never makes an address trusted.
"""
import hashlib
import json
import re
import sys
from urllib.parse import urlsplit

import idmint
import registry as rg
import stops
import trusted_sender_service as tss


ARTIFACT_ID = re.compile(tss.FORMATS["artifact-id"])


class Rejected(ValueError):
    pass


def validate(payload):
    if payload.get("formType") != "trusted-sender-registration":
        raise Rejected("not a registration")
    if not isinstance(payload.get("artifactId"), str) or not ARTIFACT_ID.fullmatch(payload["artifactId"]):
        raise Rejected("artifactId must say which form this was filled in on")
    if not str(payload.get("contactName", "")).strip() or len(payload["contactName"]) > 200:
        raise Rejected("contactName is required, up to 200 characters")
    try:
        rg.normalize_email(str(payload.get("contactEmail", "")))
    except ValueError as e:
        raise Rejected("contactEmail is not an email address") from e
    if payload.get("entityRepresented") not in ("person", "organization"):
        raise Rejected("entityRepresented must be person or organization")
    notes = payload.get("preferences", "")
    if len("".join([notes] if isinstance(notes, str) else notes)) > 1000:
        raise Rejected("preferences are limited to 1000 characters")
    endpoint = payload.get("agentEndpoint")
    if endpoint and (urlsplit(endpoint).scheme != "https" or not urlsplit(endpoint).netloc):
        raise Rejected("agentEndpoint must be an https URL")


class Intake:
    def __init__(self, registry, service, system_entity):
        self.registry, self.service, self.entity = registry, service, system_entity
        self.stops = stops.Stops(registry, service, system_entity)

    def _log(self, kind, tsid, key, evidence):
        return self.service.process_event(
            {"type": kind, "idempotency_key": f"{kind}:{key}", "actor_type": "system", "actor": self.entity,
             "acted_for": self.entity, "program": tsid, "evidence": evidence},
            principal=tss.Principal(self.entity, "system"))["event_id"]

    def submit(self, payload):
        """Returns the trusted-sender-id, or None for a honeypot hit. The same payload twice gives the same ID."""
        if payload.get("website"):
            return None
        validate(payload)
        text = json.dumps(payload, sort_keys=True, ensure_ascii=False)
        key = hashlib.sha256(text.encode()).hexdigest()
        found = self.registry.submission(key)
        while found and self.registry.status(found["trusted_sender_id"]) == "revoked":      # it ended: this is somebody registering again
            key = hashlib.sha256(f"{key}|after|{found['trusted_sender_id']}".encode()).hexdigest()
            found = self.registry.submission(key)
        if not found:
            try:
                self.registry.add_trusted_sender("pending", record=(key, text))
            except rg.Exists:
                pass
            found = self.registry.submission(key)
        tsid = found["trusted_sender_id"]
        # each step is safe to repeat, so a retry finishes a half-done submission
        entity = self.registry.entity_of(tsid)
        identifier = self.registry.find(payload["contactEmail"])
        if not (identifier and self.registry.bound(identifier, entity)):
            self.registry.bind(payload["contactEmail"], tsid, added_by="registration-form")
        self._log("FormSubmitted", tsid, key, {"artifactId": payload["artifactId"]})
        self._log("RegistrationStatusChanged", tsid, key + ":pending", {"toStatus": "pending", "policy": "open"})
        return tsid

    def accept(self, tsid):
        """Call only once the contact has proved control of the contact address."""
        payload = json.loads(self.registry.submission_of(tsid)["payload"])
        if self.registry.status(tsid) == "pending":
            self.registry.set_status(tsid, "accepted")
        elif self.registry.status(tsid) != "accepted":
            raise Rejected("only a pending registration can be accepted this way")
        self.registry.confirm(payload["contactEmail"], tsid)
        accepted = self._log("RegistrationStatusChanged", tsid, tsid + ":accepted",
                             {"fromStatus": "pending", "toStatus": "accepted", "reason": "confirm-form-submitted", "policy": "open"})
        self.stops.resume(payload["contactEmail"], accepted)           # registering again is how somebody comes back


def main(paths):
    import os
    import verification  # it builds on this module
    here = os.path.dirname(os.path.abspath(__file__))
    with open(os.path.join(here, "..", "data-dictionary", "dictionary.source.json"), encoding="utf-8") as f:
        dictionary = json.load(f)
    registry = rg.Registry(rg.MemoryItems(), b"demo-key")
    service = tss.TrustedSenderService(dictionary, tss.MemoryStore(), tss.ListPublisher())
    intake = Intake(registry, service, idmint.mint_entity_id())
    outbox = []
    checks = verification.Verification(intake, outbox.append)
    for path in paths:
        with open(path, encoding="utf-8") as f:
            payload = json.load(f)
        name = os.path.basename(path)
        try:
            tsid = intake.submit(payload)
        except Rejected as e:
            print(f"{name}: rejected, {e}")
            continue
        if tsid is None:
            print(f"{name}: discarded (honeypot)")
            continue
        before = registry.lookup(payload["contactEmail"]).sender_class
        if checks.request(tsid):  # nothing is sent: the demo reads the link from the outbox
            checks.confirm(outbox[-1]["text"].split("#token=")[1].split()[0])
        print(f"{name}: {before} -> {registry.lookup(payload['contactEmail']).sender_class}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:])) if sys.argv[1:] else print(__doc__)
