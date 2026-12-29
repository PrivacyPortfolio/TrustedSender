#!/usr/bin/env python3
"""Example: one inbound message, from arrival to an agent's reply. Everything is in memory and made up.

    python example.py

received -> original stored -> classified -> event with task ID -> agent asks for the message
-> role checked -> working copy -> templated reply (printed, never sent)

Real code from the repo: sns_intake.parse/build_event, TrustedSenderService and the registry (in memory).
To make a scenario of your own, copy this folder to a new name in code/examples and change it. check.py runs the tests of every
folder there. Keep to made-up names: this repository is public.

Two roles ask for the message: a "reader", an agent that may open only the working copy of an allowed message, and a
"reviewer", who may open the original. An implementer names its own roles.

Stand-ins: the S3 bucket, the access broker, the classifier and the reply template.
"""
import hashlib
import json
import os
import secrets
import sys
from email import message_from_bytes, policy
from email.message import EmailMessage
from email.utils import getaddresses

CODE = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
for folder in ("data-dictionary", "TrustedSenderService", os.path.join("EmailAnalysis", "intake")):
    sys.path.insert(0, os.path.join(CODE, folder))
import dictpatch
import idmint
import registry
import sns_intake
import trusted_sender_service as tss

PENDING = ("v2-dictionary.patch.json", "message-classified.patch.json")


def load_dictionary():
    """The dictionary plus any pending patch, merged in memory only."""
    here = os.path.join(CODE, "data-dictionary")
    with open(os.path.join(here, "dictionary.source.json"), encoding="utf-8") as f:
        dictionary = json.load(f)
    for name in PENDING:
        path = os.path.join(here, name)
        if os.path.exists(path):  # applied patches move away
            with open(path, encoding="utf-8") as f:
                dictpatch.merge(dictionary, json.load(f))
    return dictionary


def classify(sender_class, verdicts):
    if sender_class == "UnTrustedSender":
        return "block", "blocked"
    if verdicts.get("dmarcVerdict") != "PASS":
        return "hold", "not-authenticated"
    if verdicts.get("virusVerdict") != "PASS":
        return "hold", "virus-check"
    if sender_class == "TrustedSender":
        return "allow", "registered-and-authenticated"
    return "hold", "not-registered"


def working_copy(original):
    """A new message holding only chosen headers and the plain text. The original is not touched."""
    source = message_from_bytes(original, policy=policy.default)
    body = source.get_body(preferencelist=("plain",))
    copy = EmailMessage()
    for name in ("From", "Subject", "Date"):
        if source[name]:
            copy[name] = str(source[name])
    copy["X-Original-SHA256"] = hashlib.sha256(original).hexdigest()
    copy.set_content(body.get_content() if body else "(no plain-text part)")
    return copy


class Pipeline:
    def __init__(self):
        dictionary = load_dictionary()
        self.entity = idmint.mint_entity_id()
        self.principal = tss.Principal(self.entity, "system")
        self.store = tss.MemoryStore()
        self.publisher = tss.ListPublisher()
        self.service = tss.TrustedSenderService(dictionary, self.store, self.publisher)
        self.registry = registry.Registry(registry.MemoryItems(), b"demo-key")
        self.bucket, self.tasks, self.access_log = {}, {}, []

    def log(self, event):
        return self.service.process_event(event, principal=self.principal)["event_id"]

    def receive(self, message_id, original, verdicts):
        self.bucket[message_id] = original
        notification = {"notificationType": "Received", "mail": {"messageId": message_id, "headers": []},
                        "receipt": {"recipients": ["me@example.org"],
                                    **{k: {"status": verdicts.get(k, "PASS")} for k in sns_intake.VERDICTS}}}
        parsed = sns_intake.parse(notification)
        pointer = {"pointerStatus": "ok", "s3Key": message_id, "sha256": hashlib.sha256(original).hexdigest()}
        task = idmint.mint_event_id()[0]  # a UUIDv7, carried as the workflow ID
        received = sns_intake.build_event(parsed, pointer, self.entity)
        received_id = self.log({**received, "workflow": task})

        senders = getaddresses(message_from_bytes(original, policy=policy.default).get_all("From", []))
        match = self.registry.lookup(senders[0][1]) if len(senders) == 1 else registry.Match("UnknownSender")
        sender_class = match.sender_class
        action, reason = classify(sender_class, parsed["verdicts"])
        self.log({"type": "MessageClassified", "idempotency_key": "classified:" + received_id,
                  "actor_type": "system", "actor": self.entity, "acted_for": self.entity, "workflow": task,
                  "evidence": {"emailReceivedEventId": received_id, "action": action, "reasonCode": reason,
                               "senderClass": sender_class, "trustedSenderId": match.visible_to, "decidedBy": "example-rules",
                               "rulesSha256": hashlib.sha256(classify.__code__.co_code).hexdigest()}})
        self.tasks[task] = {"message": message_id, "action": action, "reason": reason}
        return task

    def fetch(self, role, task, version="working"):
        """The access broker: what a role may open, for one task at a time. Every request is logged."""
        entry = self.tasks.get(task)
        allowed = bool(entry) and (
            (role == "reader" and version == "working" and entry["action"] == "allow")
            or (role == "reviewer"))
        self.access_log.append((role, task, version, allowed))
        if not allowed:
            raise PermissionError(f"{role} may not open the {version} version of this task")
        original = self.bucket[entry["message"]]
        return working_copy(original) if version == "working" else original


def reply_to(message):
    reference = secrets.token_urlsafe(9)  # would be stored against the task; never a private ID
    return (f"To: {message['From']}\nSubject: Your message\n\n"
            f"I am an automated agent acting for the recipient of your message.\n"
            f"Please say what you need from us, and by when. Our reference: {reference}\n")


def sample(sender, attach=False):
    m = EmailMessage()
    m["From"], m["To"], m["Subject"] = sender, "me@example.org", "Weekly update"
    m.set_content("The update for this week is ready.")
    if attach:
        m.add_attachment(b"not opened", maintype="application", subtype="octet-stream", filename="update.bin")
    return m.as_bytes(policy=policy.SMTP)


def main():
    p = Pipeline()
    shop = p.registry.add_trusted_sender("accepted")
    p.registry.bind("news@shop.example", shop, added_by="maintainer")
    p.registry.set_block("spam@bad.example")
    cases = [("registered", sample("news@shop.example", attach=True), {}),
             ("forged", sample("news@shop.example"), {"dmarcVerdict": "FAIL"}),
             ("stranger", sample("hello@new.example"), {}),
             ("blocked", sample("spam@bad.example"), {})]
    for number, (name, original, verdicts) in enumerate(cases):
        task = p.receive(f"m{number}", original, verdicts)
        print(f"{name}: {p.tasks[task]['action']} ({p.tasks[task]['reason']})")
        try:
            message = p.fetch("reader", task)
        except PermissionError as e:
            print(f"  refused: {e}")
            continue
        print(f"  working copy has {len(list(message.iter_attachments()))} attachments\n")
        print(reply_to(message))


if __name__ == "__main__":
    main()
