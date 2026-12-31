"""message_reader.py -- the way for an agent to get a received message.

    reader = MessageReader(service, events, s3, registry, states, preferences, limits, owner, system, stop_words=...)
    words = reader.read(principal, email_received_event_id)       {from, subject, date, text, attachments}

What an agent gets is the text (safe_copy.read), never the message as it was stored. No attachment is opened, for it or for anybody: it is told the
name, type and size of each (maintainer). A message that could not be read in full is not for agents.

Whatever hands a message to an agent gets it here, and an agent is given no other access to the stored mail. An agent may read it
only if all of this is so:
  - it acts for the owner, with a role that may read the owner's activity (there is no narrower permission yet: BACKLOG 94);
  - the message was allowed or released (message_state);
  - it has none of the stop words (stop_words.py). They are looked for again at each reading, so a word that was added later counts too. If there is no
    list yet, no agent reads anything;
  - the owner said that agents may read their messages (the preference agents-read-body, which only a person can set);
  - nobody limited the use of sensitive information for the sender's address on the public form (limit_form.py), registered or not;
  - every TrustedSender that the sender's address is linked to said so too, and none of them limited the use of their sensitive
    information (limits.py). The limit wins over the preference.
Each has the answer no until somebody says yes. No agent can get past one by saying what it wants the message for: the checks for
forged and harmful mail are made by the System itself, which does not read messages this way.

What it cannot see: that somebody else's message is about a TrustedSender. The rules go by who sent it.

Reading is logged as RecordAccessed, once an hour for each reader and message. If that cannot be logged, nothing is handed over."""
from __future__ import annotations

import time

import classify_step
import safe_copy
import trust_classifier as tc
import trusted_sender_service as tss

HOUR = 3_600_000
PREFERENCE = "agents-read-body"


class NotForYou(Exception):
    """code is one of: forbidden, unknown_message, not_for_agents, owner_said_no, sender_unclear, sender_said_no, sender_limited_it"""

    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


class MessageReader:
    def __init__(self, service, events, s3, registry, states, preferences, limits, owner: str, system: str, *,
                 stop_words=lambda: None, clock_ms=lambda: time.time_ns() // 1_000_000):
        """stop_words: called for each message, gives the stop_words.StopWords, or None if there is no list. registry: the whole registry, because the sender is looked up by address."""
        self._svc, self._events, self._s3, self._registry = service, events, s3, registry
        self._states, self._preferences, self._limits = states, preferences, limits
        self._owner, self._system, self._stop_words, self._clock = owner, system, stop_words, clock_ms

    def read(self, principal, received_id: str) -> dict:
        if principal.actor_type != "agent" or "view-activity" not in self._svc.held_decisions(principal, self._owner):
            raise NotForYou("forbidden")
        received = self._events.get(received_id)
        if not received or received["type"] != "EmailReceived" or received["acted_for"] not in (self._owner, self._system):
            raise NotForYou("unknown_message")
        if not self._states.for_agents(received_id):
            raise NotForYou("not_for_agents")
        if self._preferences.value(self._owner, PREFERENCE) != "yes":
            raise NotForYou("owner_said_no")
        raw = classify_step.stored_message(self._s3, received["evidence"])
        try:
            words = safe_copy.read(raw)
        except safe_copy.Unreadable:
            raise NotForYou("not_for_agents") from None
        listed = self._stop_words()
        if words.pop("unread") or listed is None or listed.found_in(words):          # one answer for all: it does not say that a word was found
            raise NotForYou("not_for_agents")
        address = tc.sender_address(raw)
        if address is None:
            raise NotForYou("sender_unclear")
        senders = self._registry.linked(address)
        if any(self._limits.sensitive(holder) for holder in (*senders, self._registry.find(address)) if holder):
            raise NotForYou("sender_limited_it")
        if any(self._preferences.value(entity, PREFERENCE) != "yes" for entity in senders):
            raise NotForYou("sender_said_no")
        self._svc.process_event({
            "type": "RecordAccessed", "idempotency_key": f"message-read:{principal.entity_id}:{received_id}:{self._clock() // HOUR}", "actor_type": "system",
            "actor": self._system, "acted_for": self._owner, "subject": principal.entity_id,
            "evidence": {"recordKind": "message", "recordEventId": received_id, "access": "body", "readerType": "agent", "readerSide": "host"}},
            principal=tss.Principal(self._system, "system"))
        return words
