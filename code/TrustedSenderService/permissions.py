"""May this agent go ahead, or does the owner have to be asked?

This is asked after the caller's key (authorizer.py) and role (held_decisions) have been checked. It never replaces them:
a "yes" here lets nobody do what their role does not allow. It is only about agents acting for an owner.

One question (Ask), three answers (yes, no, ask-owner), and three things that can answer it:

  Default      nothing to set up. An agent may do what is in FREE; for everything else the owner is asked.
  Permissions  Default, plus "don't ask again during this workflow". For implementers with no permission system.
  Connected    asks the implementer's own decision-maker. For implementers who have one.

What an implementer is responsible for:
  * Permissions: an owner, a person, grants. It issues the workflow ids, so that an agent cannot name a workflow that was
    approved for something else.
  * Connected: whatever answers must not be the agent that asks, nor get its answer carried by that agent unsigned. Its
    workflow ids must come from something other than the agent that uses them. This module cannot check either.
  * Both: decide from the facts in Ask. Never put a message's text in one; whoever wrote it would have a say."""
import json
import logging
import time
from dataclasses import asdict, dataclass

import idmint
from registry import Exists

log = logging.getLogger("permissions")
YES, NO, ASK = "yes", "no", "ask-owner"

# What an agent may do for its owner unasked: it protects the owner, or commits them to nothing. Any action that is not
# listed, a new one included, has to be asked for.
FREE = frozenset({"BlockAddress", "QuarantineMessage", "AnalyzeMessage", "SendMessage", "NotifyContact", "Unsubscribe",
                  "LimitProcessing", "ConfirmReceipt", "CorrectRecord", "FileComplaint", "RequestTask"})
MAX_WORKFLOW_MS = 24 * 60 * 60 * 1000


@dataclass(frozen=True)
class Ask:
    agent: str                       # the entity-id of the authenticated caller, never taken from the request
    owner: str                       # the entity-id it acts for
    action: str                      # one of the dictionary's actions
    counterparty: str | None = None  # the other side's entity-id, if known
    workflow_id: str | None = None


@dataclass(frozen=True)
class Answer:
    decision: str
    reason: str
    grant_id: str | None = None


class NotAllowed(PermissionError):
    pass


class Default:
    def decide(self, ask: Ask) -> Answer:
        return Answer(YES, "free") if ask.action in FREE else Answer(ASK, "not-free")


class Permissions(Default):
    """items: a registry.MemoryItems or DynamoItems. may_grant(entity_id, owner): whether that person holds the owner's
    authority. Nothing is ever overwritten: a use, a revocation and an end are each a row of their own."""

    def __init__(self, items, may_grant, clock_ms=lambda: int(time.time() * 1000), max_workflow_ms=MAX_WORKFLOW_MS):
        self.items, self._may_grant, self._clock, self._max = items, may_grant, clock_ms, max_workflow_ms

    def start_workflow(self, agent: str, owner: str) -> str:
        """A new id every time, tied to one agent. Starting a workflow permits nothing."""
        workflow_id = idmint.mint_event_id()[0]
        self.items.put((f"WF#{workflow_id}", "-", {"agent": agent, "owner": owner, "ends_at": str(self._clock() + self._max)}), new=True)
        return workflow_id

    def end_workflow(self, workflow_id: str) -> None:
        """Every permission given for it ends too."""
        self.items.put((f"WF#{workflow_id}", "END", {"at": str(self._clock())}))

    def _running(self, workflow_id):
        row = self.items.get(f"WF#{workflow_id}", "-") if workflow_id else None
        if not row or self.items.get(f"WF#{workflow_id}", "END") or self._clock() >= int(row["ends_at"]):
            return None
        return row

    def grant(self, person, workflow_id: str, action: str, counterparty: str | None = None, max_uses: int = 1) -> str:
        """person: the authenticated Principal. max_uses 1 is "once"; a higher number is "don't ask again, up to this many".
        Without a counterparty it covers only asks that name none."""
        workflow = self._running(workflow_id)
        if not workflow:
            raise NotAllowed("the workflow is not running")
        if person.actor_type != "human" or person.entity_id == workflow["agent"] or not self._may_grant(person.entity_id, workflow["owner"]):
            raise NotAllowed("only a person with the owner's authority can grant this")
        if isinstance(max_uses, bool) or not isinstance(max_uses, int) or not 1 <= max_uses <= 1000:
            raise ValueError("max_uses must be from 1 to 1000")
        grant_id = idmint.mint_event_id()[0]
        self.items.put((f"WF#{workflow_id}", f"GRANT#{grant_id}", {"action": action, "counterparty": counterparty,
                                                                  "max_uses": str(max_uses), "by": person.entity_id}), new=True)
        return grant_id

    def revoke(self, workflow_id: str, grant_id: str) -> None:
        self.items.put((f"WF#{workflow_id}", f"REVOKED#{grant_id}", {"at": str(self._clock())}))

    def decide(self, ask: Ask) -> Answer:
        """A yes from a grant uses it up by one, so ask only when about to act."""
        answer = super().decide(ask)
        if answer.decision == YES:
            return answer
        workflow = self._running(ask.workflow_id)
        if not workflow or (workflow["agent"], workflow["owner"]) != (ask.agent, ask.owner):
            return answer
        pk = f"WF#{ask.workflow_id}"
        for row in self.items.query(pk, "GRANT#"):
            grant_id = row["sk"].split("#", 1)[1]
            if (row["action"], row.get("counterparty")) != (ask.action, ask.counterparty) or self.items.get(pk, f"REVOKED#{grant_id}"):
                continue
            if self._use(pk, grant_id, int(row["max_uses"])):
                return Answer(YES, "granted", grant_id)
        return answer

    def _use(self, pk, grant_id, max_uses) -> bool:
        """Each use is its own row, so two callers cannot both take the last one."""
        for n in range(len(self.items.query(pk, f"USE#{grant_id}#")) + 1, max_uses + 1):
            try:
                self.items.put((pk, f"USE#{grant_id}#{n:04d}", {"at": str(self._clock())}), new=True)
                return True
            except Exists:                                        # someone else took this one; try the next
                continue
        return False


class Connected(Default):
    """call(dict) -> dict: reaches the implementer's decision-maker. It is given the Ask's fields and an ask_id, and must return
    {"ask_id": the same, "decision": yes | no | ask-owner, "reason": a short code}. call should have a short timeout, and
    should check who it is talking to. If it fails, or its answer makes no sense, Default answers: an outage never lets an
    agent do more, and never stops it from protecting the owner."""

    def __init__(self, call):
        self._call = call

    def decide(self, ask: Ask) -> Answer:
        ask_id = idmint.mint_event_id()[0]
        try:
            said = self._call({"ask_id": ask_id, **asdict(ask)})
            if said["ask_id"] == ask_id and said["decision"] in (YES, NO, ASK):
                return Answer(said["decision"], "connected:" + str(said.get("reason") or "none")[:80])
            why = "unusable answer"
        except Exception as e:  # noqa: BLE001 - any failure means the same thing here
            why = type(e).__name__
        log.warning(json.dumps({"level": "error", "msg": "decision-maker did not answer", "why": why, "ask_id": ask_id}))
        fallback = super().decide(ask)
        return Answer(fallback.decision, "unreachable:" + fallback.reason)
