"""The request desk: who may ask for what, who has to answer, and where each request stands.

It records and tracks. "accepted" means agreed. An action with a carrier (carry_out.py) is then carried out at once, and `done` is
logged only after that worked; if it did not, the request stays accepted, and sending `done` tries again. For any other action
`done` is what somebody reports.

A TrustedSender's LimitProcessing is an instruction about reaching itself, not a question (limits.py): it is carried out
at once and then accepted, which here means in force. Only the TrustedSender can end it, by withdrawing it. The same action asked
of a TrustedSender is a request like any other.

A TrustedSender can ask for ReleaseMessage for a held message sent from an address of its own (messages.py). If the contact says so in person it
is done at once; an agent's request goes to the owner like any other.

A phishing complaint holds mail while it waits (complaints.py). An action about an event is checked against the event first (event_actions.py).

Who is calling (Caller, worked out from the token and the roles held, never from the request):
  owner         a person with the owner role for the installation's owner. Their own decisions are accepted at once.
  helper        someone or something that acts for the owner with a lesser role (manager), and any agent whatever its role.
                What it may do unasked is decided by permissions.py; for the rest, the owner is asked.
  recipient     a mailbox user of the installation. Asks the owner, for themselves.
  counterparty  a TrustedSender, or its agent. Asks the owner, for itself.
Who answers: the side that was asked. The side that asked can only withdraw. No agent answers for the owner, with one exception:
an action with a carrier can be decided by an agent to which the owner gave the role that holds the decision (carrier.needs), and
which did not make the request itself. How that agent decides, and when it checks with the owner, is the Host's business. What is
checked here is the proof: its own sign-in, the role on record, and that somebody else asked.

The event log decides. Every step is logged before it is stored, under a key made from the request and the step's number,
so two answers to one request cannot both be logged. A step that was logged and not stored (a crash) is stored the next
time the request is read, as long as the log still holds the key (seven days on DynamoDB).

The log gets the action's name, the sides and the dates, never the parameters or the wording: those stay in `items`, a
registry.MemoryItems or DynamoItems."""
import datetime
import hashlib
import json
from dataclasses import dataclass

import carry_out
import complaints
import messages
import permissions
import trusted_sender_service as tss
from registry import Exists

# What a TrustedSender or a Recipient may ask of the owner, and the owner of a TrustedSender.
BETWEEN_PARTIES = frozenset({"LimitProcessing", "RequestAddressChange",
                             "ConfirmReceipt", "CorrectRecord", "FileComplaint", "ProposeAgreement",
                             "RequestDeletion", "RequestTask"})
# What the owner's side asks of its own installation.
OWN_SYSTEM = frozenset({"AllowAddress", "BlockAddress", "QuarantineMessage", "ReleaseMessage", "AnalyzeMessage", "NotifyContact",
                        "SendMessage", "ProvisionSender", "SponsorAddress", "RegisterParty"})
RECIPIENT_ONLY = frozenset({"RequestPrecedence"})
PLACEHOLDERS = frozenset({"RequestDeletion"})      # recorded, and nothing may act on it yet
MAX_LISTED = 100


class Refused(Exception):
    def __init__(self, status: int, code: str, message: str):
        super().__init__(code)
        self.status, self.code, self.message = status, code, message


@dataclass(frozen=True)
class Caller:
    side: str                # owner | helper | recipient | counterparty
    party: str               # the entity-id whose requests these are
    principal: tss.Principal
    may_write: bool


def _person_only(carrier, params) -> bool:
    asks = getattr(carrier, "person_only", None)
    return bool(asks and asks(params))


def _ms(moment: str) -> int:
    return int(datetime.datetime.fromisoformat(moment.replace("Z", "+00:00")).timestamp() * 1000)


def _iso(ms: int) -> str:
    return datetime.datetime.fromtimestamp(ms / 1000, tz=datetime.timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


class RequestDesk:
    def __init__(self, service, items, owner: str, system: str, statuses: dict, *, decider=None, registry=None,
                 answer_days: dict | None = None, carriers: dict | None = None, limits=None, offers=None, complaints=None, mail=None, clock_ms):
        """owner, system: entity-ids. statuses: the dictionary's requests.statuses. decider: a permissions.Default, Permissions or
        Connected. registry: turns a trusted-sender-id into an entity; without it the owner's side cannot ask a TrustedSender.
        answer_days: {action: days} the owner allows for an answer; an action that is not named has no due date.
        carriers: {action: a carrier from carry_out.py}. limits: a limits.Limits; without it a limit waits for the owner.
        offers: an event_actions.EventActions. complaints: a complaints.Complaints, which needs offers; without it a complaint is only recorded.
        mail: a messages.Messages; without it no TrustedSender can ask to have a message released."""
        self._svc, self._items, self._owner = service, items, owner
        self._system = tss.Principal(system, "system")
        self._statuses, self._decider = statuses, decider or permissions.Default()
        self._registry, self._days, self._clock = registry, answer_days or {}, clock_ms
        self._carriers, self._limits = carriers or {}, limits
        self._offers, self._complaints, self._mail = offers, complaints, mail

    @property
    def carried_out(self) -> set:
        """The actions that something is done about. Any other is recorded and answered, and that is all."""
        return {*self._carriers, *(part.ACTION for part in (self._limits, self._complaints) if part)}

    # ------------------------------------------------------------------ who is calling
    def caller(self, principal: tss.Principal, acted_for: str | None) -> Caller:
        party = acted_for or principal.entity_id
        held = self._svc.held_decisions(principal, party)              # empty for the system
        if party == self._owner:
            if principal.actor_type == "human" and "change-mail-policy" in held:
                return Caller("owner", party, principal, True)
            if "set-preferences" in held:
                return Caller("helper", party, principal, True)
            if "view-activity" in held:
                return Caller("helper", party, principal, False)
            if "view-own-mail" in held:
                return Caller("recipient", principal.entity_id, principal, True)
        elif "view-activity" in held:
            return Caller("counterparty", party, principal, "set-preferences" in held)
        raise Refused(403, "forbidden", "no role held for this Entity allows this")

    # ------------------------------------------------------------------ asking
    def make(self, caller: Caller, body: dict, key: str, workflow_id: str | None = None) -> dict:
        """body has passed the schema. key: the caller's idempotency key."""
        action, params, to = body["action"], body.get("parameters", {}), body.get("to")
        if not caller.may_write:
            raise Refused(403, "forbidden", "this role can read requests, not make them")
        other = self._other_side(caller, action, to)
        if self._own_mail(caller.side, action):                        # before anything else is said about the message
            try:
                self._mail.check_release(caller.party, params["event_id"])
            except messages.Refused as r:
                raise Refused(r.status, r.code, r.message) from None
        if action in self._carriers:
            self._carried(self._carriers[action].check, action, params)
        about = self._carried(self._offers.check, action, params) if self._offers else None
        if self._complains(action):
            self._carried(self._complaints.check, caller.side, caller.party, to, params, about)
        if self._instructs(caller.side, action):
            self._carried(self._limits.check, params)
        digest = hashlib.sha256(json.dumps([body, workflow_id], sort_keys=True, ensure_ascii=False).encode()).hexdigest()
        log_key = "request:" + hashlib.sha256(f"{caller.principal.entity_id}|{caller.party}|{key}".encode()).hexdigest()
        logged = self._svc.find_logged(log_key, principal=self._system)
        if logged:                                                     # a retry: decide nothing a second time
            stored = self._items.get(f"REQ#{logged['event_id']}", "-")
            if stored:
                if stored["digest"] != digest:
                    raise Refused(409, "idempotency_conflict", "this Idempotency-Key was already used for a different request")
                self._begin(logged["event_id"], stored)
                if self._own_mail(caller.side, action) and self._now(stored, self._steps(logged["event_id"]))[0] == "open" and self._mail.may_confirm(caller.principal, caller.party):
                    self._step(logged["event_id"], stored, "accepted", "owner", "rule", self._carriers[action].CONFIRMED)      # stopped before that
                if (caller.side == "owner" or self._own_mail(caller.side, action)) and self._now(stored, self._steps(logged["event_id"]))[0] == "accepted":
                    self._finish(logged["event_id"], stored, caller.principal)      # begun, and stopped before it was done
                if self._instructs(caller.side, action):
                    self._take_effect(logged["event_id"], stored)
                return self._view(caller, logged["event_id"])
            row = self._store(logged, caller, body, digest, other)
            self._begin(logged["event_id"], row)
            if self._instructs(caller.side, action):
                self._take_effect(logged["event_id"], row)
            return self._view(caller, logged["event_id"])

        answer = self._first_answer(caller, action, params, other, workflow_id)
        asked = "counterparty" if other and caller.side in ("owner", "helper") else "owner"
        due = None if self._instructs(caller.side, action) else self._days.get(action)      # nobody has to answer
        evidence = {"kind": action, "direction": "from-owner" if caller.side in ("owner", "helper") else "to-owner", "channel": "api",
                    "waitingOn": {permissions.ASK: "owner", permissions.NO: "nobody"}.get(
                        answer.decision, "counterparty" if asked == "counterparty" else "nobody")}
        if action == "FileComplaint":
            evidence["reason"] = params["complaint"]                   # one of the schema's fixed values
        if action == "ProposeAgreement":
            evidence["reason"] = params.get("kind", "other")
        if about:
            evidence["sourceEventId"] = about["event_id"]
        if due:
            evidence["dueAt"] = _iso(self._clock() + due * 86_400_000)
        event = {"type": "RequestRecorded", "idempotency_key": log_key, "actor_type": "system", "actor": self._system.entity_id,
                 "acted_for": self._owner, "subject": other or caller.party, "evidence": evidence}
        if workflow_id:
            event["workflow"] = workflow_id
        request_id = self._svc.process_event(event, principal=self._system)["event_id"]
        row = self._store(self._svc.find_logged(log_key, principal=self._system), caller, body, digest, other)
        self._begin(request_id, row)
        if caller.side in ("owner", "helper"):
            by = "owner" if caller.side == "owner" or answer.reason == "granted" else "rule"
            if answer.decision == permissions.NO:
                self._step(request_id, row, "refused", "nobody", by, "not-permitted", "The implementer's decision-maker said no.")
            elif answer.decision == permissions.YES and asked == "owner":
                self._step(request_id, row, "accepted", "owner" if self._holds(row) else "nobody", by,       # decided; the system has to do it, not a person
                           None if caller.side == "owner" else "permission-" + answer.reason.split(":")[0])
                self._finish(request_id, row, caller.principal)
        elif answer.decision == permissions.YES and self._own_mail(caller.side, action):
            self._step(request_id, row, "accepted", "owner", "rule", answer.reason)
            self._finish(request_id, row, caller.principal)
        if self._instructs(caller.side, action):
            self._take_effect(request_id, row)
        return self._view(caller, request_id)

    def _own_mail(self, side, action) -> bool:
        """A TrustedSender asks to have a message released that was sent from its own address."""
        return self._mail is not None and side == "counterparty" and action == "ReleaseMessage" and action in self._carriers

    def _instructs(self, side, action) -> bool:
        """Whether this takes effect without being asked of anyone."""
        return self._limits is not None and side == "counterparty" and action == self._limits.ACTION

    def _complains(self, action) -> bool:
        return self._complaints is not None and action == self._complaints.ACTION

    def _holds(self, row) -> bool:
        """Whether this request holds mail until somebody ends it."""
        return self._complains(row["action"]) and self._complaints.holds(json.loads(row["parameters"]))

    def _begin(self, request_id, row):
        if self._holds(row):
            self._complaints.begins(request_id, json.loads(row["parameters"]))

    def _take_effect(self, request_id, row):
        """Goes on from wherever an earlier try stopped."""
        if self._now(row, self._steps(request_id))[0] == "open":
            self._carried(self._limits.run, json.loads(row["parameters"]), request_id, row["party"])
            self._step(request_id, row, "accepted", "nobody", "rule", "instruction")

    def _other_side(self, caller, action, to):
        """The entity being asked, or None when the owner's side asks its own installation or anyone else asks the owner."""
        if caller.side in ("recipient", "counterparty"):
            if to is not None:
                raise Refused(400, "invalid_request", "only the owner's side says who a request is to")
            if action not in BETWEEN_PARTIES and not self._own_mail(caller.side, action) and not (caller.side == "recipient" and action in RECIPIENT_ONLY):
                raise Refused(403, "action_not_allowed", "this action is not open to this caller")
            return None
        if action in OWN_SYSTEM:
            if to is not None:
                raise Refused(400, "invalid_request", "this action is carried out here, so it is not sent to anyone")
            return None
        if to is None and self._complains(action):                     # the Host's side complains to the Host
            return None
        if action not in BETWEEN_PARTIES:
            raise Refused(403, "action_not_allowed", "this action is not open to this caller")
        if to is None:
            raise Refused(400, "invalid_request", "'to' is needed: the trusted-sender-id of the party being asked")
        if self._registry is None:
            raise Refused(503, "registry_unavailable", "this deployment cannot look up TrustedSenders")
        try:
            return self._registry.entity_of(to)
        except KeyError:
            raise Refused(404, "unknown_trusted_sender", "no such trusted-sender-id") from None

    def _first_answer(self, caller, action, params, other, workflow_id):
        if caller.side == "owner":
            return permissions.Answer(permissions.YES, "owner")
        if self._instructs(caller.side, action):
            return permissions.Answer(permissions.YES, "instruction")
        if self._own_mail(caller.side, action) and self._mail.may_confirm(caller.principal, caller.party):
            return permissions.Answer(permissions.YES, self._carriers[action].CONFIRMED)
        if caller.side in ("recipient", "counterparty") or (self._complains(action) and other is None):    # whoever complains, the owner decides
            return permissions.Answer(permissions.ASK, "asks-the-owner")
        if caller.principal.actor_type != "agent":                     # a person with a lesser role
            return self._unless_it_needs_more(caller, action, params) or permissions.Default().decide(permissions.Ask(caller.principal.entity_id, self._owner, action, other, workflow_id))
        return self._unless_it_needs_more(caller, action, params) or self._decider.decide(permissions.Ask(caller.principal.entity_id, self._owner, action, other, workflow_id))

    def _authorized(self, caller, row):
        """May this agent decide this request for the owner?"""
        carrier = self._carriers.get(row["action"])
        return bool(carrier) and caller.side == "helper" and caller.principal.entity_id != row["asker"] and (
            carrier.needs in self._svc.held_decisions(caller.principal, self._owner)) and not _person_only(carrier, json.loads(row["parameters"]))

    def _unless_it_needs_more(self, caller, action, params):
        """A yes lets nobody do what their role does not allow, so an action that this caller could not carry out goes to the owner."""
        carrier = self._carriers.get(action)
        if carrier and (carrier.needs not in self._svc.held_decisions(caller.principal, self._owner) or (
                caller.principal.actor_type != "human" and _person_only(carrier, params))):
            return permissions.Answer(permissions.ASK, "needs-the-owner")
        return None

    # ------------------------------------------------------------------ a limit from the public form (limit_form.py)
    @property
    def limits(self):
        return self._limits

    def limit_address(self, identifier: str, source: str) -> str:
        """Limits the use of sensitive information for one address, by its internal id. Its party is the address: nobody signs in as that, so
        nobody can withdraw it through the API. Repeating it changes nothing, and finishes what a crash left half done. source: the FormSubmitted."""
        held = self._limits.sensitive(identifier)
        if held:
            request_id = held["request"]
        else:
            log_key = f"limit-form-request:{identifier}:{self._limits.times_lifted(identifier)}"
            if not self._svc.find_logged(log_key, principal=self._system):
                self._svc.process_event({"type": "RequestRecorded", "idempotency_key": log_key, "actor_type": "system", "actor": self._system.entity_id,
                                         "acted_for": self._owner, "identifier": identifier, "evidence": {
                                             "kind": self._limits.ACTION, "direction": "to-owner", "channel": "form", "waitingOn": "nobody", "sourceEventId": source}},
                                        principal=self._system)
            logged = self._svc.find_logged(log_key, principal=self._system)
            request_id = logged["event_id"]
            self._store(logged, Caller("counterparty", identifier, self._system, False),
                        {"action": self._limits.ACTION, "parameters": {"sensitiveInformation": True}}, "", None)
        self._take_effect(request_id, self._items.get(f"REQ#{request_id}", "-"))
        return request_id

    def withdraw_address(self, identifier: str) -> None:
        """Takes back every such limit for the address. Whoever calls this has made sure that the address answered."""
        while held := self._limits.sensitive(identifier):
            request_id = held["request"]
            row = self._items.get(f"REQ#{request_id}", "-")
            if self._now(row, self._steps(request_id))[0] != "withdrawn":
                self._step(request_id, row, "withdrawn", "nobody", "counterparty")
            self._limits.lift(request_id, identifier)

    # ------------------------------------------------------------------ agreements
    def agreement_in_force(self, entity: str, kind: str):
        """The request-id of the newest agreement of this kind (requests.agreementKinds) with this TrustedSender that is in force, or None. A person of each side
        has to have agreed: whoever accepts one is a person, and one that their agent proposed on its own does not count, nor one of the Host's agents
        that went out without the Host's word."""
        for request_id in sorted((r["sk"].split("#", 1)[1] for r in self._items.query(f"PARTY#{entity}", "REQ#")), reverse=True):
            row = self._items.get(f"REQ#{request_id}", "-")
            if not row or row["action"] != "ProposeAgreement" or json.loads(row["parameters"]).get("kind", "other") != kind:
                continue
            steps = self._steps(request_id)
            if not steps or steps[-1]["status"] != "accepted" or steps[-1]["by"] not in ("owner", "counterparty"):
                continue
            if row.get("by_agent") is not False and not (row["side"] == "helper" and any(s["by"] == "owner" for s in steps)):
                continue
            until = steps[-1].get("valid_until")
            if until is None or _ms(until) > self._clock():
                return request_id
        return None

    # ------------------------------------------------------------------ carrying out
    @staticmethod
    def _carried(do, *args):
        try:
            return do(*args)
        except carry_out.NotDone as e:
            raise Refused(e.status, e.code, e.message) from None

    def _finish(self, request_id, row, principal):
        """Does it, and only then says so. Nothing to do for an action without a carrier."""
        carrier = self._carriers.get(row["action"])
        if carrier:
            source = self._carried(carrier.run, row["action"], json.loads(row["parameters"]), request_id, principal)
            self._step(request_id, row, "done", "nobody", "rule", source=source)

    def _store(self, logged, caller, body, digest, other):
        request_id, ev = logged["event_id"], logged["evidence"]
        row = {"action": body["action"], "parameters": json.dumps(body.get("parameters", {}), ensure_ascii=False), "obo": body.get("obo"),
               "digest": digest, "side": caller.side, "party": caller.party, "asker": caller.principal.entity_id,
               "by_agent": caller.principal.actor_type != "human",
               "other": other, "to": body.get("to"), "asked": "counterparty" if other else "owner",
               # waiting on nobody means that an answer was to follow at once; until it is stored, the owner has it
               "waiting_on": "owner" if ev["waitingOn"] == "nobody" else ev["waitingOn"],
               "due_at": ev.get("dueAt"), "recorded_at": logged["recorded_at"]}
        rows = [(f"REQ#{request_id}", "-", row)]
        rows += [(f"PARTY#{who}", f"REQ#{request_id}", {}) for who in sorted({self._owner, caller.party, *([other] if other else [])})]
        try:
            self._items.put(*rows, new=True)
        except Exists:                                                 # another try at the same request stored it first
            pass
        return self._items.get(f"REQ#{request_id}", "-")

    # ------------------------------------------------------------------ answering
    def answer(self, caller: Caller, request_id: str, status: str, reason: str | None = None, valid_until: str | None = None) -> dict:
        row, steps = self._load(caller, request_id)
        now, waiting = self._now(row, steps)
        ending = status in complaints.FINAL and self._holds(row)
        if ending and caller.side == "helper":
            raise Refused(403, "person_needed", "this complaint holds mail, and only the owner in person decides about that")
        if self._holds(row) and now in complaints.FINAL:               # said before; finishes what a crash may have left
            self._complaints.ends(request_id, json.loads(row["parameters"]), now)
        if not caller.may_write:
            raise Refused(403, "forbidden", "this role can read requests, not answer them")
        if status == "withdrawn":
            allowed = (caller.party == row["party"] and caller.side != "helper") or caller.principal.entity_id == row["asker"]
            if row["action"] == "ProposeAgreement" and now == "accepted":   # either side can end an agreement at any time
                allowed = allowed or caller.side == "owner" or caller.party == row.get("other")
        else:                                                          # only the owner in person answers for the owner
            asked = "counterparty" if row["asked"] == "counterparty" and waiting != "owner" else "owner"
            allowed = (caller.side == "owner" or self._authorized(caller, row)) if asked == "owner" else caller.party == row.get("other")
        if not allowed:
            raise Refused(403, "not_yours_to_answer", "the side that was asked decides; the side that asked can only withdraw")
        if row["action"] == "ProposeAgreement" and status in ("accepted", "done") and caller.principal.actor_type != "human":
            raise Refused(403, "person_needed", "an agent can propose an agreement, and only a person accepts one")          # on either side (maintainer)
        instruction = self._instructs(row["side"], row["action"])
        if instruction and status != "withdrawn":
            raise Refused(409, "not_a_question", "a TrustedSender's limit on reaching them is an instruction: it is in force until they withdraw it")
        if instruction and now == "withdrawn":                         # said before; ends what a crash may have left in force
            self._limits.lift(request_id, row["party"])
            return self._view(caller, request_id)
        if status not in self._statuses[now]["next"] or status == "expired":
            raise Refused(409, "wrong_status", f"a request that is {now} cannot become {status}")
        if status == "refused" and not (reason or "").strip():
            raise Refused(400, "reason_needed", "a refusal needs a reason")
        if row["action"] in PLACEHOLDERS and status in ("accepted", "done"):
            raise Refused(409, "not_built", "deletion has no workflow yet, so nobody can agree to it here")
        if valid_until is not None and not (status == "accepted" and row["action"] == "ProposeAgreement"):
            raise Refused(400, "invalid_request", "validUntil belongs to an accepted agreement")
        if status == "done" and row["action"] in self._carriers:       # it is done when it has been done, not when somebody says so
            self._finish(request_id, row, caller.principal)
            return self._view(caller, request_id)
        passes_on = status == "accepted" and row["asked"] == "counterparty" and waiting == "owner"
        if passes_on:                                                  # the owner let a helper's request go out
            status, waiting = "acknowledged", "counterparty"
        elif status == "accepted":
            waiting = "nobody" if row["action"] == "ProposeAgreement" or row["action"] in OWN_SYSTEM else row["asked"]
        elif status != "acknowledged":
            waiting = "nobody"
        self._step(request_id, row, status, waiting, "owner" if caller.party == self._owner else "counterparty", None, reason, valid_until,
                   by_agent=caller.principal.actor_type == "agent")
        if status == "accepted":
            self._finish(request_id, row, caller.principal)
        if instruction:
            self._limits.lift(request_id, row["party"])
        if ending:                                                     # after it is logged: whatever fails in between, the mail stays held
            self._complaints.ends(request_id, json.loads(row["parameters"]), status)
        return self._view(caller, request_id)

    def _step(self, request_id, row, status, waiting, by, code=None, reason=None, valid_until=None, by_agent=False, source=None):
        steps = self._steps(request_id)
        before, _ = self._now(row, steps)
        evidence = {"requestEventId": request_id, "fromStatus": before, "toStatus": status, "waitingOn": waiting,
                    "decidedBy": "agent" if by_agent else by}
        if reason or code:                                             # wording stays out of the log
            evidence["reason"] = code or "see-request"
        if valid_until:
            evidence["validUntil"] = valid_until
        if source:
            evidence["sourceEventId"] = source                         # the event of the change itself
        step = f"{len(steps) + 1:04d}"
        try:
            self._svc.process_event({"type": "RequestStatusChanged", "idempotency_key": f"request:{request_id}:{step}", "actor_type": "system",
                                     "actor": self._system.entity_id, "acted_for": self._owner,
                                     **({"identifier": row["party"]} if row["party"].startswith("idn_") else {"subject": row.get("other") or row["party"]}),
                                     "evidence": evidence}, principal=self._system)
        except tss.IdempotencyConflict:
            raise Refused(409, "already_answered", "somebody else answered at the same moment; read the request again") from None
        self._put_step(request_id, step, self._logged_step(request_id, step), reason)

    def _logged_step(self, request_id, step):
        return self._svc.find_logged(f"request:{request_id}:{step}", principal=self._system)

    def _put_step(self, request_id, step, logged, reason=None):
        ev = logged["evidence"]
        try:
            self._items.put((f"REQ#{request_id}", f"STEP#{step}", {
                "status": ev["toStatus"], "waiting_on": ev["waitingOn"], "by": ev["decidedBy"], "reason": reason or ev.get("reason"),
                "valid_until": ev.get("validUntil"), "at": logged["recorded_at"], "event_id": logged["event_id"],
                "source": ev.get("sourceEventId")}), new=True)
        except Exists:
            pass

    # ------------------------------------------------------------------ reading
    def _steps(self, request_id):
        steps = self._items.query(f"REQ#{request_id}", "STEP#")
        missed = self._logged_step(request_id, f"{len(steps) + 1:04d}")
        if missed:                                                     # logged, and the write after it never happened
            self._put_step(request_id, f"{len(steps) + 1:04d}", missed)
            steps = self._items.query(f"REQ#{request_id}", "STEP#")
        return steps

    @staticmethod
    def _now(row, steps):
        return (steps[-1]["status"], steps[-1]["waiting_on"]) if steps else ("open", row["waiting_on"])

    def _load(self, caller, request_id):
        """The same answer for a request that does not exist and one that is not the caller's to see."""
        row = self._items.get(f"REQ#{request_id}", "-")
        if row and (caller.side in ("owner", "helper") or caller.party == row["party"]):
            return row, self._steps(request_id)
        if row and caller.party == row.get("other"):
            steps = self._steps(request_id)
            # a helper's request that the owner has not let out yet, or never did, was not sent to anyone
            if "counterparty" in (row["waiting_on"], *(step["waiting_on"] for step in steps)):
                return row, steps
        raise Refused(404, "not_found", "no such request")

    def visible(self, principal, party: str, request_id: str) -> bool:
        """Whether somebody would get this request if they asked for it."""
        try:
            self._load(self.caller(principal, party), request_id)
            return True
        except Refused:
            return False

    def get(self, caller: Caller, request_id: str) -> dict:
        return self._view(caller, request_id)

    def _view(self, caller, request_id):
        row, steps = self._load(caller, request_id)
        status, waiting = self._now(row, steps)
        last = steps[-1] if steps else {}
        out = {"requestId": request_id, "action": row["action"], "status": status, "waitingOn": waiting,
               "parameters": json.loads(row["parameters"]), "askedBy": "owner" if row["side"] in ("owner", "helper") else row["side"],
               "recordedAt": row["recorded_at"], "events": [request_id] + [e for s in steps for e in (s.get("source"), s["event_id"]) if e],
               "history": [{"status": s["status"], "at": s["at"], "by": s["by"], **({"reason": s["reason"]} if s.get("reason") else {})} for s in steps]}
        outcome = {"accepted": "pending", "done": "applied", "refused": "rejected"}.get(status)
        if status == "accepted" and (row["action"] == "ProposeAgreement" or self._instructs(row["side"], row["action"])):
            outcome = "applied"
        optional = {"outcome": outcome, "reason": last.get("reason"), "validUntil": last.get("valid_until"), "dueAt": row.get("due_at"),
                    "obo": row.get("obo"), "to": row.get("to")}
        return {**out, **{k: v for k, v in optional.items() if v}}

    def list(self, caller: Caller, waiting_on=None, status=None, action=None) -> dict:
        """The newest first, without parameters or history: read one request for those."""
        ids = sorted((r["sk"].split("#", 1)[1] for r in self._items.query(f"PARTY#{caller.party}", "REQ#")), reverse=True)
        found, more = [], False
        for request_id in ids:
            try:
                view = self._view(caller, request_id)
            except Refused:
                continue
            if all(want is None or view[field] == want for field, want in (("waitingOn", waiting_on), ("status", status), ("action", action))):
                if len(found) == MAX_LISTED:
                    more = True
                    break
                found.append({k: v for k, v in view.items() if k not in ("parameters", "history", "events")})
        return {"items": found, "more": more}
