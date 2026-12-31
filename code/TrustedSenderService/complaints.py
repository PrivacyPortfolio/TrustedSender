"""complaints: what a FileComplaint does besides being recorded.

A phishing complaint about a message holds mail from the same address at once: what came before, that message, and what comes next. Nothing
from it is open to an agent while the complaint waits (message_state.py). Refused or withdrawn, it opens again. Done, it stays closed to
everyone, whoever complained (maintainer): no release and no allow list opens it. A person decides that, and can reopen the address if it was
a mistake (address_list.py). An agent of the Host can complain
and cannot end it, not even its own complaint. Any other complaint changes nothing while it waits.

A TrustedSender in good standing is never locked out (maintainer). If the From address is theirs, forged or not, the complaint holds and
closes that one message and nothing else. Only suspending the registration goes further (standing.py).

A TrustedSender can complain only about mail from an address that it confirmed as its own, such as mail that somebody forged.

This knows an address only as the registry's keyed hash, which the classify step stored with its decision."""
from carry_out import NotDone
from event_actions import unknown

OPENS, FINAL = ("refused", "withdrawn"), ("refused", "withdrawn", "done")


class Complaints:
    ACTION = "FileComplaint"

    def __init__(self, events, states, directory=None):
        """events: the event store. states: a message_state.MessageStates. directory: a registry.Directory, for TrustedSenders."""
        self._events, self._states, self._directory = events, states, directory

    @staticmethod
    def holds(params: dict) -> bool:
        return params["about"] == "message" and params["complaint"] == "phishing"

    def check(self, side: str, party: str, to, params: dict, record: dict) -> None:
        """Turns away what could not be kept, before anything is recorded. record: the event that it is about."""
        received = record["event_id"] if record["type"] == "EmailReceived" else record["evidence"].get("emailReceivedEventId")
        latest = self._states.latest(received)
        if side == "counterparty":
            if self._directory is None:
                raise NotDone(503, "registry_unavailable", "this deployment cannot look up TrustedSenders")
            decision = self._events.get(latest["event_id"]) if latest else None
            theirs = self._directory.registration_of(party)
            if not decision or not theirs or (decision["evidence"].get("trustedSenderId") != theirs and not self._states.is_mail_of(party, received)):
                raise unknown()
        if self.holds(params):
            if to is not None:                                         # who sent it is what is in doubt
                raise NotDone(400, "invalid_request", "a phishing complaint is for the Host to decide, so it is not sent to a TrustedSender")
            if latest is None or "sender" not in latest:
                raise NotDone(409, "undecided", "it is not known yet who sent this message; have it classified first")

    def begins(self, request_id: str, params: dict) -> None:
        """Doing it again changes nothing, also after it ended."""
        if self.holds(params):
            self._states.hold(params["event_id"], request_id)

    def ends(self, request_id: str, params: dict, status: str) -> None:
        if self.holds(params):
            (self._states.end_hold if status in OPENS else self._states.close)(params["event_id"], request_id)
