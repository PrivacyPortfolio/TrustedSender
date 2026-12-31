"""sign_in_tickets: what lets somebody who reads the mail of their registered address set up a sign-in (sign_in.py). It works once. The one from
confirming the address lasts half an hour; one that was asked for by mail (sign_in_link.py) may also replace a sign-in that was lost. A module of its own, because the registration Lambda makes them and has no library for passkeys."""
import hashlib
import secrets
import time

import registry as rg

LIFETIME_S = 30 * 60


class Refused(Exception):
    """The reason is for the log. Whoever asked only hears that it did not work."""


def digest(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


class Tickets:
    """In the registry's table. Only the hash of a ticket is kept."""

    def __init__(self, items, clock=time.time):
        self._items, self._now = items, clock

    def make(self, tsid: str, again: bool = False, seconds: int = LIFETIME_S) -> str:
        """again: it may replace a sign-in that is already there."""
        ticket = secrets.token_urlsafe(32)
        self._items.put((f"SIGNIN#{digest(ticket)}", "-", {"trusted_sender_id": tsid, "again": again, "expires_at": str(int(self._now()) + seconds)}), new=True)
        return ticket

    def whose(self, ticket) -> str:
        return self.row(ticket)["trusted_sender_id"]

    def row(self, ticket) -> dict:
        row = self._items.get(f"SIGNIN#{digest(str(ticket))}", "-")
        if not row or self._now() >= int(row["expires_at"]) or self._items.get(f"SIGNIN#{digest(str(ticket))}", "USED"):
            raise Refused("ticket")
        return row

    def use(self, ticket) -> None:
        try:
            self._items.put((f"SIGNIN#{digest(str(ticket))}", "USED", {"at": str(int(self._now()))}), new=True)
        except rg.Exists:
            raise Refused("ticket") from None
