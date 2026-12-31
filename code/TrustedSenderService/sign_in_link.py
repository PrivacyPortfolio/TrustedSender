"""sign_in_link: somebody lost their device, or never set up a sign-in, and asks for a link to do it again (sign_in.py).

request(address)   sends a link that works once, for an hour, to that address, if it is the contact address of an accepted registration.
                   Whoever asked learns nothing: the answer is the same for an address nobody knows. One message an hour for each address.

The link leads to any screen that hands the ticket behind '#ticket=' to passkey_sign_in.js. Opening it does nothing, because mail scanners open
links. Whoever reads the mailbox can use it, so what follows is limited: see sign_in.py. Nothing is sent from here: pass in send(message), as for
verification.py."""
import os
from datetime import datetime, timedelta, timezone

import idmint
import registry as rg
import sign_in_tickets
import stops
from verification import HERE, MADE_UP_HOST, RESEND_AFTER, _text, template_render

TEMPLATE = "template-sign-in-link-request@1.0.0.manifest.json"
LIFETIME = timedelta(hours=1)
MOST = 3                                                               # registrations with one contact address. More is not a person


class SignInLink:
    def __init__(self, registry, send, url: str, clock=lambda: datetime.now(timezone.utc), host=None, manifests=os.path.join(HERE, "..", "data-dictionary", "manifests")):
        self._registry, self._send, self._url, self._clock = registry, send, url, clock
        self._host, self._manifests = host or MADE_UP_HOST, manifests

    def due(self, address) -> list[str]:
        """The registrations that a link would be sent for now. Empty for any other address, and for one that got a message in the last hour."""
        try:
            held = [tsid for tsid in self._registry.registrations_of(address) if self._registry.status(tsid) == "accepted"] if isinstance(address, str) else []
        except ValueError:
            return []
        last = self._registry.items.get(f"IDN#{self._registry.find(address)}", "SSENT") if held else None
        return [] if last and _text(self._clock() - RESEND_AFTER) < last["at"] else held[:MOST]

    def request(self, address) -> int:
        """How many messages were handed to send()."""
        held = self.due(address)
        if not held:
            return 0
        self._registry.items.put((f"IDN#{self._registry.find(address)}", "SSENT", {"at": _text(self._clock())}))      # first: a failure must not open the way for a flood
        tickets, sent = sign_in_tickets.Tickets(self._registry.items, lambda: self._clock().timestamp()), 0
        manifest, template = template_render.load(os.path.join(self._manifests, TEMPLATE))
        for tsid in held:
            message_id = idmint.mint_event_id()[0]
            message = template_render.message(manifest, template, host=self._host, system={
                "R_resource_url": f"{self._url}#ticket={tickets.make(tsid, again=True, seconds=int(LIFETIME.total_seconds()))}",
                "M_message_uuid": message_id, "M_message_type": manifest["message_type"]})
            try:
                self._send({"to": rg.normalize_email(address), "message_id": message_id, **message})
                sent += 1
            except stops.Withheld:
                pass
        return sent
