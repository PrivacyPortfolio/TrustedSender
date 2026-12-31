"""registered_addresses: the addresses linked to one TrustedSender, for that TrustedSender and for the Host who keeps them.

The registry finds an address by its keyed hash, which nobody can turn back. What a TrustedSender registered is theirs to see and to
correct, so an encrypted copy is kept beside their registration (registry.py), and opened only here.

The caller's sign-in decides whose addresses they get. The Host's side, which answers for the data, can name one TrustedSender; a
TrustedSender gets its own and never learns that somebody else has the same address, such as a provider's. An address that the System
only found is a guess, maybe somebody else's, so the Host's side alone sees it. Needs the decision declare-sender: whoever may only
look at activity gets no addresses. Every reading is logged as RecordAccessed in the list of the TrustedSender it is about, without an
address, and if that cannot be logged nothing is shown.

KmsSeal keeps the copy with a KMS key of its own. Registration can only encrypt with it and the API can only decrypt. Not run against AWS yet."""
import base64

import trusted_sender_service as tss


class CannotOpen(Exception):
    pass


class KmsSeal:
    """The trusted-sender-id is bound to the copy, so one that is moved to another TrustedSender does not open."""

    def __init__(self, kms, key_id: str):
        self._kms, self._key = kms, key_id

    def seal(self, address: str, tsid: str) -> str:
        blob = self._kms.encrypt(KeyId=self._key, Plaintext=address.encode(), EncryptionContext={"trusted-sender": tsid})["CiphertextBlob"]
        return base64.b64encode(blob).decode()

    def open(self, sealed: str, tsid: str) -> str:
        try:
            return self._kms.decrypt(KeyId=self._key, CiphertextBlob=base64.b64decode(sealed), EncryptionContext={"trusted-sender": tsid})["Plaintext"].decode()
        except self._kms.exceptions.InvalidCiphertextException as e:
            raise CannotOpen("this copy is not that TrustedSender's") from e


class MemorySeal:
    """For tests and examples. It keeps the addresses itself and hands out a number."""

    def __init__(self):
        self._kept = []

    def seal(self, address, tsid):
        self._kept.append((address, tsid))
        return f"sealed-{len(self._kept) - 1}"

    def open(self, sealed, tsid):
        address, whose = self._kept[int(sealed.removeprefix("sealed-"))]
        if whose != tsid:
            raise CannotOpen("this copy is not that TrustedSender's")
        return address


class Refused(Exception):
    def __init__(self, status: int, code: str, message: str):
        super().__init__(code)
        self.status, self.code, self.message = status, code, message


class RegisteredAddresses:
    def __init__(self, service, registry, owner: str, system: str, clock_ms):
        """registry: a registry.Registry with a seal."""
        self._svc, self._registry, self._owner, self._system, self._clock = service, registry, owner, tss.Principal(system, "system"), clock_ms

    def read(self, principal, entity: str, trusted_sender: str | None = None) -> dict:
        if "declare-sender" not in self._svc.held_decisions(principal, entity):
            raise Refused(403, "forbidden", "no role held for this Entity allows this")
        host = entity == self._owner
        if trusted_sender is not None and not host:
            raise Refused(403, "forbidden", "only the owner's side names a TrustedSender")
        if trusted_sender is None and host:
            raise Refused(400, "invalid_request", "say which trusted_sender")
        if host:
            tsid = trusted_sender
        else:
            tsid = self._registry.registration_of(entity)
        try:
            whose = self._registry.entity_of(tsid)
        except KeyError:
            raise Refused(404, "unknown_trusted_sender", "no such trusted-sender-id" if host else "you have no registration here") from None
        self._svc.process_event({
            "type": "RecordAccessed", "idempotency_key": f"addresses-read:{principal.entity_id}:{whose}:{self._clock()}", "actor_type": "system",
            "actor": self._system.entity_id, "acted_for": whose, "subject": principal.entity_id,
            "evidence": {"recordKind": "registered-addresses", "readerType": principal.actor_type,
                         "readerSide": "host" if host else "self"}}, principal=self._system)
        return {"trustedSender": tsid, "addresses": [a for a in self._registry.addresses(tsid) if host or a["linkStatus"] != "found"]}
