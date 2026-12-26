"""The DNS questions the checks ask, in one small class so tests can replace it. Needs dnspython (already required by
EmailAnalysis). Only created when --live is given: a lookup tells the sender's name servers that someone is looking."""
from __future__ import annotations


class DnsError(Exception):
    """A lookup that failed in a way that says nothing about the record: timeout, refused, no resolver."""


class Dns:
    def __init__(self, timeout: float = 5.0):
        try:
            import dns.resolver
        except ImportError as exc:
            raise DnsError("dnspython is not installed") from exc
        self._mod = dns.resolver
        self._r = dns.resolver.Resolver()
        self._r.timeout, self._r.lifetime = timeout, timeout * 2

    def _ask(self, name: str, rtype: str):
        try:
            return list(self._r.resolve(name, rtype))
        except self._mod.NXDOMAIN:
            return None
        except self._mod.NoAnswer:
            return []
        except Exception as exc:
            raise DnsError(type(exc).__name__) from exc

    def txt(self, name: str):
        """List of TXT records (each joined), [] if the name has none, None if the name does not exist."""
        found = self._ask(name, "TXT")
        return None if found is None else ["".join(s.decode("utf-8", "replace") for s in r.strings) for r in found]

    def a_records(self, name: str) -> list[str]:
        """IPv4 addresses only, which is what the SPF exists mechanism asks for."""
        return [r.address for r in self._ask(name, "A") or []]

    def addrs(self, name: str) -> list[str]:
        out = []
        for rtype in ("A", "AAAA"):
            out += [r.address for r in self._ask(name, rtype) or []]
        return out

    def mx(self, name: str) -> list[str]:
        return [str(r.exchange).rstrip(".") for r in self._ask(name, "MX") or []]

    def has_ds(self, name: str) -> bool:
        """Does the parent zone hold a DS record, which is what makes a signed zone count?"""
        return bool(self._ask(name, "DS"))

    def dkim_txt(self, name, timeout=5) -> bytes:
        """The shape dkimpy's dnsfunc wants: one record's bytes."""
        found = self.txt(name.decode() if isinstance(name, bytes) else name)
        if not found:
            raise DnsError("no key record")
        return found[0].encode()
