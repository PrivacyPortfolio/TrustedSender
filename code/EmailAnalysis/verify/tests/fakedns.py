"""A resolver that answers from a table, so no test touches the network."""
from dnsutil import DnsError


class FakeDns:
    def __init__(self, txt=None, addrs=None, mx=None, broken=(), ds=()):
        self.t, self.a, self.m, self.broken, self.asked = txt or {}, addrs or {}, mx or {}, set(broken), []
        self.ds = set(ds)

    def _guard(self, name):
        self.asked.append(name)
        if name in self.broken:
            raise DnsError("Timeout")

    def txt(self, name):
        self._guard(name)
        return self.t.get(name)

    def a_records(self, name):
        self._guard(name)
        return [a for a in self.a.get(name, []) if ":" not in a]

    def addrs(self, name):
        self._guard(name)
        return self.a.get(name, [])

    def mx(self, name):
        self._guard(name)
        return self.m.get(name, [])

    def has_ds(self, name):
        self._guard(name)
        return name in self.ds

    def dkim_txt(self, name, timeout=5):
        name = (name.decode() if isinstance(name, bytes) else name).rstrip(".")   # dkimpy asks with bytes and a final dot
        self._guard(name)
        found = self.t.get(name)
        if not found:
            raise DnsError("no key record")
        return found[0].encode()
