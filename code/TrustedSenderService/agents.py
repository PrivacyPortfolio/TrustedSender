"""agents: a person approves the agents that act for them, says how far each may go, and removes them.

An agent makes a key pair, keeps the private half and gives the person the public one. The person, signed in, approves it here and gives the agent
its id. From then on the agent gets its tokens at /oauth/token by itself (oauth_tokens.py). The person's sign-in is the second factor.

    read      activity, preferences and limits                                  role viewer,  scope preferences:read
    manage    also the registered addresses, setting preferences and requests   role manager, scopes preferences:read and preferences:write
    none      removed, at once and for good. To have it back, approve it again

Only a person decides this, for the Entity they signed in for, and never beyond what they hold themselves: no level reaches the Host's mail
policy, and neither role may add anybody. The Host in person approves the Host's agents in the same way. Each change is logged twice where the
party it concerns sees it: RepresentativeChanged by the person, ClientChanged by the System. Nothing works that is not listed first.

For three days after a lost sign-in was given again (sign_in.py) no agent can be approved or allowed more. Less, and removing one, always works."""
import idmint
import trusted_sender_service as tss
from oauth_clients import Client, StaleClient
from onboarding import OnboardingError, validate_public_jwk

LEVELS = {"read": ("viewer", ["preferences:read"]), "manage": ("manager", ["preferences:read", "preferences:write"])}
MAX_AGENTS = 10
MAX_NAME = 60


class Refused(Exception):
    def __init__(self, status: int, code: str, message: str):
        super().__init__(code)
        self.status, self.code, self.message = status, code, message


class Agents:
    def __init__(self, service, items, clients, reps, owner: str, system: str, clock_ms, directory=None):
        """items: where requests are kept. clients: an oauth_clients.ClientStore. reps: the store of roles, with roles, add and end."""
        self._svc, self._items, self._clients, self._reps = service, items, clients, reps
        self._owner, self._system, self._now, self._directory = owner, tss.Principal(system, "system"), clock_ms, directory

    # ------------------------------------------------------------------ reading
    def read(self, principal, entity: str, trusted_sender: str | None = None) -> dict:
        if "view-activity" not in self._svc.held_decisions(principal, entity):
            raise Refused(403, "forbidden", "no role held for this Entity allows this")
        if trusted_sender is not None:
            if entity != self._owner:
                raise Refused(403, "forbidden", "only the owner's side names a TrustedSender")
            if self._directory is None:
                raise Refused(503, "registry_unavailable", "this deployment cannot look up TrustedSenders")
            try:
                entity = self._directory.entity_of(trusted_sender)
            except KeyError:
                raise Refused(404, "unknown_trusted_sender", "no such trusted-sender-id") from None
        found = ((row, self._clients.get(row["sk"])) for row in self._items.query(f"AGENTS#{entity}", "ent_"))
        return {"agents": [self._shown(row, client) for row, client in found if client]}      # without a client the approval was not finished

    @staticmethod
    def _shown(row, client) -> dict:
        return {"agentId": client.entity_id, "name": row["name"], "access": Agents._access(client), "approvedAt": tss._iso(client.created_at_ms)}

    @staticmethod
    def _access(client) -> str:
        return "none" if client.status == "revoked" else "manage" if "preferences:write" in client.scopes else "read"

    # ------------------------------------------------------------------ deciding
    def _decides(self, principal, entity):
        if principal.actor_type != "human":
            raise Refused(403, "a_person_decides", "only a person approves, changes or removes an agent")
        if "manage-representatives" not in self._svc.held_decisions(principal, entity):
            raise Refused(403, "forbidden", "no role held for this Entity allows this")

    def _not_just_recovered(self, principal):
        client = self._clients.get(principal.entity_id)
        until = client.held_until_ms() if client else 0
        if self._now() < until:
            raise Refused(403, "recently_recovered", f"this sign-in was given again a short while ago. Until {tss._iso(until)} no agent can be approved or allowed more")

    def approve(self, principal, entity: str, key, access: str = "read", name: str = "") -> dict:
        self._decides(principal, entity)
        if not isinstance(access, str) or access not in LEVELS:
            raise Refused(400, "invalid_request", "access must be read or manage")
        if not isinstance(name, str) or len(name) > MAX_NAME or not (name == "" or name.isprintable()):
            raise Refused(400, "invalid_request", f"name is a text of up to {MAX_NAME} characters")
        if isinstance(key, dict) and {"d", "p", "q", "k"} & set(key):
            raise Refused(400, "private_key", "this is a private key, which nobody but the agent may have. Do not use it any more: make a new pair and send the public half")
        try:
            kid, alg = validate_public_jwk(key)
        except OnboardingError as e:
            raise Refused(400, e.code, str(e)) from None
        rows = [(row, self._clients.get(row["sk"])) for row in self._items.query(f"AGENTS#{entity}", "ent_")]
        for row, client in rows:
            if row["kid"] == kid and client and client.status != "revoked":
                if self._access(client) != access:
                    raise Refused(409, "already_approved", "this key is already approved with another access: change that instead")
                return self._shown(row, client)                        # asked twice: one agent
        self._not_just_recovered(principal)
        if sum(1 for _, client in rows if client and client.status != "revoked") >= MAX_AGENTS:
            raise Refused(409, "too_many_agents", f"up to {MAX_AGENTS} agents: remove one first")
        begun = next((row for row, client in rows if row["kid"] == kid and client is None), None)
        agent = begun["sk"] if begun else idmint.mint_entity_id()
        role, scopes = LEVELS[access]
        row = {"sk": agent, "name": name, "kid": kid}
        self._items.put((f"AGENTS#{entity}", agent, {"name": name, "kid": kid}))
        self._log(principal, entity, agent, f"approved:{access}", role, "added", "onboarded", kid, scopes)
        for other, _ in LEVELS.values():                               # what an attempt that was not finished may have left
            if other != role:
                self._reps.end(agent, entity, other, self._now())
        self._hold(agent, entity, role)
        client = Client(entity_id=agent, acted_for=entity, actor_type="agent", status="active", scopes=list(scopes), approved_by=principal.entity_id,
                        keys={kid: {"jwk": {k: key[k] for k in ("kty", "crv", "x", "y") if k in key}, "alg": alg, "added_at_ms": self._now(), "revoked_at_ms": None}},
                        created_at_ms=self._now())
        self._clients.create(client)                                   # last: it can do nothing until this is there
        return self._shown(row, client)

    def change(self, principal, entity: str, agent: str, access: str) -> dict:
        self._decides(principal, entity)
        if not isinstance(access, str) or access not in (*LEVELS, "none"):
            raise Refused(400, "invalid_request", "access must be read, manage or none")
        row, client = self._items.get(f"AGENTS#{entity}", agent), self._clients.get(agent)
        if not row or client is None or client.acted_for != entity:
            raise Refused(404, "unknown_agent", "no such agent")
        now = self._access(client)
        kid = next(iter(client.keys))
        if access == "none":
            if now == "none" and not self._reps.roles(agent, entity, self._now()):
                return self._shown(row, client)                        # it was done, and all of it
            if now != "none":
                client.status = "revoked"
                self._save(client)                                     # first: whatever fails after this, it is out
            self._log(principal, entity, agent, "removed", LEVELS["manage" if "preferences:write" in client.scopes else "read"][0], "removed", "removed", kid, [])
            for role, _ in LEVELS.values():
                self._reps.end(agent, entity, role, self._now())
        elif now == "none":
            raise Refused(409, "removed", "this agent was removed. Approve it again to have it back")
        elif now != access:
            if access == "manage":
                self._not_just_recovered(principal)
            role, scopes = LEVELS[access]
            self._log(principal, entity, agent, f"{access}:{client.version}", role, "role-changed", "scopes-changed", kid, scopes)
            self._hold(agent, entity, role)
            self._reps.end(agent, entity, LEVELS[now][0], self._now())
            client.scopes = list(scopes)
            self._save(client)                                         # last, so that a second try finishes one that stopped
        return self._shown(row, client)

    # ------------------------------------------------------------------ internals
    def _hold(self, agent, entity, role):
        if role not in self._reps.roles(agent, entity, self._now()):
            self._reps.add(agent, entity, role, self._now())

    def _save(self, client):
        try:
            self._clients.save(client)
        except StaleClient:
            raise Refused(409, "at_the_same_time", "somebody changed this agent at the same time; look again") from None

    def _log(self, principal, entity, agent, step, role, change, client_change, kid, scopes):
        self._svc.process_event({"type": "RepresentativeChanged", "idempotency_key": f"agent:{agent}:{step}:{principal.entity_id}", "actor_type": principal.actor_type,
                                 "actor": principal.entity_id, "acted_for": entity, "subject": agent, "evidence": {"role": role, "change": change}}, principal=principal)
        self._svc.process_event({"type": "ClientChanged", "idempotency_key": f"agent-client:{agent}:{step}", "actor_type": "system", "actor": self._system.entity_id,
                                 "acted_for": entity, "subject": agent,
                                 "evidence": {"change": client_change, "clientId": agent, "keyId": kid, "scopes": sorted(scopes)}}, principal=self._system)
