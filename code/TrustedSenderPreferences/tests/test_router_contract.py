"""The router and the OpenAPI file must agree: path, method, operationId and scope. A route added to one and not the
other fails here."""
import os
import re
import unittest

import yaml

import support as s
import app

YAML = os.path.join(s.HERE, "..", "trustedsender-preferences-api.yaml")
# Operations the contract lists that another Lambda serves. Moving one into the router means deleting its line here.
SERVED_ELSEWHERE = {("post", "/oauth/token"), ("post", "/trusted-sender/action"), ("get", "/trusted-sender/status/{sender_email}"),
                    ("post", "/unsubscribe")}


class ContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(YAML, encoding="utf-8") as f:
            cls.api = yaml.safe_load(f)
        cls.declared = {(m, p): o for p, ops in cls.api["paths"].items() for m, o in ops.items() if m in ("get", "put", "post", "delete", "patch")}

    def test_every_router_operation_is_in_the_contract_with_the_same_scope(self):
        for op in app.OPERATIONS:
            declared = self.declared.get((op.method.lower(), op.template))
            self.assertIsNotNone(declared, f"{op.method} {op.template} is not in the OpenAPI file")
            self.assertEqual(declared["operationId"], op.operation_id)
            scopes = [sc for requirement in declared["security"] for sc in requirement["clientAssertionOAuth"]]
            self.assertEqual(scopes, [op.scope])

    def test_every_contract_operation_is_routed_here_or_declared_elsewhere(self):
        routed = {(o.method.lower(), o.template) for o in app.OPERATIONS}
        unrouted = set(self.declared) - routed - SERVED_ELSEWHERE
        self.assertEqual(unrouted, set(), "in the OpenAPI file but not routed or listed in SERVED_ELSEWHERE")
        self.assertEqual(SERVED_ELSEWHERE - set(self.declared), set(), "SERVED_ELSEWHERE names an operation that is gone")

    def test_every_scope_a_route_needs_is_defined(self):
        defined = set(self.api["components"]["securitySchemes"]["clientAssertionOAuth"]["flows"]["clientCredentials"]["scopes"])
        self.assertLessEqual({o.scope for o in app.OPERATIONS}, defined)

    def test_the_contract_and_the_code_agree_on_the_idempotency_key(self):
        param = next(p for p in self.declared[("put", "/trusted-sender/policy/{kind}")]["parameters"] if p["name"] == "Idempotency-Key")
        pattern, limit = re.compile(param["schema"]["pattern"]), param["schema"]["maxLength"]
        for key in ("k1", "a" * 200, "a" * 201, "has space", "é", ""):
            in_contract = bool(pattern.fullmatch(key)) and 1 <= len(key) <= limit
            self.assertEqual(in_contract, bool(s.policy_routes._KEY.match(key)), repr(key))

    def test_the_contract_and_the_code_agree_on_kinds_and_error_shape(self):
        self.assertEqual(tuple(self.api["components"]["schemas"]["MailPolicyKind"]["enum"]), s.policy_routes.KINDS)
        self.assertEqual(s.policy_routes.KINDS, tuple(s.pa._KINDS))
        error = self.api["components"]["schemas"]["ErrorResponse"]["properties"]
        self.assertLessEqual({"status", "code", "message", "request_id"}, set(error))
        self.assertEqual(re.compile(self.api["components"]["schemas"]["EntityId"]["pattern"]).pattern, s.tss.FORMATS["entity-id"])

    def test_the_spec_schemas_accept_exactly_the_fields_the_code_accepts(self):
        schemas = self.api["components"]["schemas"]
        for kind, name in (("connection", "ConnectionPolicySpec"), ("handling", "HandlingPolicySpec"), ("addresses", "AddressPolicySpec")):
            self.assertEqual(set(schemas[name]["properties"]), set(s.pa._FIELDS[kind]), kind)


if __name__ == "__main__":
    unittest.main()
