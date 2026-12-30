"""The request-response schema must say what the dictionary says, and refuse what it does not allow."""
import json
import os
import unittest

import yaml

import support as s

try:
    import jsonschema
except ImportError:  # pragma: no cover
    jsonschema = None

FORMS = os.path.join(s.HERE, "..", "..", "..", "artifacts", "forms")
ID = "0192f0c0-0000-7000-8000-000000000000"


def load(*path):
    with open(os.path.join(*path), encoding="utf-8") as f:
        return json.load(f)


SCHEMA = load(FORMS, "trustedsender-request-response.schema.json")
D = load(s.HERE, "..", "..", "data-dictionary", "dictionary.source.json")
DEFS = SCHEMA["$defs"]


class AgreesWithTheDictionary(unittest.TestCase):
    def test_every_action_and_only_those(self):
        self.assertEqual(DEFS["action"]["enum"], list(D["actions"]))

    def test_every_action_has_exactly_its_parameters(self):
        for name, action in D["actions"].items():
            self.assertEqual(set(DEFS[name]["properties"]), set(action["params"]), name)
            self.assertFalse(DEFS[name]["additionalProperties"], name)

    def test_every_action_is_tied_to_its_parameters(self):
        tied = {r["if"]["properties"]["action"]["const"]: r["then"]["properties"]["parameters"]["$ref"] for r in DEFS["request"]["allOf"]}
        self.assertEqual(tied, {name: f"#/$defs/{name}" for name in D["actions"]})

    def test_statuses_and_outcomes(self):
        response = DEFS["response"]["properties"]
        self.assertEqual(response["status"]["enum"], list(D["requests"]["statuses"]))
        self.assertEqual(response["outcome"]["enum"], D["outcomes"])

    def test_the_message_carries_no_version_and_no_due_date(self):
        self.assertEqual(set(DEFS["request"]["properties"]), {"action", "parameters", "obo", "to"})
        self.assertEqual(set(DEFS["response"]["properties"]), {"requestId", "action", "status", "outcome", "reason", "events"})

    def test_shared_lists_are_the_shared_definitions(self):
        """The published file is made from the .src file by bundle_schema.py; this fails if one was changed alone."""
        common = load(FORMS, "common.defs.schema.json")["$defs"]
        source = load(FORMS, "trustedsender-request-response.src.schema.json")

        def inline(node):
            if isinstance(node, list):
                return [inline(n) for n in node]
            if not isinstance(node, dict):
                return node
            ref = node.get("$ref", "")
            rest = {k: inline(v) for k, v in node.items() if not (k == "$ref" and ref.startswith("common.defs"))}
            return {**common[ref.rsplit("/", 1)[1]], **rest} if ref.startswith("common.defs") else rest
        self.assertEqual(inline(source), SCHEMA)

    def test_the_contract_uses_this_schema(self):
        with open(os.path.join(s.HERE, "..", "trustedsender-preferences-api.yaml"), encoding="utf-8") as f:
            post = yaml.safe_load(f)["paths"]["/trusted-sender/action"]["post"]
        refs = [post["requestBody"]["content"]["application/json"]["schema"]["$ref"]]
        refs += [post["responses"][c]["content"]["application/json"]["schema"]["$ref"] for c in ("200", "202")]
        for ref, part in zip(refs, ("request", "response", "response")):
            path, fragment = ref.split("#")
            self.assertTrue(os.path.samefile(os.path.join(s.HERE, "..", path), os.path.join(FORMS, "trustedsender-request-response.schema.json")))
            self.assertEqual(fragment, f"/$defs/{part}")


@unittest.skipIf(jsonschema is None, "jsonschema is not installed")
class Validates(unittest.TestCase):
    def ok(self, part, message):
        return jsonschema.Draft202012Validator({"$defs": DEFS, "$ref": f"#/$defs/{part}"}).is_valid(message)

    def test_it_is_a_valid_schema(self):
        jsonschema.Draft202012Validator.check_schema(SCHEMA)

    def test_requests(self):
        ask = lambda action, **p: {"action": action, "parameters": p}
        good = [ask("LimitProcessing", channels=["email"], allIntermediaries=True),
                ask("LimitProcessing", sensitiveInformation=True), ask("BlockAddress", address="a@sender.example"), {"action": "AnalyzeMessage"},
                dict(ask("RequestTask", task="Renew"), obo="Example Org"),
                ask("FileComplaint", about="decision", event_id=ID, complaint="false-positive")]
        bad = {"no action": {"parameters": {}}, "unknown action": ask("Explode"), "two actions": {"action": ["LimitProcessing", "BlockAddress"]},
               "another action's parameter": ask("BlockAddress", address="a@sender.example", channels=["email"]),
               "needed parameter missing": ask("BlockAddress"), "no parameters": {"action": "BlockAddress"},
               "limit nothing": ask("LimitProcessing"), "unsubscribe is not a request": ask("Unsubscribe", channels=["email"]), "a version": dict(ask("RequestTask", task="x"), formVersion="0.1.0"),
               "a due date": dict(ask("RequestTask", task="x"), dueAt="2027-01-01"),
               "who is asking": dict(ask("RequestTask", task="x"), requester="ent_x"),
               "complaint of the wrong kind": ask("FileComplaint", about="message", event_id=ID, complaint="false-positive")}
        for message in good:
            self.assertTrue(self.ok("request", message), message)
        for why, message in bad.items():
            self.assertFalse(self.ok("request", message), why)

    def test_responses(self):
        base = {"requestId": ID, "action": "LimitProcessing", "status": "open"}
        self.assertTrue(self.ok("response", base))
        self.assertTrue(self.ok("response", dict(base, status="done", outcome="applied", events=[ID])))
        self.assertTrue(self.ok("response", dict(base, status="refused", reason="not yours to decide")))
        self.assertFalse(self.ok("response", dict(base, status="refused")), "a refusal needs a reason")
        self.assertFalse(self.ok("response", dict(base, outcome="failed")), "a failure needs a reason")
        self.assertFalse(self.ok("response", dict(base, status="maybe")))


if __name__ == "__main__":
    unittest.main()
