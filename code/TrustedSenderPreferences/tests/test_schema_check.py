"""The small checker must agree with the jsonschema package on every message, and refuse a schema it does not understand."""
import unittest

import support as s  # noqa: F401 - sets the import path
import request_routes
import schema_check

try:
    import jsonschema
except ImportError:  # pragma: no cover
    jsonschema = None

DEFS = request_routes.DEFS
ID = "0192f0c0-0000-7000-8000-000000000000"
VALUES = ["", "x", "x" * 5000, "a@sender.example", "email", ID, "2027-01-31", "2027-02-31", "20270131", "2027-W04-7", 0, 1, True, None, [], ["email"], ["email", "email"],
          ["nope"], ["x" * 300], ["sender.example"], ["not a host"], {}, {"a": 1}, "message", "decision", "spam", "false-positive", "0" * 26,
          "idn_" + "0" * 26, ["rewards-passport"]]


def messages():
    yield from (None, [], "x", {}, {"action": 1}, {"action": "Explode"}, {"action": "AnalyzeMessage", "obo": ""}, {"action": "AnalyzeMessage", "to": "x"})
    for name in DEFS["action"]["enum"]:
        fields = DEFS[name]["properties"]
        yield {"action": name}
        for one in fields:
            for value in VALUES:
                base = {f: next((v for v in VALUES if not schema_check.errors(fields[f], v, DEFS)), None) for f in DEFS[name].get("required", [])}
                yield {"action": name, "parameters": {**base, one: value}}
        yield {"action": name, "parameters": {"other": 1}}
    for about in ("message", "decision"):
        for complaint in DEFS["FileComplaint"]["properties"]["complaint"]["enum"]:
            yield {"action": "FileComplaint", "parameters": {"about": about, "event_id": ID, "complaint": complaint}}


class SchemaCheck(unittest.TestCase):
    @unittest.skipIf(jsonschema is None, "jsonschema is not installed")
    def test_it_agrees_with_the_jsonschema_package(self):
        full = jsonschema.Draft202012Validator({"$defs": DEFS, "$ref": "#/$defs/request"}, format_checker=jsonschema.FormatChecker())
        seen = {True: 0, False: 0}
        for message in messages():
            want = full.is_valid(message)
            self.assertEqual(not schema_check.errors(DEFS["request"], message, DEFS), want, message)
            seen[want] += 1
        self.assertGreater(min(seen.values()), 50)

    def test_it_understands_every_keyword_the_schema_uses(self):
        for message in messages():
            schema_check.errors(DEFS["request"], message, DEFS)        # raises on one it does not know
        with self.assertRaises(ValueError):
            schema_check.errors({"multipleOf": 2}, 4, DEFS)
        with self.assertRaises(ValueError):
            schema_check.errors({"format": "ipv4"}, "x", DEFS)

    def test_one_of_means_exactly_one(self):
        rule = {"oneOf": [{"type": "string"}, {"minLength": 2}]}
        self.assertEqual([not schema_check.errors(rule, v, {}) for v in ("a", "ab", 5)], [True, False, True])

    def test_a_message_is_never_repeated_in_the_error(self):
        out = schema_check.errors(DEFS["request"], {"action": "BlockAddress", "parameters": {"address": "secret words", "secret-field": 1}}, DEFS)
        self.assertTrue(out)
        self.assertNotIn("secret", " ".join(out))


if __name__ == "__main__":
    unittest.main()
