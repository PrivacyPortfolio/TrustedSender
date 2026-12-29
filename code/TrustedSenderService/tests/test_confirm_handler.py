import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))  # the code under test
import confirm_handler as ch


class Only:
    """Accepts one token."""
    calls = 0

    def confirm(self, token, artifact_id=None):
        self.calls += 1
        self.page = artifact_id
        return token == "good"


def request(method, body=None):
    return {"requestContext": {"http": {"method": method}}, "body": body}


class Endpoint(unittest.TestCase):
    def call(self, method, body=None):
        self.v = Only()
        return ch.handle(request(method, body), self.v, "https://example.org")

    def test_post_confirms(self):
        r = self.call("POST", json.dumps({"token": "good"}))
        self.assertEqual((r["statusCode"], r["body"]), (200, '{"ok": true}'))
        self.assertEqual(r["headers"]["Access-Control-Allow-Origin"], "https://example.org")

    def test_which_page_it_was_is_passed_on(self):
        self.call("POST", json.dumps({"token": "good", "artifactId": "a"}))
        self.assertEqual(self.v.page, "a")

    def test_refusals_and_bad_bodies(self):
        for body in (json.dumps({"token": "bad"}), "not json", "[]", json.dumps({"token": 5}), "x" * 2000):
            self.assertEqual(self.call("POST", body)["statusCode"], 400)

    def test_only_post_reaches_verification(self):
        for method, status in (("GET", 405), ("OPTIONS", 204)):
            self.assertEqual(self.call(method)["statusCode"], status)
            self.assertEqual(self.v.calls, 0)


if __name__ == "__main__":
    unittest.main()
