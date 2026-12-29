"""template_render: who may fill in what. Names and addresses are made up."""
import contextlib
import io
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import template_render as tr

MANIFEST = {"message_type": "template:answer@1.2.0", "files": {"template": "t.html"},
            "keys": {"CP_org_name": "host", "CP_contact_email": "host", "R_resource_url": "system", "M_message_content": "agent"}}
PAGE = (b'<html><head><title>From {{CP_org_name}}</title><meta name="x-artifact" content="an-id"><style>p{}</style></head><body><!-- note --><h1>Hello</h1>\r\n'
        b'<p>{{ M_message_content }}</p><p><a title="{{CP_org_name}}" href="{{R_resource_url}}">Open</a> or <a href="{{R_resource_url}}">{{R_resource_url}}</a></p><p>{{CP_contact_email}}</p></body></html>')
HOST, SYSTEM, AGENT = {"CP_org_name": "A & B", "CP_contact_email": "me@host.example"}, {"R_resource_url": "https://host.example/r?a=1&b=2"}, {"M_message_content": "Your request is done."}


class Filling(unittest.TestCase):
    def render(self, page=PAGE, **kw):
        return tr.render(MANIFEST, page, **{"host": HOST, "system": SYSTEM, "agent": AGENT, **kw})

    def test_all_three_suppliers_and_the_plain_text(self):
        m = tr.message(MANIFEST, PAGE, host=HOST, system=SYSTEM, agent=AGENT)
        self.assertEqual(m["subject"], "From A & B")
        self.assertIn("A &amp; B", m["html"])
        self.assertEqual(m["text"], "Hello\n\nYour request is done.\n\nOpen: https://host.example/r?a=1&b=2 or https://host.example/r?a=1&b=2\n\nme@host.example\n")
        self.assertEqual({k: v for k, v in m["template"].items() if k != "templateSha256"}, {"templateId": "an-id", "templateVersion": "1.2.0"})

    def test_an_agent_can_fill_in_only_what_is_the_agents(self):
        for key in ("CP_org_name", "R_resource_url"):
            with self.assertRaisesRegex(tr.Refused, "not for the agent"):
                self.render(agent={**AGENT, key: "https://elsewhere.example"})
        with self.assertRaisesRegex(tr.Refused, "no place for CTP_contact_phone"):
            self.render(agent={**AGENT, "CTP_contact_phone": "+14085550123"})
        with self.assertRaisesRegex(tr.Refused, "unknown supplier"):
            self.render(anyone={})

    def test_nothing_is_half_filled_in(self):
        for missing in ({"host": {"CP_org_name": "x"}}, {"agent": {}}, {"agent": {"M_message_content": " "}}, {"agent": {"M_message_content": None}}):
            with self.assertRaisesRegex(tr.Refused, "no value"):
                self.render(**missing)
        with self.assertRaisesRegex(tr.Refused, "does not list"):
            self.render(PAGE + b"{{CP_domain}}")
        for code in (b"<script>'{{CP_org_name}}'</script>", b"<!-- {{CP_org_name}} -->"):
            with self.assertRaisesRegex(tr.Refused, "script"):
                self.render(PAGE + code)

    def test_a_value_is_text_and_cannot_become_anything_else(self):
        out = self.render(agent={"M_message_content": '<script>x</script>"onload="'})
        self.assertNotIn("<script>", out)
        self.assertNotIn('"onload', out)
        for bad in ("{{R_resource_url}}", "two\nlines", "two\r\nBcc: x@y.example", "x" * 2001, "a\u2028b"):
            with self.assertRaises(tr.Refused, msg=repr(bad)):
                self.render(agent={"M_message_content": bad})
        for bad in ("http://host.example", "javascript:alert(1)", 'https://x"y', "https://x y"):
            with self.assertRaises(tr.Refused, msg=bad):
                self.render(system={"R_resource_url": bad})
        for bad in ("nobody", "a@b.example, c@d.example", "<a@b.example>"):
            with self.assertRaises(tr.Refused, msg=bad):
                self.render(host={**HOST, "CP_contact_email": bad})

    def test_a_host_makes_its_own_page_from_the_command_line(self):
        manifest = os.path.join(os.path.dirname(tr.__file__), "..", "data-dictionary", "manifests", "page-registration@1.0.0.manifest.json")
        with tempfile.TemporaryDirectory() as tmp:
            values, out = os.path.join(tmp, "v.json"), os.path.join(tmp, "page.html")
            with open(values, "w", encoding="utf-8") as f:
                json.dump({**HOST, "CP_domain": "host.example", "CP_contact_phone": "for another template"}, f)
            args, said = ["--manifest", manifest, "--values", values, "--out", out, "--endpoint", "https://api.host.example/registrations"], io.StringIO()
            with contextlib.redirect_stdout(said), contextlib.redirect_stderr(said):
                self.assertEqual((tr.main(args), tr.main(args)), (0, 1))                 # it does not write over a page
            with open(out, encoding="utf-8") as f:
                page = f.read()
        self.assertIn('data-endpoint="https://api.host.example/registrations"', page)
        self.assertIn("Register as a TrustedSender with A &amp; B", page)
        self.assertNotIn("{{", page)


if __name__ == "__main__":
    unittest.main()
