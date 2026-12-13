import copy, io, json, os, re, shutil, subprocess, sys, tempfile, unittest
HERE = os.path.dirname(os.path.abspath(__file__)); ROOT = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))  # repo root
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))  # the code under test
import yoai_render as R

D = R.load_dictionary(os.path.join(ROOT, "code", "data-dictionary", "dictionary.source.json"))
PIN = D["dictionaryVersion"]
FORM = R.load_form(ROOT, "general-unsubscribe")
CTX = json.load(open(os.path.join(HERE, "fixtures", "ctx.json")))
SUB = json.load(open(os.path.join(HERE, "fixtures", "submission.general-unsubscribe.json")))
render = lambda t, data=None, ctx=CTX, form=FORM, d=D, pin=PIN, **kw: R.render_form(form, t, data or {}, ctx, d, pin, **kw)
def pdf_text(b):
    if not shutil.which("pdftotext"):  # part of Poppler, which pip does not install
        raise unittest.SkipTest("needs pdftotext")
    return subprocess.run(["pdftotext", "-layout", "-", "-"], input=b, capture_output=True).stdout.decode()

class Dictionary(unittest.TestCase):
    def test_keys_match_generated_file(self):
        gen = json.load(open(os.path.join(ROOT, "code", "data-dictionary", "generated-keys.json")))["keys"]
        self.assertEqual(sorted(R.generate_keys(D)), sorted(gen)); self.assertEqual(len(gen), 95)
    def test_pin_mismatch(self):
        with self.assertRaises(R.DictionaryMismatch): render("html", pin="2.0.1")
    def test_manifest_requirement(self):
        f = copy.deepcopy(FORM); f["manifest"]["requires"]["dictionary"] = "^3.0.0"
        with self.assertRaises(R.DictionaryMismatch): render("html", form=f)

class Placeholders(unittest.TestCase):
    def test_unresolved_fails(self):
        with self.assertRaises(R.UnresolvedPlaceholder): render("html", ctx={})
    def test_unknown_fails(self):
        f = copy.deepcopy(FORM); f["schema"]["description"] += " {{CP_nonsense}}"
        with self.assertRaises(R.UnknownPlaceholder): render("html", form=f)
    def test_role_restricted_key_unknown(self):
        f = copy.deepcopy(FORM); f["schema"]["description"] += " {{IP_caller_prior_phone}}"   # not generated for IP
        with self.assertRaises(R.UnknownPlaceholder): render("html", form=f)
    def test_ctx_field_conflict(self):
        with self.assertRaises(R.InvalidData): render("receipt_pdf", SUB, ctx={**CTX, "M_sent_date": "x"})
    def test_no_hardcoded_names(self):
        with open(os.path.join(HERE, "..", "yoai_render.py")) as fh: src = fh.read()
        for n in ("PrivacyPortfolio", "TrustedSender", "Paubox", "Example Sender"): self.assertNotIn(n, src)

class Html(unittest.TestCase):
    def setUp(self): self.r = render("html", action="https://api.example.invalid/u"); self.h = self.r.output
    def test_resolved_and_escaped(self):
        self.assertIn("Example Sender Org", self.h); self.assertNotIn("{{", self.h)
        x = render("html", ctx={**CTX, "CP_org_name": "<script>alert(1)</script>&"}).output
        self.assertNotIn("<script>alert(1)", x); self.assertIn("&lt;script&gt;", x)
    def test_fields(self):
        self.assertEqual(self.h.count('type="checkbox"'), 3)
        self.assertIn('name="formVersion" value="1.0.0"', self.h)
        self.assertNotIn('name="submittedAt"', self.h)                 # server-set, not on the form
        self.assertIn('name="unsubscribeToken"', self.h); self.assertIn('data-prefill="query:token"', self.h)
        self.assertRegex(self.h, r'<div class="field" hidden data-reveal-when-prefilled="1"><label for="f-unsubscribeToken"')
        self.assertNotIn('name="submitterEmail"', self.h)              # replaced by the combined input
    def test_trace(self):
        self.assertEqual(self.r.trace, [{"key": "CP_org_name", "source": "ctx", "where": "schema.description"}])
    def test_csp_hash_matches_script(self):
        import hashlib, base64
        s = re.search(r"<script>(.*)</script>", self.h, re.S).group(1)
        self.assertEqual(self.r.meta["script_csp_hash"], "sha256-" + base64.b64encode(hashlib.sha256(s.encode()).digest()).decode())
    def test_script_syntax(self):
        s = re.search(r"<script>(.*)</script>", self.h, re.S).group(1)
        p = tempfile.NamedTemporaryFile("w", suffix=".js", delete=False); p.write(s); p.close()
        r = subprocess.run(["node", "--check", p.name], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
    def test_deterministic(self): self.assertEqual(self.h, render("html", action="https://api.example.invalid/u").output)

class Receipt(unittest.TestCase):
    def test_content_and_masking(self):
        r = render("receipt_pdf", SUB); t = pdf_text(r.output)
        self.assertIn("j***@example.org", t); self.assertNotIn("jane.doe", t)
        self.assertIn("I do not want my information shared with AI Agents", t)
        self.assertIn("form:general-unsubscribe@1.0.0", t); self.assertIn(CTX["M_message_uuid"], t)
        self.assertNotIn("Telephone", t)                               # submitted values only
        self.assertEqual({x["key"]: x["source"] for x in r.trace},
            {"M_message_type": "field:formVersion", "M_message_uuid": "ctx:serverGenerated.submissionId", "M_sent_date": "field:submittedAt"})
    def test_token_hidden(self):
        t = pdf_text(render("receipt_pdf", {**SUB, "unsubscribeToken": "A" * 24}).output)
        self.assertNotIn("A" * 24, t); self.assertIn("[hidden]", t)
    def test_phone_masked(self):
        d = {k: v for k, v in SUB.items() if k != "submitterEmail"}; d["submitterPhone"] = "+14085550123"
        t = pdf_text(render("receipt_pdf", d).output); self.assertIn("+1******0123", t); self.assertNotIn("4085550123", t)
    def test_invalid_submissions(self):
        for bad in ({k: v for k, v in SUB.items() if k != "submitterEmail"},          # no identifier
                    {**SUB, "submitterEmail": "not-an-email"}, {**SUB, "reasons": ["bogus"]},
                    {**SUB, "submittedAt": "yesterday"}, {**SUB, "submittedAt": "2026-13-40T00:00:00Z"}):
            with self.assertRaises(R.InvalidData, msg=str(bad)): render("receipt_pdf", bad)
        with self.assertRaises(R.InvalidData): render("receipt_pdf", {**SUB, "extra": 1})
    def test_deterministic(self): self.assertEqual(render("receipt_pdf", SUB).output, render("receipt_pdf", SUB).output)

class Questions(unittest.TestCase):
    def test_portable_list(self):
        r = render("question_list"); qs = json.loads(r.output)["questions"]
        self.assertEqual([q["id"] for q in qs], ["submitterEmail", "submitterPhone", "reasons", "representativeSignature"])
        self.assertEqual(len(qs[2]["choices"]), 3)
        self.assertTrue(any("anyOf" in w or "at least one" in w for w in r.warnings))
        self.assertTrue(any("unsubscribeToken" in w for w in r.warnings))
    def test_google(self):
        g = json.loads(render("google_questions").output); rq = g["batchUpdate"]["requests"]
        self.assertEqual(set(g["create"]["info"]), {"title", "documentTitle"})
        self.assertIn("Example Sender Org", rq[0]["updateFormInfo"]["info"]["description"])
        items = [x["createItem"] for x in rq[1:]]; self.assertEqual([i["location"]["index"] for i in items], [0, 1, 2, 3])
        self.assertEqual(len(items[2]["item"]["questionItem"]["question"]["choiceQuestion"]["options"]), 3)
    def test_microsoft_text(self):
        t = render("microsoft_text").output; self.assertNotIn("(optional) (optional)", t); self.assertNotIn("{{", t)
    def test_unresolved_fails_here_too(self):
        with self.assertRaises(R.UnresolvedPlaceholder): render("google_questions", ctx={})

if __name__ == "__main__": unittest.main(verbosity=2)
