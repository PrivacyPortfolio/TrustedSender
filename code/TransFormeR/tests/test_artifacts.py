"""Capturing, versioning and rebuilding pages (page_parts, artifact_store), and drafting TrustedSender versions (importer).
Every page, name and address here is made up."""
import contextlib
import io
import json
import os
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
import artifact_store as st  # noqa: E402
import form_render  # noqa: E402
import importer  # noqa: E402
import page_parts  # noqa: E402

with open(importer.DICTIONARY, encoding="utf-8") as f:
    DICTIONARY = json.load(f)
SCRIPT = "\nvar q = '{{not_a_placeholder}}'; fetch('https://intake.example/post');\n"
PAGE = f"""<!doctype html>\r
<html lang="en"><head><title>Join  Example Inc</title><script src="js/send.js"></script><script src="https://cdn.example/x.js"></script></head>
<body><!-- {{{{hidden}}}} --><p>Welcome to Example Inc &amp; friends</p><img src="/logo.png">
<form id="join" data-endpoint="https://intake.example/post"><input type="hidden" name="list" value="7">
<label for="e">Email</label><input id="e" type="email" name="email" required maxlength="99">
<label>Zip <input name="zip" pattern="[0-9]{{5}}"></label>
<fieldset><legend>Topics</legend><label><input type="checkbox" name="topics" value="a"> News</label><label><input type="checkbox" name="topics" value="b"> Offers</label></fieldset>
<select name="size"><option value="">Choose</option><option value="s">Small</option><option>Large</option></select><textarea name="note"></textarea>
<input type="submit" name="go" value="Go"></form><script>{SCRIPT}</script></body></html>
"""
EMAIL = ("<html><head><meta name='x-artifact' content='old'></head><body>Hi *|FNAME|*, %%company%% [[ref]] {{CP_org_name}} {{mystery}}"
         "{% if vip %}x{% endif %}<img src='https://t.example/o.gif' width='1' height='1'></body></html>")
T1, T2, T3 = "2027-01-01T00:00:00Z", "2027-02-01T00:00:00Z", "2027-03-01T00:00:00Z"


class Base(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = os.path.realpath(tmp.name)
        self.store = st.Store(os.path.join(self.dir, "store"))
        self.write("site/join.html", PAGE)
        self.write("site/js/send.js", "send();")
        self.write("site/welcome.html", EMAIL)
        self.write("site/intake.gs", "function doPost(e) {}")

    def path(self, name):
        return os.path.join(self.dir, *name.split("/"))

    def write(self, name, text):
        os.makedirs(os.path.dirname(self.path(name)), exist_ok=True)
        with open(self.path(name), "w", encoding="utf-8", newline="") as f:
            f.write(text)

    def capture(self, at=T1, names=("join.html", "welcome.html", "intake.gs")):
        return st.capture(self.store, "join", [self.path("site/" + n) for n in names], at=at)

    def ids(self, manifest):
        return {role: m["artifact_id"] for role, m in manifest["members"].items()}


class Reading(unittest.TestCase):
    def test_a_form_is_read_with_its_labels_choices_and_limits(self):
        p = page_parts.read(PAGE)
        self.assertEqual((p.title, p.language, len(p.forms)), ("Join Example Inc", "en", 1))
        form = p.forms[0]
        self.assertEqual((form["id"], form["endpoint"]), ("join", "https://intake.example/post"))
        by = {(f["name"], f.get("value")): f for f in form["fields"]}
        self.assertEqual([f["name"] for f in form["fields"]], ["list", "email", "zip", "topics", "topics", "size", "note"])   # no submit button
        self.assertEqual(by["email", None], {"name": "email", "type": "email", "required": True, "maxLength": 99, "label": "Email"})
        self.assertEqual((by["zip", None]["label"], by["zip", None]["pattern"]), ("Zip", "[0-9]{5}"))
        self.assertEqual((by["topics", "b"]["label"], by["topics", "b"]["group"]), ("Offers", "Topics"))
        self.assertEqual(by["size", None]["options"], [{"value": "s", "label": "Small"}, {"value": "Large", "label": "Large"}])

    def test_a_script_is_cut_out_exactly_and_its_braces_are_not_placeholders(self):
        p = page_parts.read(PAGE)
        self.assertEqual([x["text"] for x in p.inline], [SCRIPT])
        self.assertEqual(p.placeholders, [])

    def test_every_way_of_writing_a_placeholder(self):
        p = page_parts.read(EMAIL + "{{{raw}}}")
        self.assertEqual({(x["syntax"], x["name"]) for x in p.placeholders}, {
            ("merge-tag", "FNAME"), ("percent", "company"), ("bracket", "ref"), ("trustedsender", "CP_org_name"), ("trustedsender", "mystery"), ("handlebars-raw", "raw")})
        self.assertEqual((len(p.logic), p.pixels), (2, ["https://t.example/o.gif"]))

    def test_fields_without_a_form_and_broken_html_are_still_read(self):
        self.assertEqual(page_parts.read("<input name=a><p><input name=b").forms[0]["fields"][0]["name"], "a")
        self.assertEqual(page_parts.read("").forms, [])

    def test_an_image_with_another_width_is_not_a_tracking_pixel(self):
        self.assertEqual(page_parts.read('<img src=a style="max-width:1px"><img src=b width=1 height=40><img src=c style="width:10px">').pixels, [])
        self.assertEqual(page_parts.read('<img src=a style="height:1px;width:1px">').pixels, ["a"])


class Storing(Base):
    def test_a_page_becomes_separate_artifacts_each_with_its_own_id(self):
        m, new = self.capture()
        self.assertTrue(new)
        self.assertEqual(sorted(m["members"]), ["form:join/join", "handler:intake.gs", "page:join", "script:join/inline-1", "script:js/send.js", "template:welcome"])
        self.assertEqual(len(set(self.ids(m).values())), 6)
        self.assertEqual((m["missing"], m["external"]), (["image: /logo.png"], ["image: https://t.example/o.gif", "script: https://cdn.example/x.js"]))
        self.assertEqual(self.store.artifact(self.ids(m)["form:join/join"])["details"]["sends_to"], "https://intake.example/post")

    def test_capturing_the_same_again_adds_nothing(self):
        first, _ = self.capture()
        again, new = self.capture(at=T2)
        self.assertEqual((again, new), (first, False))

    def test_only_what_changed_gets_a_new_id_and_version(self):
        one, _ = self.capture()
        self.write("site/join.html", PAGE.replace("Welcome", "Hello"))
        two, _ = self.capture(at=T2)
        changed = {r for r in one["members"] if self.ids(one)[r] != self.ids(two)[r]}
        self.assertEqual(changed, {"page:join"})                       # the wording changed; what the form collects did not
        self.assertEqual((two["version"], two["members"]["page:join"]["version"]), (2, 2))
        self.assertEqual(self.store.artifact(self.ids(two)["page:join"])["replaces"], self.ids(one)["page:join"])
        self.write("site/join.html", PAGE.replace('value="7"', 'value="8"'))
        three, _ = self.capture(at=T3)
        self.assertNotEqual(self.ids(three)["form:join/join"], self.ids(two)["form:join/join"])       # a changed hidden value is a changed form

    def test_a_member_that_comes_back_continues_its_numbers(self):
        self.capture()
        self.capture(at=T2, names=("join.html", "welcome.html"))
        self.assertEqual(self.capture(at=T3)[0]["members"]["handler:intake.gs"]["version"], 2)

    def test_a_point_in_time_is_rebuilt_byte_for_byte(self):
        self.capture()
        self.write("site/join.html", PAGE.replace("Welcome", "Hello"))
        self.write("site/js/send.js", "send(2);")
        self.capture(at=T2)
        for at, page, script in (("2027-01-31T23:59:59Z", PAGE, "send();"), ("2027-02-01T00:00:00Z", PAGE.replace("Welcome", "Hello"), "send(2);")):
            target = self.path("out" + script)
            self.store.restore(self.store.version("join", at=at), target)
            for name, text in (("join.html", page), ("js/send.js", script), ("parts/script_join_inline-1.txt", SCRIPT)):
                with open(os.path.join(target, *name.split("/")), "rb") as f:
                    self.assertEqual(f.read(), text.encode(), name)
        with self.assertRaisesRegex(st.StoreError, "no such version"):
            self.store.version("join", at="2026-12-31T00:00:00Z")

    def test_an_id_leads_to_when_it_was_in_use(self):
        one, _ = self.capture()
        self.write("site/join.html", PAGE.replace("Welcome", "Hello"))
        self.capture(at=T2)
        self.assertEqual(self.store.uses(self.ids(one)["page:join"]),
                         [{"set": "join", "version": 1, "from": st.when(T1), "until": st.when(T2)}])
        self.assertEqual([(u["version"], u["until"]) for u in self.store.uses(self.ids(one)["handler:intake.gs"])], [(1, st.when(T2)), (2, None)])

    def test_history_cannot_be_put_in_front(self):
        self.capture(at=T2)
        self.write("site/intake.gs", "changed")
        with self.assertRaisesRegex(st.StoreError, "before it"):
            self.capture(at=T1)

    def test_tampering_is_found(self):
        one, _ = self.capture()
        self.write("site/intake.gs", "function doPost(e) { other() }")
        self.capture(at=T2)
        self.assertEqual(self.store.verify(), [])
        page = one["members"]["page:join"]["sha256"]
        spots = {"objects/" + page[:2] + "/" + page: "was changed", "sets/join/1.json": "join@2: does not follow",
                 "artifacts/" + self.ids(one)["page:join"] + ".json": "its record says something else"}
        for name, words in spots.items():
            path = self.path("store/" + name)
            with open(path, "rb") as f:
                good = f.read()
            with open(path, "wb") as f:
                f.write(good.replace(b"join", b"JOIN").replace(st.when(T1).encode(), st.when("2027-01-02T00:00:00Z").encode())
                        if name.startswith("objects") else good.replace(b'"version": 1', b'"version": 1 ').replace(b'"kind": "page"', b'"kind": "pagE"'))
            self.assertTrue(any(words in x for x in self.store.verify()), (name, self.store.verify()))
            with open(path, "wb") as f:
                f.write(good)
        os.remove(self.path("store/objects/" + page[:2] + "/" + page))
        self.assertTrue(any("is gone" in x for x in self.store.verify()))

    def test_a_page_cannot_pull_in_files_from_outside_its_folder(self):
        self.write("secret.js", "private")
        self.write("site/join.html", PAGE.replace("js/send.js", "../secret.js"))
        m, _ = self.capture()
        self.assertIn("script: ../secret.js", m["missing"])
        self.assertFalse(any("secret" in r for r in m["members"]))

    def test_the_store_stays_out_of_the_repository(self):
        with self.assertRaisesRegex(st.StoreError, "outside the repository"):
            st.Store(os.path.join(st.REPO, "evidence"))

    def test_restore_needs_an_empty_folder_and_stays_in_it(self):
        m, _ = self.capture()
        with self.assertRaisesRegex(st.StoreError, "not empty"):
            self.store.restore(m, self.path("site"))
        m["members"]["page:join"]["file"] = "../../escaped.html"
        with self.assertRaisesRegex(st.StoreError, "outside the folder"):
            self.store.restore(m, self.path("new/out"))

    def test_bad_names_and_times_are_refused(self):
        for bad in ("../x", "Join", ""):
            with self.assertRaises(st.StoreError):
                self.store.add(bad, [{"role": "a", "kind": "file", "data": b""}])
        self.capture()
        with self.assertRaisesRegex(st.StoreError, "not an artifact id"):
            self.store.artifact("../sets/join/1")
        for bad in ("yesterday", "2027-01-01T00:00:00"):
            with self.assertRaises(st.StoreError):
                st.when(bad)
        self.assertEqual(st.when("2027-01-01T01:00:00+01:00"), st.when(T1))

    def test_the_command_line(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            args = ["--store", self.path("cli")]
            self.assertEqual(st.main([*args, "capture", "join", self.path("site/join.html"), "--from", "https://www.example/join"]), 0)
            page = [ln.split() for ln in out.getvalue().splitlines() if "page:join" in ln][0][1]
            self.assertEqual([st.main([*args, *more]) for more in (["list"], ["list", "join"], ["find", page], ["verify"], ["restore", "join@1", self.path("back")])], [0] * 5)
        self.assertIn("https://www.example/join", out.getvalue())
        self.assertIn("until now", out.getvalue())
        with contextlib.redirect_stderr(out):
            self.assertEqual(st.main([*args, "find", "../../x"]), 1)


class Cookies(Base):
    SESSION, SHARED = "s3ss10n-secret-value", "id-4f9a8b7c6d5e"

    def lines(self, shared=None):
        rows = [(".shop.example", "/", "TRUE", "1830000000", "uid", shared or self.SHARED), ("#HttpOnly_www.shop.example", "/", "TRUE", "0", "session", self.SESSION),
                (".ads.example", "/", "FALSE", "1900000000", "aid", shared or self.SHARED), (".ads.example", "/", "TRUE", "1900000000", "who", "me%40home.example"),
                ("shop.example", "/", "FALSE", "1830000000", "theme", "dark")]
        return "".join("\t".join((d, "TRUE", p, s, e, n, v)) + "\n" for d, p, s, e, n, v in rows)

    def capture_cookies(self, text, at=T1, name="export.txt"):
        self.write("site/" + name, text)
        return st.capture(self.store, "shop", [self.path("site/" + name)], source="https://www.shop.example/a", at=at)[0]

    def test_values_are_described_and_never_kept(self):
        m = self.capture_cookies("# Netscape HTTP Cookie File\n" + self.lines())
        rows = {r["name"]: r for r in json.loads(self.store.bytes_of(m["members"]["cookies:export"]["sha256"]))}
        self.assertEqual({n: r["value_looks_like"] for n, r in rows.items()},
                         {"uid": "identifier", "session": "identifier", "aid": "identifier", "who": "holds an email address", "theme": "short"})
        self.assertEqual({n: r["third_party"] for n, r in rows.items()}, {"uid": False, "session": False, "aid": True, "who": True, "theme": False})
        self.assertEqual((rows["session"]["http_only"], rows["session"]["lasts_days"], rows["uid"]["until"]), (True, None, "2027-12-28"))
        details = self.store.artifact(m["members"]["cookies:export"]["artifact_id"])["details"]
        self.assertEqual((details["same_value_on"], details["third_party"], details["hold_an_email_address"]), ([["ads.example", "shop.example"]], 2, ["who"]))
        self.assertNotIn("value_mark", rows["theme"])                      # a short value could be guessed from its mark
        for folder, _, names in os.walk(self.store.folder):
            for name in names:
                with open(os.path.join(folder, name), "rb") as f:
                    data = f.read()
                for value in (self.SESSION, self.SHARED, "me%40home", "me@home", "dark"):
                    self.assertNotIn(value.encode(), data, name)

    def test_the_json_that_extensions_export_is_read_the_same_way(self):
        rows = [{"name": "uid", "value": self.SHARED, "domain": ".shop.example", "path": "/", "secure": True, "httpOnly": False, "sameSite": "lax", "expirationDate": 1830000000.5}]
        for doc in (rows, {"cookies": rows}):
            found = importer.st.cookie_report.read(json.dumps(doc).encode())
            self.assertEqual((found[0]["name"], found[0]["same_site"], found[0]["expires"]), ("uid", "lax", 1830000000.5))
        for other in (b"[]", b"{}", b'[{"name": "a"}]', b"plain text", b"a\tb\n", b"<html>"):
            self.assertIsNone(importer.st.cookie_report.read(other), other)

    def test_an_export_without_its_header_is_not_kept_raw(self):
        m = self.capture_cookies("copied from my browser\n" + self.lines())
        self.assertEqual(list(m["members"]), ["cookies:export"])

    def test_an_identifier_that_lasts_has_the_same_mark_and_another_store_another_mark(self):
        mark = lambda store, m: [r["value_mark"] for r in json.loads(store.bytes_of(m["members"]["cookies:export"]["sha256"])) if r["name"] == "uid"][0]
        one, two = self.capture_cookies(self.lines()), self.capture_cookies(self.lines(), at=T2)
        self.assertEqual(mark(self.store, one), mark(self.store, two))
        self.assertNotEqual(mark(self.store, one), mark(self.store, self.capture_cookies(self.lines("id-other9a8b7c"), at=T3)))
        other = st.Store(self.path("other"))
        self.write("site/export.txt", self.lines())
        self.assertNotEqual(mark(self.store, one), mark(other, st.capture(other, "shop", [self.path("site/export.txt")])[0]))


class Importing(Base):
    MAPPING = {"placeholders": {"FNAME": "CTP_contact_name", "company": "CP_org_name", "ref": "", "mystery": ""}, "text": {"Example Inc": "CP_org_name"}}

    def draft(self, mapping=None, at=None):
        return importer.draft(self.store, "join", mapping or self.MAPPING, DICTIONARY, at=at)

    def data(self, manifest, role):
        return self.store.bytes_of(manifest["members"][role]["sha256"]).decode()

    def test_keys_used_here_are_in_the_dictionary(self):
        self.assertLessEqual({"CTP_contact_name", "CP_org_name"}, importer.dictionary_keys(DICTIONARY))

    def test_an_email_gets_dictionary_keys_and_its_own_tags(self):
        self.capture()
        made, _, notes = self.draft()
        text = self.data(made, "template:welcome")
        self.assertIn("Hi {{CTP_contact_name}}, {{CP_org_name}} [[ref]] {{CP_org_name}} {{mystery}}", text)
        self.assertEqual(text.count("x-artifact"), 1)                                          # the old tag is replaced
        self.assertIn(f'name="x-artifact" content="{made["members"]["template:welcome"]["artifact_id"]}"', text)
        self.assertIn(f'name="x-dictionary-version" content="{DICTIONARY["dictionaryVersion"]}"', text)
        for words in ("'ref' (bracket) is not", "'mystery' (trustedsender) is not", "tracking pixel", "no TrustedSender equivalent"):
            self.assertTrue(any(words in n for n in notes), words)

    def test_two_old_tags_become_one(self):
        out, _, _ = importer.draft_page(b'<head><meta name="x-artifact" content="a"><meta content="b" name="x-artifact"></head>', {}, DICTIONARY, "new")
        self.assertEqual(out.count(b"x-artifact"), 1)

    def test_fixed_words_are_replaced_but_never_in_scripts_or_comments(self):
        self.write("site/join.html", PAGE.replace("fetch(", "x('Example Inc'); fetch(").replace("{{hidden}}", "Example Inc").replace("friends", "Example Incorporated"))
        self.capture()
        text = self.data(self.draft()[0], "page:join")
        self.assertIn("<title>Join  {{CP_org_name}}</title>", text)
        self.assertIn("x('Example Inc'); fetch(", text)
        self.assertIn("<!-- Example Inc -->", text)
        self.assertIn("&amp; Example Incorporated", text)
        self.assertIn("<!doctype html>\r\n", text)

    def test_what_is_put_in_is_not_replaced_again(self):
        out, _, _ = importer.draft_page(b"<head></head>%%a%% org", {"placeholders": {"a": "CP_org_name", "CP_org_name": "CP_domain"}, "text": {"org": "CP_domain"}}, DICTIONARY, "id")
        self.assertTrue(out.endswith(b"{{CP_org_name}} {{CP_domain}}"), out)

    def test_a_key_the_dictionary_does_not_have_is_an_error(self):
        self.capture()
        with self.assertRaisesRegex(importer.MappingError, "CP_nonsense"):
            self.draft({"placeholders": {"FNAME": "CP_nonsense"}})
        with self.assertRaises(importer.MappingError):
            self.draft({"text": {" ": "CP_org_name"}})
        self.assertEqual(self.store.sets(), ["join"])

    def test_the_original_is_untouched_and_the_draft_says_where_it_came_from(self):
        one, _ = self.capture()
        made, _, _ = self.draft()
        self.assertEqual(self.store.version("join"), one)
        self.assertEqual(self.data(one, "page:join"), PAGE)
        record = self.store.artifact(made["members"]["page:join"]["artifact_id"])
        self.assertEqual((record["derived_from"], record["source"], record["dictionary"]), (self.ids(one)["page:join"], "join@1", DICTIONARY["dictionaryVersion"]))
        self.assertEqual(self.store.verify(), [])

    def test_the_same_draft_twice_is_one_version_and_a_change_is_a_new_id(self):
        self.capture()
        one, new, _ = self.draft()
        again, second, _ = self.draft()
        self.assertEqual((new, second, again), (True, False, one))
        other, _, _ = self.draft({"placeholders": {"FNAME": "CTP_org_name"}, "text": self.MAPPING["text"]})
        self.assertNotEqual(self.ids(other)["template:welcome"], self.ids(one)["template:welcome"])
        self.assertIn(self.ids(other)["template:welcome"], self.data(other, "template:welcome"))

    def test_an_imported_form_can_be_rendered_and_checks_what_is_sent(self):
        import jsonschema
        self.capture()
        made, _, notes = self.draft()
        schema, ui = (json.loads(self.data(made, f"{part}:join/join")) for part in ("schema", "ui"))
        manifest = {"message_type": "form:join@1", "requires": {"dictionary": "^5.0.0"}}
        page = form_render.render_form({"manifest": manifest, "schema": schema, "ui": ui}, "html", {}, {}, DICTIONARY, DICTIONARY["dictionaryVersion"]).output
        self.assertEqual([f["name"] for f in page_parts.read(page).forms[0]["fields"] if f["type"] == "hidden"], ["list"])
        self.assertEqual({f["name"] for f in page_parts.read(page).forms[0]["fields"]}, {"list", "email", "zip", "topics", "size", "note"})
        check = jsonschema.Draft202012Validator(schema)
        good = {"list": "7", "email": "a@b.example", "zip": "12345", "topics": ["a", "b"], "size": ["s"]}
        self.assertTrue(check.is_valid(good))
        for bad in ({"zip": "123456"}, {"zip": "x12345"}, {"topics": ["c"]}, {"size": ["s", "Large"]}, {"list": "8"}, {"extra": "1"}):
            self.assertFalse(check.is_valid({**good, **bad}), bad)
        self.assertFalse(check.is_valid({"list": "7"}))                 # email is required
        self.assertTrue(any("'size' (select) allows one answer" in n for n in notes))

    def test_suggest_lists_what_needs_a_decision(self):
        self.capture()
        mapping, notes = importer.suggest(self.store, "join", DICTIONARY)
        self.assertEqual(mapping["placeholders"], {"FNAME": "", "company": "", "ref": "", "mystery": ""})
        self.assertTrue(notes)

    def test_a_page_without_a_head_or_not_in_utf8_is_reported(self):
        _, notes, _ = importer.draft_page(b"<p>x</p>", {}, DICTIONARY, "id")
        self.assertEqual(sum("no <head>" in n for n in notes), 2)
        with self.assertRaisesRegex(importer.MappingError, "UTF-8"):
            importer.draft_page("é".encode("latin-1"), {}, DICTIONARY, "id")

    def test_the_command_line(self):
        self.capture()
        self.write("map.json", json.dumps(self.MAPPING))
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            args = ["--store", self.path("store")]
            self.assertEqual(importer.main([*args, "suggest", "join"]), 0)
            self.assertEqual(importer.main([*args, "draft", "join", "--mapping", self.path("map.json")]), 0)
            self.assertEqual(importer.main([*args, "draft", "nothing", "--mapping", self.path("map.json")]), 1)
        self.assertIn("join-ts@1 drafted", out.getvalue())


if __name__ == "__main__":
    unittest.main()
