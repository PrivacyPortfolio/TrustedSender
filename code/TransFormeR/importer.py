#!/usr/bin/env python3
"""importer: draft the TrustedSender version of a captured page, form or email template.

    python importer.py --store FOLDER suggest SET                       list what needs a decision, as a mapping to fill in
    python importer.py --store FOLDER draft SET --mapping FILE          make the drafts and keep them as the set SET-ts

The original stays in the store as it was. For a page or template the draft has
  - other tools' placeholders ({{company}}, *|FNAME|*, %%email%%, [[name]]) replaced by the dictionary keys the mapping gives,
  - fixed words that the mapping names (an organization, an address) replaced by a key,
  - the x-dictionary-version and x-artifact tags, with the draft's own artifact_id.
Scripts, styles and comments are left alone. For each form there is also a schema and a UI file that form_render.py can render.

It decides nothing about meaning: a key that the mapping leaves empty stays as it was and is reported, and a key that the
dictionary does not have is an error. Findings are advice; nothing is published and nothing is written to the repository.

The mapping: {"placeholders": {"company": "CP_org_name"}, "text": {"Example Inc": "CP_org_name"}}"""
import argparse
import html
import json
import os
import re
import sys

import artifact_store as st
import form_render
import idmint
import page_parts

DICTIONARY = os.path.join(st.REPO, "code", "data-dictionary", "dictionary.source.json")
WIDGETS = {"text": "text", "search": "text", "url": "text", "email": "email", "tel": "tel"}     # what form_render can draw


class MappingError(ValueError):
    pass


def dictionary_keys(dictionary: dict) -> set:
    return set(form_render.generate_keys(dictionary))


def check_mapping(mapping: dict, keys: set) -> None:
    for part in ("placeholders", "text"):
        for name, key in mapping.get(part, {}).items():
            if key and key not in keys:
                raise MappingError(f"{part}: '{name}' maps to '{key}', which is not in the dictionary")
            if not name.strip():
                raise MappingError(f"{part}: an empty entry would match everything")


def findings(p: page_parts.Parts, keys: set) -> list:
    """What someone should look at in a page or template, in a fixed order."""
    out = []
    for x in p.placeholders:
        if x["syntax"] != "trustedsender" or x["name"] not in keys:
            out.append(f"placeholder '{x['name']}' ({x['syntax']}) is not a dictionary key")
    out += [f"logic '{x[:60]}' has no TrustedSender equivalent" for x in p.logic]
    out += [f"tracking pixel: {x}" for x in p.pixels]
    out += [f"{r['kind']} from another site: {r['href']}" for r in p.refs if re.match(r"(?:https?:)?//", r["href"])]
    if p.handlers:
        out.append(f"{p.handlers} event attribute(s) such as onclick, which a strict content policy blocks")
    for form in p.forms:
        name = form["id"] or form["name"] or "form"
        if not (form["endpoint"] or form["action"]):
            out.append(f"form '{name}' does not say where it sends: look in its scripts")
        out += [f"form '{name}': field '{f['name']}' has no label" for f in form["fields"] if f["type"] != "hidden" and not f.get("label")]
        out += [f"form '{name}' asks for a password in '{f['name']}'" for f in form["fields"] if f["type"] == "password"]
    return out


def _tag(text: str, name: str, value: str) -> str | None:
    tag = f'<meta name="{name}" content="{html.escape(value)}">'
    old = re.compile(rf'<meta\b(?=[^>]*\bname\s*=\s*["\']?{re.escape(name)}["\'\s>/])[^>]*>', re.I)
    if old.search(text):
        first = [True]

        def once(_):
            keep, first[0] = first[0], False
            return tag if keep else ""
        return old.sub(once, text)
    head = re.search(r"<head\b[^>]*>", text, re.I)
    if not head:
        return None
    newline = "\r\n" if "\r\n" in text else "\n"
    return text[:head.end()] + newline + tag + text[head.end():]


def draft_page(data: bytes, mapping: dict, dictionary: dict, artifact_id: str) -> tuple[bytes, list, dict]:
    """(the draft, findings about it, how often each mapping entry was used)"""
    keys = dictionary_keys(dictionary)
    check_mapping(mapping, keys)
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise MappingError("the file is not UTF-8: save it as UTF-8 first")
    wanted = {k: v for k, v in mapping.get("placeholders", {}).items() if v}
    words = {html.escape(k, quote=False): v for k, v in mapping.get("text", {}).items() if v}
    words.update({k: v for k, v in mapping.get("text", {}).items() if v})
    used = {}
    # one pass over all of it, so that nothing put in is replaced again; the longest words first
    patterns = [f"(?P<p{i}>{p})" for i, (_, p) in reversed(list(enumerate(page_parts.PLACEHOLDERS)))]
    if words:
        patterns.append("(?P<w>" + "|".join(rf"(?<!\w){re.escape(w)}(?!\w)" for w in sorted(words, key=len, reverse=True)) + ")")
    one = re.compile("|".join(patterns))

    def swap(m):
        if m.lastgroup == "w" or (words and m.group("w")):
            name, key = m.group("w"), words[m.group("w")]
        else:
            name = next(g for g in m.groups()[1:] if g and g != m.group(0))
            key = wanted.get(name)
        if not key:
            return m.group(0)
        used[name] = used.get(name, 0) + 1
        return "{{" + key + "}}"
    text = "".join(piece if code else one.sub(swap, piece) for code, piece in page_parts.outside_code(text))
    notes = [f"'{n}' is in the mapping but not in the file" for n in [*wanted, *mapping.get("text", {})]
             if n not in used and html.escape(n, quote=False) not in used]
    for name, value in (("x-artifact", artifact_id), ("x-dictionary-version", dictionary["dictionaryVersion"])):
        tagged = _tag(text, name, value)
        if tagged is None:
            notes.append(f"no <head>, so there is no {name} tag")
        else:
            text = tagged
    return text.encode(), findings(page_parts.read(text), keys) + notes, used


def draft_form(form: dict, name: str, title: str) -> tuple[dict, dict, list]:
    """(schema, ui, findings): the files form_render.py reads."""
    properties, fields, hidden, shown, required, notes = {}, {}, [], [], [], []
    for f in form["fields"]:
        n, kind, label = f["name"], f["type"], f.get("label") or f["name"]
        if kind in ("checkbox", "radio", "select"):
            many = kind == "checkbox"
            choices = f.get("options", []) if kind == "select" else [{"value": f.get("value", "on"), "label": label}]
            prop = properties.get(n)
            if prop is None:
                prop = {"type": "array", "title": f.get("group") or (label if kind == "select" else n), "uniqueItems": True, "items": {"type": "string", "oneOf": []}}
                if not many:
                    prop["maxItems"] = 1
                    notes.append(f"field '{n}' ({kind}) allows one answer; form_render draws it as checkboxes, and the schema refuses two")
                properties[n], fields[n] = prop, {"widget": "checkboxGroup"}
                shown.append(n)
            prop["items"]["oneOf"] += [{"const": c["value"], "title": c["label"]} for c in choices]
        elif kind == "hidden":
            properties[n], fields[n] = {"type": "string"}, {"widget": "hidden"}
            if f.get("value"):
                properties[n]["const"] = f["value"]
            hidden.append(n)
        else:
            prop = {"type": "string", "title": label}
            prop.update({k: f[k] for k in ("maxLength", "minLength") if k in f})
            if f.get("pattern"):
                prop["pattern"] = f"^(?:{f['pattern']})$"
            if kind == "email":
                prop["format"] = "email"
            if kind not in WIDGETS:
                notes.append(f"field '{n}' ({kind}) is drawn as one line of text")
            properties[n], fields[n] = prop, {"widget": WIDGETS.get(kind, "text")}
            shown.append(n)
        if f["required"] and n not in required:
            required.append(n)
            if properties[n]["type"] == "array":
                properties[n]["minItems"] = 1
    schema = {"$schema": "https://json-schema.org/draft/2020-12/schema", "title": title or name, "type": "object",
              "properties": properties, "required": required, "additionalProperties": False}
    sections = [{"id": "main", "title": title or name, "fields": shown}]
    if hidden:
        sections.append({"id": "system", "title": "System", "hidden": True, "fields": hidden})
    notes += [f"field '{n}' maps to no dictionary term yet" for n in shown]
    return schema, {"form": name, "sections": sections, "fields": fields}, notes


def suggest(store: st.Store, set_name: str, dictionary: dict) -> tuple[dict, list]:
    """An empty mapping with every unknown placeholder in it, and the findings of each page."""
    keys, mapping, notes = dictionary_keys(dictionary), {"placeholders": {}, "text": {}}, []
    for role, m in sorted(store.version(set_name)["members"].items()):
        if m["kind"] in ("page", "template"):
            p = page_parts.read(store.bytes_of(m["sha256"]).decode("utf-8", errors="replace"))
            mapping["placeholders"].update({x["name"]: "" for x in p.placeholders if x["name"] not in keys})
            notes += [f"{role}: {x}" for x in findings(p, keys)]
    return mapping, notes


def draft(store: st.Store, set_name: str, mapping: dict, dictionary: dict, at=None) -> tuple[dict, bool, list]:
    """Make the drafts of the newest version of a set and keep them as SET-ts. Returns (its version, whether it is new, findings)."""
    check_mapping(mapping, dictionary_keys(dictionary))
    source, notes, members, previous = store.version(set_name), [], [], {}
    target = set_name + "-ts"
    if store.versions(target):
        previous = store.version(target)["members"]
    titles = {}
    for role, m in sorted(source["members"].items(), key=lambda x: (x[1]["kind"] == "form", x[0])):
        data = store.bytes_of(m["sha256"])
        if m["kind"] in ("page", "template"):
            stem = role.split(":", 1)[1]
            titles[stem] = page_parts.read(data.decode("utf-8", errors="replace")).title
            # the same input gives the same draft: keep the id it has, unless something else in it changed
            artifact_id = previous[role]["artifact_id"] if role in previous else idmint.mint_event_id()[0]
            out, found, _ = draft_page(data, mapping, dictionary, artifact_id)
            if role in previous and st.sha(out) != previous[role]["sha256"]:
                artifact_id = idmint.mint_event_id()[0]
                out, found, _ = draft_page(data, mapping, dictionary, artifact_id)
            members.append({"role": role, "kind": m["kind"], "file": m["file"], "data": out, "artifact_id": artifact_id,
                            "derived_from": m["artifact_id"], "details": {"findings": found}})
            notes += [f"{role}: {x}" for x in found]
        elif m["kind"] == "form":
            form = json.loads(data)
            stem, label = role.split(":", 1)[1].rsplit("/", 1)
            name = label.lower()
            schema, ui, found = draft_form(form, name, titles.get(stem, ""))
            for part, doc in (("schema", schema), ("ui", ui)):
                members.append({"role": f"{part}:{stem}/{label}", "kind": part, "file": f"forms/{stem}/{name}.{part}.json", "data": st.dump(doc),
                                "derived_from": m["artifact_id"], "details": {"findings": found if part == "schema" else []}})
            notes += [f"{role}: {x}" for x in found]
        elif m.get("file"):
            members.append({"role": role, "kind": m["kind"], "file": m["file"], "data": data, "derived_from": m["artifact_id"]})
    made, new = store.add(target, members, at=at, source=f"{set_name}@{source['version']}", missing=source["missing"], external=source["external"],
                          dictionary=dictionary["dictionaryVersion"])
    return made, new, notes


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--store", required=True)
    sub = ap.add_subparsers(dest="command", required=True)
    sub.add_parser("suggest").add_argument("set")
    d = sub.add_parser("draft")
    d.add_argument("set")
    d.add_argument("--mapping", required=True)
    a = ap.parse_args(argv)
    with open(DICTIONARY, encoding="utf-8") as f:
        dictionary = json.load(f)
    try:
        store = st.Store(a.store)
        if a.command == "suggest":
            mapping, notes = suggest(store, a.set, dictionary)
            print(json.dumps(mapping, indent=1, ensure_ascii=False))
            print("\n".join(notes), file=sys.stderr)
            return 0
        with open(a.mapping, encoding="utf-8") as f:
            mapping = json.load(f)
        made, new, notes = draft(store, a.set, mapping, dictionary)
    except (st.StoreError, MappingError, FileNotFoundError, json.JSONDecodeError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    print(f"{made['set']}@{made['version']} " + ("drafted" if new else "is unchanged"))
    st._show(made)
    print("\n".join(["", "To look at:", *notes]) if notes else "\nNothing to look at.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
