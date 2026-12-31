#!/usr/bin/env python3
"""Make a readable worksheet from the data dictionary, in the layout of the original .md.

  python worksheet.py dictionary.source.json --values general-unsubscribe.values.csv      (worksheet.md; dictpatch.py does this)
  python worksheet.py dictionary.source.json --values my-page.values.csv --profile message -o my-page.md

Type your values in the .values.csv file, then run again. The worksheet is overwritten every run;
your values file is only ever created or added to, never rewritten."""
import argparse, csv, html, json, os

HEADINGS = {"CP": "Controlling Party (You)", "CTP": "Counter Party (Them)",
            "IP": "Intermediary Party (Via)", "SP": "Stakeholder Party (referenced entities)"}

def usage(a):
    text = a if isinstance(a, str) else (a or {}).get("description", "")
    if isinstance(a, dict) and a.get("values") and a["values"][0] not in text:
        text += " (" + "|".join(a["values"]) + ")"
    return text

def groups(d):
    pe = d["placeholderEntities"]
    for role, title in HEADINGS.items():
        yield f"{role}: {title}", [(f"{role}_{n}", usage(a)) for n, a in pe["Party"]["attributes"].items()
                                  if not isinstance(a, dict) or role in a.get("roles", HEADINGS)]
    for name, title in (("Message", "M: Message Metadata"), ("Resource", "R: Resources")):
        attrs = pe[name]["attributes"]
        items = attrs.items() if isinstance(attrs, dict) else ((n, "") for n in attrs)
        yield title, [(pe[name]["prefix"] + n, usage(a)) for n, a in items]

def cell(s):
    return str(s).replace("|", "\\|").replace("\n", " ")

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("dictionary")
    ap.add_argument("--values", default="values.csv")
    ap.add_argument("--profile", choices=["message", "page"], default="page")
    ap.add_argument("-o", "--out", default="worksheet.md")
    a = ap.parse_args()
    with open(a.dictionary, encoding="utf-8") as f:
        d = json.load(f)
    prefixes = tuple(d["metaTags"]["profiles"][a.profile]["keyPrefixes"])
    tags = {k: v for k, v in d["metaTags"]["tags"].items() if a.profile in v["profiles"]}
    tables = [(t, [r for r in rows if r[0].startswith(prefixes)]) for t, rows in groups(d)]
    tables = [(t, r) for t, r in tables if r]
    keys = list(tags) + [k for _, rows in tables for k, _ in rows]

    values = {}
    new = not os.path.exists(a.values)
    if not new:
        with open(a.values, encoding="utf-8-sig", newline="") as f:
            values = {r["key"]: (r.get("value") or "") for r in csv.DictReader(f)}
    missing = [k for k in keys if k not in values]
    if missing:
        if not new:
            with open(a.values, "rb") as f:
                newline_needed = not f.read().endswith(b"\n")
        with open(a.values, "a", encoding="utf-8", newline="") as f:
            if not new and newline_needed:
                f.write("\r\n")
            w = csv.writer(f)
            if new:
                w.writerow(["key", "value"])
            w.writerows([k, ""] for k in missing)

    def value_of(tag):
        if values.get(tag):
            return values[tag]
        if tag == "x-dictionary-version":
            return d["dictionaryVersion"]
        return values.get(tags.get(tag, {}).get("binds", ""), "")

    out = [f"# Worksheet: {a.profile} (dictionary {d['dictionaryVersion']})", "",
           f"Generated. Type values in `{os.path.basename(a.values)}`, not here.", "",
           "## Meta tags", "", "| Tag | Usage | Your value |", "|---|---|---|"]
    out += [f"| `{t}` | {cell(v['description'])} | {cell(value_of(t))} |" for t, v in tags.items()]
    extra = [k for k, v in values.items() if k.startswith("x-") and v and k not in d["metaTags"]["tags"]]
    if extra:
        out += ["", "Not in the dictionary yet: " + ", ".join(f"`{k}`" for k in extra)]
    metas = [f'<meta name="{t}" content="{html.escape(value_of(t))}">' for t in list(tags) + extra if value_of(t)]
    out += ["", "Paste into `<head>`:", "", "```html", *metas, "```"]
    for title, rows in tables:
        out += ["", f"## {title}", "", "| Placeholder | Usage | Your value |", "|---|---|---|"]
        out += [f"| `{{{{{k}}}}}` | {cell(u)} | {cell(values.get(k, ''))} |" for k, u in rows]
    with open(a.out, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(out) + "\n")
    print(f"wrote {a.out}; added {len(missing)} blank keys to {a.values}")

if __name__ == "__main__":
    main()
