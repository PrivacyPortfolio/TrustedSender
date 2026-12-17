#!/usr/bin/env python3
"""form_render: render a form (later: a template) from schema + UI + data, pinned to a dictionary version.

    render_form(form, target, data, ctx, dictionary, pinned) -> Result(output, content_type, trace, warnings, meta)

Pure: no file, network or clock access inside render_form. Callers load files (load_form,
load_dictionary) and supply placeholder values in `ctx`; later a data-source interface fills ctx.
Targets: html | receipt_html | question_list | google_questions | microsoft_text
"""
import base64, hashlib, html, io, json, os, re
from dataclasses import dataclass, field

PH = re.compile(r"\{\{\s*([A-Za-z0-9_]+)\s*\}\}")


class RenderError(Exception): pass
class DictionaryMismatch(RenderError): pass
class UnknownPlaceholder(RenderError): pass
class UnresolvedPlaceholder(RenderError): pass
class InvalidData(RenderError): pass


@dataclass
class Result:
    output: object              # str or bytes
    content_type: str
    trace: list                 # [{"key","source","where"}], de-duplicated, in first-use order
    warnings: list = field(default_factory=list)
    meta: dict = field(default_factory=dict)

    @property
    def keys_used(self): return sorted({t["key"] for t in self.trace})


# ---- loading (impure; kept outside render_form) -------------------------------------------

def load_dictionary(path): return json.load(open(path))

def load_form(root, name):
    """root = repo root (it contains code/data-dictionary/ and artifacts/forms/). Uses the manifest to find files."""
    mf = [p for p in os.listdir(os.path.join(root, "code", "data-dictionary", "manifests"))
          if p.startswith(f"form-{name}@") and p.endswith(".manifest.json")]
    if len(mf) != 1: raise RenderError(f"expected one manifest for form '{name}', found {mf}")
    mpath = os.path.join(root, "code", "data-dictionary", "manifests", mf[0])
    m = json.load(open(mpath)); base = os.path.dirname(mpath)
    f = {k: json.load(open(os.path.normpath(os.path.join(base, v)))) for k, v in m["files"].items()}
    return {"manifest": m, "schema": f["schema"], "ui": f["ui"]}


# ---- dictionary --------------------------------------------------------------------------

def generate_keys(D):
    """Same generation rule as dictlint.py (placeholder keys = Party attrs x roles + Message + Resource)."""
    keys = {}
    for ent, spec in D["placeholderEntities"].items():
        for attr, a in spec["attributes"].items():
            if ent == "Party":
                for role in a.get("roles", list(D["roles"])): keys[f"{role}_{attr}"] = {"entity": ent, "attr": attr, "role": role}
            else:
                keys[spec["prefix"] + attr] = {"entity": ent, "attr": attr, "role": None}
    return keys

def _ver(s):
    m = re.match(r"(\d+)\.(\d+)\.(\d+)", s)
    return tuple(int(x) for x in m.groups())

def _satisfies(have, req):
    h, r = _ver(have), _ver(req.lstrip("^"))
    return h[0] == r[0] and h >= r

def check_pin(form, dictionary, pinned):
    if dictionary["dictionaryVersion"] != pinned:
        raise DictionaryMismatch(f"pinned dictionary {pinned} but supplied dictionary is {dictionary['dictionaryVersion']}")
    req = form["manifest"]["requires"]["dictionary"]
    if not _satisfies(pinned, req):
        raise DictionaryMismatch(f"{form['manifest']['message_type']} requires dictionary {req}; pinned {pinned}")


# ---- placeholder resolution --------------------------------------------------------------

class Resolver:
    """Resolves {{KEY}} against dictionary keys, then values (ctx + field-mapped). Records a trace."""
    def __init__(self, keys, values, sources):
        self.keys, self.values, self.sources, self.trace, self._seen = keys, values, sources, [], set()

    def text(self, s, where, extra=None):
        def sub(m):
            k = m.group(1)
            if extra and k in extra: return str(extra[k])      # e.g. {{value}} inside valueTemplate
            if k not in self.keys: raise UnknownPlaceholder(f"{where}: '{k}' is not a dictionary key")
            v = self.values.get(k)
            if v in (None, ""): raise UnresolvedPlaceholder(f"{where}: no value for '{k}'")
            if (k, where) not in self._seen:
                self._seen.add((k, where)); self.trace.append({"key": k, "source": self.sources[k], "where": where})
            return str(v)
        return PH.sub(sub, s)


def _build_values(form, data, ctx, keys):
    """Values from ctx, overlaid by field-mapped values. A disagreement between the two is an error."""
    ui, schema = form["ui"], form["schema"]
    values, sources = {}, {}
    sg = {v["maps"]["placeholder"]: n for n, v in ui.get("serverGenerated", {}).items() if "placeholder" in v.get("maps", {})}
    for k, v in (ctx or {}).items():
        values[k] = v; sources[k] = f"ctx:serverGenerated.{sg[k]}" if k in sg else "ctx"
    for fname, spec in ui.get("fields", {}).items():
        m = spec.get("maps", {})
        if "placeholder" not in m: continue
        val = (data or {}).get(fname)
        if val is None and "const" in schema["properties"].get(fname, {}): val = schema["properties"][fname]["const"]
        if val is None: continue
        if "valueTemplate" in m:
            val = PH.sub(lambda mm: str(val) if mm.group(1) == "value" else mm.group(0), m["valueTemplate"])
        k = m["placeholder"]
        if k in values and values[k] != val:
            raise InvalidData(f"'{k}' supplied in ctx ({values[k]!r}) disagrees with field '{fname}' ({val!r})")
        values[k] = val; sources[k] = f"field:{fname}"
    return values, sources


# ---- shared form model -------------------------------------------------------------------

def _visible_fields(ui):
    """Ordered [(section, fieldname)] excluding hidden sections and hidden widgets."""
    out = []
    for sec in ui["sections"]:
        if sec.get("hidden"): continue
        for fn in sec["fields"]:
            if ui["fields"][fn].get("widget") != "hidden": out.append((sec, fn))
    return out

def _choices(prop):
    node = prop.get("items", prop)
    return [{"value": o["const"], "title": o.get("title", o["const"])} for o in node.get("oneOf", [])]

def _qtype(widget):
    return {"checkboxGroup": "checkboxes", "email": "email", "tel": "tel", "text": "text"}[widget]


def build_question_list(form, R):
    """Portable list. Secret/prefilled fields and hidden/system fields are excluded; combine widgets are split."""
    ui, schema = form["ui"], form["schema"]
    warnings, qs, excluded = [], [], []
    required = set(schema.get("required", []))
    for sec, fn in _visible_fields(ui):
        spec, prop = ui["fields"][fn], schema["properties"][fn]
        if spec.get("sensitivity") == "secret" or spec.get("prefillFrom"):
            excluded.append(fn); continue
        desc = prop.get("description") or ""
        q = {"id": fn, "type": _qtype(spec["widget"]), "title": prop.get("title", fn),
             "description": R.text(desc, f"question:{fn}.description") if desc else "",
             "required": fn in required, "section": sec["id"]}
        if q["type"] == "checkboxes": q["choices"] = _choices(prop)
        qs.append(q)
    anyof = [alt["required"][0] for alt in schema.get("anyOf", []) if alt.get("required")]
    anyof_visible = [i for i in anyof if i not in excluded]
    if anyof:
        warnings.append(f"constraint not expressible in a question list: at least one of {anyof_visible} (or {[i for i in anyof if i in excluded]}) is required")
    for sec in ui["sections"]:
        c = sec.get("combine")
        if c: warnings.append(f"section '{sec['id']}': combined input '{c['widget']}' split into separate questions {sorted(c['routes'].values())}")
    if excluded: warnings.append(f"excluded from question list (secret or prefilled): {excluded}")
    return qs, warnings


# ---- targets -----------------------------------------------------------------------------

def _html_form(form, R, prefill, action):
    ui, schema = form["ui"], form["schema"]
    e = lambda s: html.escape(str(s), quote=True)
    title = schema.get("title", ui["form"])
    desc = R.text(schema["description"], "schema.description") if schema.get("description") else ""
    strings = {"submitted": "Submitted.", "failed": "Could not submit. Please try again.", "submit": "Submit"}
    strings.update(ui.get("strings", {}))
    required = set(schema.get("required", []))
    parts = []
    for sec in ui["sections"]:
        if sec.get("hidden"):
            for fn in sec["fields"]:
                if ui["fields"][fn].get("widget") == "hidden" and "const" in schema["properties"][fn]:
                    parts.append(f'<input type="hidden" name="{e(fn)}" value="{e(schema["properties"][fn]["const"])}">')
            continue
        comb = sec.get("combine")
        out = [f'<fieldset data-section="{e(sec["id"])}"><legend>{e(sec["title"])}</legend>']
        if sec.get("help"): out.append(f'<p class="help">{e(R.text(sec["help"], "ui.section." + sec["id"] + ".help"))}</p>')
        if comb:
            out.append(f'<div class="field" data-combine="{e(comb["widget"])}"><label for="f-combined">{e(comb["label"])}</label>'
                       f'<input id="f-combined" type="text" inputmode="email" autocomplete="username" data-route-email="{e(comb["routes"]["email"])}" '
                       f'data-route-phone="{e(comb["routes"]["phone"])}"></div>')
        for fn in sec["fields"]:
            spec, prop = ui["fields"][fn], schema["properties"][fn]
            w = spec.get("widget")
            if comb and fn in comb["routes"].values(): continue   # replaced by the combined input
            lab, d = prop.get("title", fn), prop.get("description", "")
            req = " required" if fn in required else ""
            if w in ("text", "email", "tel"):
                attrs = [f'id="f-{e(fn)}"', f'name="{e(fn)}"', f'type="{ {"text":"text","email":"email","tel":"tel"}[w] }"']
                for k, a in (("autocomplete", "autocomplete"), ("placeholderText", "placeholder")):
                    if spec.get(k): attrs.append(f'{a}="{e(spec[k])}"')
                for k, a in (("maxLength", "maxlength"), ("minLength", "minlength")):
                    if k in prop: attrs.append(f'{a}="{prop[k]}"')
                if "pattern" in prop: attrs.append(f'pattern="{e(prop["pattern"].lstrip("^").rstrip("$"))}"')
                if spec.get("prefillFrom"):
                    src = spec["prefillFrom"]
                    attrs.append(f'data-prefill="{e(src)}"')
                    if spec.get("readOnlyWhenPrefilled"): attrs.append('data-readonly-when-prefilled="1"')
                if spec.get("sensitivity") == "secret": attrs.append('spellcheck="false"')
                if prefill and fn in prefill: attrs.append(f'value="{e(prefill[fn])}"')
                hid = ' hidden data-reveal-when-prefilled="1"' if spec.get("prefillFrom") else ""
                out.append(f'<div class="field"{hid}><label for="f-{e(fn)}">{e(lab)}</label>'
                           + (f'<p class="help">{e(R.text(d, "schema." + fn + ".description"))}</p>' if d else "")
                           + f'<input {" ".join(attrs)}{req}></div>')
            elif w == "checkboxGroup":
                out.append(f'<fieldset class="field" data-group="{e(fn)}"><legend>{e(lab)}</legend>')
                for i, c in enumerate(_choices(prop)):
                    out.append(f'<label class="opt"><input type="checkbox" name="{e(fn)}" value="{e(c["value"])}"> {e(c["title"])}</label>')
                out.append("</fieldset>")
            else:
                raise RenderError(f"unsupported widget '{w}' for field '{fn}'")
        out.append("</fieldset>"); parts.append("\n".join(out))
    script = _SCRIPT.replace("__ACTION__", json.dumps(action or "")).replace("__STRINGS__", json.dumps(strings)) \
                    .replace("__FORM__", json.dumps(ui["form"])) \
                    .replace("__FORM_ID__", json.dumps(ui["form"] + "-form")).replace("__STATUS_ID__", json.dumps(ui["form"] + "-status"))
    digest = "sha256-" + base64.b64encode(hashlib.sha256(script.encode()).digest()).decode()
    doc = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer"><title>{e(title)}</title>
<style>{_CSS}</style></head><body><main>
<h1>{e(title)}</h1>
{f'<p class="lede">{e(desc)}</p>' if desc else ''}
<noscript><p role="alert">This form needs JavaScript enabled to submit.</p></noscript>
<form id="{e(ui["form"])}-form" novalidate>
{chr(10).join(parts)}
<button type="submit">{e(strings["submit"])}</button>
<p id="{e(ui["form"])}-status" role="status" aria-live="polite"></p>
</form></main>
<script>{script}</script></body></html>
"""
    return doc, {"script_csp_hash": digest, "action": action or ""}

_CSS = ("body{font:16px/1.5 system-ui,sans-serif;margin:0;color:#1a1a1a;background:#fff}"
        "@media(prefers-color-scheme:dark){body{color:#eee;background:#121212}input{background:#1e1e1e;color:#eee;border-color:#555}}"
        "main{max-width:40rem;margin:2rem auto;padding:0 1rem}fieldset{border:1px solid #8885;margin:1rem 0;padding:1rem}"
        ".field{margin:.75rem 0}.help{margin:.25rem 0;font-size:.9rem;opacity:.8}input[type=text],input[type=email],input[type=tel]"
        "{width:100%;box-sizing:border-box;padding:.5rem;font:inherit;border:1px solid #888;border-radius:4px}"
        ".opt{display:block;margin:.4rem 0}button{font:inherit;padding:.6rem 1.2rem}[hidden]{display:none!important}")

# Builds the JSON body from the DOM, per the schema's field names. Contains no org-specific text.
_SCRIPT = """(function(){
var ACTION=__ACTION__,S=__STRINGS__,FORM=__FORM__,f=document.getElementById(__FORM_ID__),st=document.getElementById(__STATUS_ID__);
var q=new URLSearchParams(location.search),pre=false;
f.querySelectorAll('[data-prefill]').forEach(function(i){var k=i.getAttribute('data-prefill').split(':')[1],v=q.get(k);
 if(v){i.value=v;if(i.hasAttribute('data-readonly-when-prefilled'))i.readOnly=true;i.closest('.field').hidden=false;pre=true;}});
var cmb=f.querySelector('[data-combine]');if(cmb&&pre)cmb.hidden=true;
f.addEventListener('submit',function(ev){ev.preventDefault();
 var b={};f.querySelectorAll('input[type=hidden]').forEach(function(i){b[i.name]=i.value;});
 f.querySelectorAll('input[name]:not([type=hidden]):not([type=checkbox])').forEach(function(i){if(i.value.trim())b[i.name]=i.value.trim();});
 var c=f.querySelector('#f-combined');if(c&&!cmb.hidden&&c.value.trim()){var v=c.value.trim();b[c.getAttribute(v.indexOf('@')>=0?'data-route-email':'data-route-phone')]=v;}
 f.querySelectorAll('input[type=checkbox]:checked').forEach(function(i){(b[i.name]=b[i.name]||[]).push(i.value);});
 st.textContent='';
 fetch(ACTION,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(b),credentials:'omit',referrerPolicy:'no-referrer'})
  .then(function(r){st.textContent=r.ok?S.submitted:S.failed;}).catch(function(){st.textContent=S.failed;});});
})();"""


def _mask(value, sensitivity, mask_kinds):
    if sensitivity not in mask_kinds: return str(value)
    if sensitivity == "secret": return "[hidden]"
    v = str(value)
    if "@" in v: l, d = v.split("@", 1); return l[:1] + "***@" + d
    if v.startswith("+") and len(v) > 6: return v[:2] + "*" * (len(v) - 6) + v[-4:]
    return "***"

def _receipt_html(form, R, data):
    """A self-contained page; the reader prints it or saves it as PDF from the browser."""
    ui, schema = form["ui"], form["schema"]; rp = ui["receiptPdf"]; e = html.escape
    if rp.get("include") != "submittedValuesOnly": raise RenderError(f"unsupported receiptPdf.include {rp.get('include')!r}")
    rows = []
    for sec, fn in _visible_fields(ui):
        if fn not in data or data[fn] in (None, "", []): continue          # submitted values only
        spec, prop = ui["fields"][fn], schema["properties"][fn]; v = data[fn]
        if isinstance(v, list):
            t = {c["value"]: c["title"] for c in _choices(prop)}; txt = "; ".join(t.get(x, x) for x in v)
        else: txt = _mask(v, spec.get("sensitivity"), rp.get("mask", []))
        rows.append(f'<tr><th scope="row">{e(prop.get("title", fn))}</th><td>{e(txt)}</td></tr>')
    footer = R.text(rp["footer"], "ui.receiptPdf.footer")
    title = rp["title"]
    table = "<table>\n" + "\n".join(rows) + "\n</table>" if rows else ""
    doc = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer"><title>{e(title)}</title>
<style>{_RECEIPT_CSS}</style></head><body>
<h1>{e(title)}</h1>
<h2>{e(schema.get("title", ""))}</h2>
{table}
<footer>{e(footer)}</footer>
</body></html>
"""
    return doc, footer

_RECEIPT_CSS = ("body{font:15px/1.5 system-ui,sans-serif;max-width:44rem;margin:2rem auto;padding:0 1rem;color:#000;background:#fff}"
                "table{width:100%;border-collapse:collapse}th,td{border:1px solid #888;padding:.4rem;text-align:left;"
                "vertical-align:top;overflow-wrap:anywhere}th{width:38%}footer{margin-top:2rem;font-size:.8rem}"
                "@media print{body{margin:0;max-width:none}}")


def _google(form, R, qs):
    schema = form["schema"]; reqs = []
    desc = R.text(schema["description"], "schema.description") if schema.get("description") else ""
    if desc: reqs.append({"updateFormInfo": {"info": {"description": desc}, "updateMask": "description"}})
    for i, q in enumerate(qs):
        if q["type"] == "checkboxes":
            kind = {"choiceQuestion": {"type": "CHECKBOX", "options": [{"value": c["title"]} for c in q["choices"]]}}
        else: kind = {"textQuestion": {"paragraph": False}}
        item = {"title": q["title"], "questionItem": {"question": {"required": q["required"], **kind}}}
        if q["description"]: item["description"] = q["description"]
        reqs.append({"createItem": {"item": item, "location": {"index": i}}})
    # forms.create accepts only title/documentTitle; everything else goes through batchUpdate
    return {"create": {"info": {"title": schema["title"], "documentTitle": schema["title"]}}, "batchUpdate": {"requests": reqs}}


def _ms_text(form, R, qs):
    schema = form["schema"]
    desc = R.text(schema["description"], "schema.description") if schema.get("description") else ""
    lines = [schema["title"], desc, ""]
    for i, q in enumerate(qs, 1):
        lines.append(f"{i}. {q['title']}" + ("" if q["required"] or "(optional)" in q["title"].lower() else " (optional)"))
        if q["description"]: lines.append(f"   {q['description']}")
        for c in q.get("choices", []): lines.append(f"   - {c['title']}")
    return "\n".join(lines) + "\n"


_RFC3339 = re.compile(r"^\d{4}-\d{2}-\d{2}[Tt]\d{2}:\d{2}:\d{2}(\.\d+)?([Zz]|[+-]\d{2}:\d{2})$")

def _format_checker():
    """jsonschema skips 'date-time' silently unless an optional package is installed; check it ourselves."""
    import jsonschema, datetime
    fc = jsonschema.FormatChecker()
    @fc.checks("date-time", raises=ValueError)
    def _dt(v):
        if not isinstance(v, str): return True
        if not _RFC3339.match(v): return False
        datetime.datetime.fromisoformat(v.replace("Z", "+00:00").replace("z", "+00:00"))   # raises ValueError on e.g. month 13
        return True
    return fc

def render_form(form, target, data, ctx, dictionary, pinned, action=None):
    check_pin(form, dictionary, pinned)
    keys = generate_keys(dictionary)
    schema = form["schema"]
    for k in (data or {}):
        if k not in schema["properties"]: raise InvalidData(f"field '{k}' is not in the form schema")
    if target == "receipt_html":
        import jsonschema
        errs = sorted(jsonschema.Draft202012Validator(schema, format_checker=_format_checker()).iter_errors(data or {}),
                      key=lambda x: list(x.path))
        if errs: raise InvalidData("; ".join(f"{'/'.join(map(str, x.path)) or '(form)'}: {x.message}" for x in errs))
    values, sources = _build_values(form, data, ctx, keys)
    R = Resolver(keys, values, sources); mt = form["manifest"]["message_type"]
    warnings, meta = [], {"message_type": mt, "dictionary": pinned}
    if target == "html":
        out, m = _html_form(form, R, data, action); ct = "text/html; charset=utf-8"; meta.update(m)
    elif target == "receipt_html":
        out, footer = _receipt_html(form, R, data or {}); ct = "text/html; charset=utf-8"; meta["footer"] = footer
    elif target in ("question_list", "google_questions", "microsoft_text"):
        qs, warnings = build_question_list(form, R)
        if target == "question_list": out, ct = json.dumps({"questions": qs}, indent=2, ensure_ascii=False), "application/json"
        elif target == "google_questions": out, ct = json.dumps(_google(form, R, qs), indent=2, ensure_ascii=False), "application/json"
        else: out, ct = _ms_text(form, R, qs), "text/plain; charset=utf-8"
    else: raise RenderError(f"unknown target '{target}'")
    return Result(out, ct, R.trace, warnings, meta)


if __name__ == "__main__":
    import argparse, sys
    ap = argparse.ArgumentParser(description="Render a form from fixtures.")
    ap.add_argument("--root", required=True); ap.add_argument("--form", required=True)
    ap.add_argument("--ctx", required=True); ap.add_argument("--data"); ap.add_argument("--out", required=True)
    ap.add_argument("--action", default=""); a = ap.parse_args()
    D = load_dictionary(os.path.join(a.root, "code", "data-dictionary", "dictionary.source.json"))
    form = load_form(a.root, a.form); ctx = json.load(open(a.ctx)); data = json.load(open(a.data)) if a.data else {}
    os.makedirs(a.out, exist_ok=True)
    for target, ext in (("html", "html"), ("question_list", "questions.json"), ("google_questions", "google.json"), ("microsoft_text", "microsoft.txt")):
        r = render_form(form, target, {}, ctx, D, D["dictionaryVersion"], a.action)
        open(os.path.join(a.out, f"{a.form}.{ext}"), "w").write(r.output)
        json.dump({"trace": r.trace, "warnings": r.warnings, "meta": r.meta}, open(os.path.join(a.out, f"{a.form}.{ext}.trace.json"), "w"), indent=2)
    if data:
        r = render_form(form, "receipt_html", data, ctx, D, D["dictionaryVersion"])
        open(os.path.join(a.out, f"{a.form}.receipt.html"), "w", encoding="utf-8").write(r.output)
        json.dump({"trace": r.trace, "warnings": r.warnings, "meta": r.meta}, open(os.path.join(a.out, f"{a.form}.receipt.html.trace.json"), "w"), indent=2)
