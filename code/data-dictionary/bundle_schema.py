#!/usr/bin/env python3
"""Inline $refs to common.defs.schema.json so each published schema is standalone.
Usage: python3 bundle_schema.py <name>.src.schema.json  ->  writes <name>.schema.json
       python3 bundle_schema.py --check <standalone.schema.json> ...  (list consistency vs common)
"""
import json, sys, copy, os
HERE = os.path.dirname(os.path.abspath(__file__))
COMMON = json.load(open(os.path.join(HERE, "common.defs.schema.json")))
PREFIX = "common.defs.schema.json#"

def pointer(doc, ptr):
    for part in ptr.lstrip("#/").split("/"):
        doc = doc[part]
    return doc

def exclude(node, values):
    for holder in (node, node.get("items", {})):
        if "oneOf" in holder:
            holder["oneOf"] = [o for o in holder["oneOf"] if o.get("const") not in values]

def resolve(n):
    if isinstance(n, list): return [resolve(x) for x in n]
    if not isinstance(n, dict): return n
    if str(n.get("$ref", "")).startswith(PREFIX):
        target = resolve(copy.deepcopy(pointer(COMMON, n["$ref"][len(PREFIX):])))
        extra = {k: resolve(v) for k, v in n.items() if k not in ("$ref", "x-exclude")}
        target.update(extra)
        if "x-exclude" in n: exclude(target, n["x-exclude"])
        return target
    return {k: resolve(v) for k, v in n.items()}

def values(node, name):
    return sorted(o["const"] for o in node["properties"][name]["items"]["oneOf"])

if sys.argv[1] == "--check":
    ref_ch = sorted(o["const"] for o in COMMON["$defs"]["channelList"]["items"]["oneOf"])
    ref_ca = sorted(o["const"] for o in COMMON["$defs"]["campaignList"]["items"]["oneOf"])
    bad = 0
    for f in sys.argv[2:]:
        s = json.load(open(f))
        for name, ref in (("unsubscribeChannels", ref_ch), ("limitChannels", ref_ch), ("channelPreferences", ref_ch), ("campaigns", ref_ca)):
            if name in s["properties"]:
                v = values(s, name) if "items" in s["properties"][name] else sorted(o["const"] for o in s["$defs"]["channelList"]["items"]["oneOf"])
                extra, missing = sorted(set(v) - set(ref)), sorted(set(ref) - set(v))
                if extra: print(f"ERROR {os.path.basename(f)}.{name}: values not in common: {extra}"); bad += 1
                if missing: print(f"note  {os.path.basename(f)}.{name}: common values not offered: {missing}")
    STRUCT = ("type", "pattern", "minLength", "maxLength", "format")
    PAIRS = (("unsubscribeToken", "unsubscribeToken"), ("submitterEmail", "emailAddress"), ("submitterPhone", "e164Phone"))
    ref_re = sorted(o["const"] for o in COMMON["$defs"]["unsubscribeReasonList"]["items"]["oneOf"])
    for f in sys.argv[2:]:
        s = json.load(open(f))
        for prop, dfn in PAIRS:
            if prop in s["properties"]:
                for k in STRUCT:
                    a, b = s["properties"][prop].get(k), COMMON["$defs"][dfn].get(k)
                    if a != b: print(f"ERROR {os.path.basename(f)}.{prop}.{k}: {a!r} differs from common {b!r}"); bad += 1
        if "reasons" in s["properties"]:
            v = values(s, "reasons")
            if v != ref_re: print(f"ERROR {os.path.basename(f)}.reasons differs from common: {sorted(set(v)^set(ref_re))}"); bad += 1
    sys.exit(1 if bad else 0)

src = sys.argv[1]
out = json.load(open(src))
out = resolve(out)
dst = src.replace(".src.schema.json", ".schema.json")
json.dump(out, open(dst, "w"), indent=2, ensure_ascii=False)
print("wrote", dst)
