#!/usr/bin/env python3
"""dictlint (+ x-tag profile checks): generate placeholder keys from dictionary.source.json, enforce the key budget,
and check every form/template manifest against the dictionary.

Usage:  python3 dictlint.py [--emit generated-keys.json]
Exit code 1 if any ERROR. Warnings never fail the run.
"""
import json, re, sys, glob, os
from html.parser import HTMLParser

HERE = os.path.dirname(os.path.abspath(__file__))
D = json.load(open(os.path.join(HERE, "dictionary.source.json"), encoding="utf-8"))
errors, warnings = [], []
E = lambda m: errors.append(m)
W = lambda m: warnings.append(m)

# ---- 1. generate placeholder keys -------------------------------------------------
keys = {}  # key -> {"entity","attr","role"}
for ent, spec in D["placeholderEntities"].items():
    for attr, a in spec["attributes"].items():
        if ent == "Party":
            for role in a.get("roles", list(D["roles"])):
                keys[f"{role}_{attr}"] = {"entity": ent, "attr": attr, "role": role, "assumption": a.get("assumption", False)}
        else:
            keys[spec["prefix"] + attr] = {"entity": ent, "attr": attr, "role": None, "assumption": False}

# ---- 2. budget --------------------------------------------------------------------
b = D["budget"]
# a deprecated attribute stays valid in old artifacts but does not count against the cap
n = sum(1 for k in keys.values() if not D["placeholderEntities"][k["entity"]]["attributes"][k["attr"]].get("deprecated"))
if n > b["maxPlaceholderKeys"]:
    E(f"BUDGET: {n} active placeholder keys exceeds cap of {b['maxPlaceholderKeys']}")
if len(D["events"]) > b["maxEventTypes"]:
    E(f"BUDGET: {len(D['events'])} event types exceeds cap of {b['maxEventTypes']}")
if len(D["actions"]) > b["maxActionTypes"]:
    E(f"BUDGET: {len(D['actions'])} action types exceeds cap of {b['maxActionTypes']}")

# ---- 3. actions need an API mapping -----------------------------------------------
for name, a in D["actions"].items():
    if not (a["api"].get("operationId") or a["api"].get("path")):
        W(f"UNMAPPED ACTION: {name} has no trusted-sender-preferences-api operationId")

for name, d in D.get("domainEvents", {}).items():
    if name.startswith("$"): continue
    if d["status"] == "unmapped": W(f"UNMAPPED DOMAIN EVENT: {name}")
    elif d["from"]:
        kind, ref = d["from"].split(":")
        if (kind == "outcome" and ref not in D["actions"]) or (kind == "event" and ref not in D["events"]):
            E(f"domainEvents.{name}: '{d['from']}' not found")

# ---- helpers ----------------------------------------------------------------------
def ver(s): return tuple(int(x) for x in re.match(r"(\d+)\.(\d+)\.(\d+)", s).groups())
def satisfies(have, req):  # caret range: same major, minor/patch >= required
    h, r = ver(have), ver(req.lstrip("^"))
    return h[0] == r[0] and h >= r

def walk(o):
    if isinstance(o, dict):
        yield o
        for v in o.values(): yield from walk(v)
    elif isinstance(o, list):
        for v in o: yield from walk(v)

used = set()
MT = {json.load(open(m, encoding="utf-8"))["message_type"] for m in glob.glob(os.path.join(HERE, "manifests", "*.manifest.json"))}
CAMP = {o["const"] for o in json.load(open(os.path.join(HERE, "..", "..", "artifacts", "forms", "common.defs.schema.json"), encoding="utf-8"))["$defs"]["campaignList"]["items"]["oneOf"]}
PH = re.compile(r"\{\{\s*([A-Za-z0-9_]+)\s*\}\}")

def check_key(k, where):
    if k == "value": return
    used.add(k)
    if k not in keys:
        role = k.split("_", 1)[0]
        base = k.split("_", 1)[1] if "_" in k else k
        if role in D["roles"] and any(a == base for e in D["placeholderEntities"].values() for a in e["attributes"]):
            E(f"{where}: '{k}' exists as an attribute but role {role} is not permitted for it")
        else:
            E(f"{where}: unknown placeholder '{k}'")

def check_action(name, param, where):
    a = D["actions"].get(name)
    if not a: E(f"{where}: unknown action '{name}'"); return
    if param and param not in a["params"]:
        E(f"{where}: action '{name}' has no parameter '{param}'")

# ---- meta-tag (x-tag) checks ------------------------------------------------------
class _Meta(HTMLParser):
    def __init__(self):
        super().__init__(); self.tags = []; self.msgid = False
    def handle_starttag(self, tag, attrs):
        if tag == "meta":
            a = dict(attrs); n = a.get("name") or ""
            if n.lower() == "message-id": self.msgid = True
            if n.startswith("x-"): self.tags.append((n, a.get("content") or ""))

MTAGS = D.get("metaTags")
if MTAGS:  # the registry must itself be consistent with the dictionary
    for name, t in MTAGS["tags"].items():
        if "binds" in t and t["binds"] not in keys: E(f"metaTags.{name}: binds unknown key '{t['binds']}'")
        for pr in t["profiles"]:
            if pr not in MTAGS["profiles"]: E(f"metaTags.{name}: unknown profile '{pr}'")

def check_meta(path, mt, profile):
    if not MTAGS: return
    prof = MTAGS["profiles"].get(profile)
    if not prof: E(f"{mt}: unknown tagProfile '{profile}'"); return
    p = _Meta(); p.feed(open(path, encoding="utf-8").read())
    if p.msgid: E(f"{mt} meta: the Message-ID header is written by the sending system; do not duplicate it as a meta tag")
    seen = set()
    for name, content in p.tags:
        seen.add(name); t = MTAGS["tags"].get(name); w = f"{mt} meta"
        if not t: E(f"{w}: unregistered tag '{name}' (register it in metaTags.tags or remove it)"); continue
        if profile not in t["profiles"]: E(f"{w}: '{name}' is not allowed in profile '{profile}'"); continue
        if "binds" in t:
            want = "{{" + t["binds"] + "}}"
            if content.replace(" ", "") != want: E(f"{w}: '{name}' must be exactly {want}, found '{content}'")
            elif not t["binds"].startswith(tuple(prof["keyPrefixes"])):
                E(f"{w}: '{name}' binds {t['binds']}; profile '{profile}' allows only {'/'.join(prof['keyPrefixes'])}")
        elif PH.search(content): E(f"{w}: '{name}' is a literal tag but contains a placeholder")
        elif t.get("format") == "absolute-https-url" and not content.startswith("https://"):
            E(f"{w}: '{name}' must be an absolute https URL, found '{content}'")
        elif name == "x-tag-profile" and content != profile: E(f"{w}: x-tag-profile '{content}' does not match manifest tagProfile '{profile}'")
        elif name == "x-dictionary-version":
            if not re.match(r"\d+\.\d+\.\d+", content) or ver(content)[0] != ver(D["dictionaryVersion"])[0]:
                E(f"{w}: x-dictionary-version '{content}' must share MAJOR with dictionary {D['dictionaryVersion']}")
    for r in prof["required"]:
        if r not in seen: E(f"{mt} meta: profile '{profile}' requires '{r}'")

# ---- 4. check each manifest -------------------------------------------------------
for mf in sorted(glob.glob(os.path.join(HERE, "manifests", "*.manifest.json"))):
    M = json.load(open(mf, encoding="utf-8")); mt = M["message_type"]; base = os.path.dirname(mf)
    req = M["requires"]["dictionary"]
    if not satisfies(D["dictionaryVersion"], req):
        E(f"{mt}: requires dictionary {req} but current is {D['dictionaryVersion']}")
    if M["kind"] == "template" and "universal-unsubscribe-page" not in mt:
        if not M.get("campaign"): W(f"NO CAMPAIGN: {mt} has no campaign; send-time suppression cannot be applied")
        elif M["campaign"] != "per-send":
            for c in ([M["campaign"]] if isinstance(M["campaign"], str) else M["campaign"]):
                if c not in CAMP: E(f"{mt}: unknown campaign '{c}'")
    for kind, rel in M.get("files", {}).items():
        path = os.path.normpath(os.path.join(base, rel))
        if not os.path.exists(path): E(f"{mt}: file missing: {rel}"); continue
        if kind == "schema":
            for k in PH.findall(open(path, encoding="utf-8").read()): check_key(k, f"{mt} schema")
        if kind in ("template", "page"):
            for k in PH.findall(open(path, encoding="utf-8").read()): check_key(k, f"{mt} {kind}")
            check_meta(path, mt, M.get("tagProfile", "page" if kind == "page" else "message"))
        if kind == "ui":
            ui = json.load(open(path, encoding="utf-8"))
            text = json.dumps(ui)
            for k in PH.findall(text): check_key(k, f"{mt} ui text")
            for node in walk(ui):
                if "maps" in node:
                    m = node["maps"]
                    if "unmapped" in m: W(f"UNMAPPED FIELD {mt}: {m['unmapped']}")
                    if "placeholder" in m: check_key(m["placeholder"], f"{mt} maps")
                    if "action" in m: check_action(m["action"], m.get("param"), f"{mt} maps")
                    for s in m.get("selects", []): check_action(s["action"], None, f"{mt} selects")
                    if "event" in m:
                        ev = D["events"].get(m["event"])
                        if not ev: E(f"{mt} maps: unknown event '{m['event']}'")
                        elif m.get("evidence") not in ev["evidence"]:
                            E(f"{mt} maps: event '{m['event']}' has no evidence '{m.get('evidence')}'")
                    if "identifier" in m and m["identifier"]["kind"] not in D["identifier"]["kinds"]:
                        E(f"{mt} maps: unknown identifier kind '{m['identifier']['kind']}'")
                for k in node.get("serverSets", {}): check_key(k, f"{mt} serverSets")
                for g in node.get("guards", []):
                    if g["when"]["campaign"] not in CAMP: E(f"{mt} guard: unknown campaign '{g['when']['campaign']}'")
                    if g["redirectTo"] not in MT: E(f"{mt} guard: redirectTo '{g['redirectTo']}' is not a known form/template")
                    if g["outcome"] not in D["outcomes"]: E(f"{mt} guard: unknown outcome '{g['outcome']}'")
                for ia in node.get("impliedActions", []):
                    check_action(ia["action"], None, f"{mt} impliedActions")
                    for pk in ia.get("params", {}): check_action(ia["action"], pk, f"{mt} impliedActions")
                if "dictionary" in node: E(f"{mt}: legacy 'dictionary' mapping found; migrate to 'maps'")

# ---- 4b. scopes and controls ------------------------------------------------------
T = D.get("controlTerms")
if T:
    S = {k: v for k, v in D["scopes"].items() if not k.startswith("$")}
    C = {k: v for k, v in D["controls"].items() if not k.startswith("$")}
    for k, sc in S.items():
        if sc["parent"] and sc["parent"] not in S: E(f"scopes.{k}: unknown parent '{sc['parent']}'")
        seen, cur = {k}, sc["parent"]
        while cur in S:
            if cur in seen: E(f"scopes.{k}: parent chain loops at '{cur}'"); break
            seen.add(cur); cur = S[cur]["parent"]
    for k, c in C.items():
        w = f"controls.{k}"
        if c["scope"] not in S: E(f"{w}: unknown scope '{c['scope']}'")
        for fld, voc in (("direction", "directions"), ("timing", "timings"), ("enforcer", "enforcers")):
            if c[fld] not in T[voc]: E(f"{w}: {fld} '{c[fld]}' is not in controlTerms.{voc}")
        for ek in c["evidence"]:
            if ek not in T["evidenceKinds"]: E(f"{w}: unknown evidence kind '{ek}'")
        if not isinstance(c["negotiable"], bool): E(f"{w}: negotiable must be true or false")
        for en in c.get("events", []):
            if en not in D["events"]: E(f"{w}: unknown event '{en}'")
        if c.get("backstop") is not None and "backstop" in c and c["backstop"] not in C:
            E(f"{w}: backstop '{c['backstop']}' is not a control")
        if c["scope"] in ("message", "mailbox") and c["timing"] == "connection":
            E(f"{w}: decided at connection time, so it cannot be a {c['scope']}-scope control; record it as evidence")
        if c["enforcer"] == "counterpartyServer" and "backstop" not in c:
            W(f"UNREVIEWED BACKSTOP: {k} is cooperative; set backstop to a control or null")

# ---- 4c. identifier kinds ---------------------------------------------------------
K = D.get("idKinds"); idsum = ""
if K:
    RANK = {"public": 0, "private": 1, "secret": 2}
    kinds = {k: v for k, v in K.items() if k not in ("$comment", "classes", "visibility", "sources")}
    mods = {}
    for name, kd in kinds.items():
        w = f"idKinds.{name}"
        missing = [f for f in ("class", "visibility", "locates", "format", "mint") if f not in kd]
        if missing: E(f"{w}: missing {', '.join(missing)}"); continue
        if kd["class"] not in K["classes"]: E(f"{w}: unknown class '{kd['class']}'")
        if kd["visibility"] not in K["visibility"]: E(f"{w}: unknown visibility '{kd['visibility']}'")
        m = kd["mint"]
        if not m.get("module"): E(f"{w}: mint.module is required")
        if m.get("source") not in K["sources"]:
            E(f"{w}: mint.source '{m.get('source')}' is not a random source ({', '.join(K['sources'])}); an ID must not be derived from PII")
        mods.setdefault(m.get("module", "?"), []).append(f"{name} ({kd['visibility']})")
        for r in kd.get("relations", []):
            if r["kind"] not in kinds: E(f"{w}: relation '{r['role']}' names unknown kind '{r['kind']}'")
        if "placeholder" in kd:
            if kd["placeholder"] not in keys: E(f"{w}: placeholder '{kd['placeholder']}' is not a dictionary key")
            if kd["visibility"] == "private": E(f"{w}: a private ID must never be a placeholder; it would be rendered into messages")
        if "covers" in kd:
            for c in kd["covers"]:
                if c not in D["identifier"]["kinds"]: E(f"{w}: covers '{c}', which is not an Identifier kind")
                if c not in kd.get("normalization", {}): E(f"{w}: no normalization rule for '{c}'")
            for c in kd.get("normalization", {}):
                if c not in kd["covers"]: E(f"{w}: normalization names '{c}', which is not in covers")
        if kd["class"] == "primary" and "composedOf" in kd: E(f"{w}: a primary ID cannot have composedOf")
        if kd["class"] == "composite":
            parts = kd.get("composedOf") or []
            if not parts: E(f"{w}: a composite must list composedOf")
            for pn in parts:
                if pn not in kinds: E(f"{w}: composedOf '{pn}' is not an idKind")
                elif kinds[pn].get("class") != "primary": E(f"{w}: composedOf '{pn}' must be a primary ID")
                elif RANK.get(kd["visibility"], 0) < RANK.get(kinds[pn].get("visibility"), 0):
                    E(f"{w}: visibility '{kd['visibility']}' is less restricted than component '{pn}' ({kinds[pn]['visibility']}); the composite would leak it")
    for an, av in D.get("idAliases", {}).items():
        if an.startswith("$"): continue
        if av.get("for") not in kinds: E(f"idAliases.{an}: 'for' must name an idKind")
        elif kinds[av["for"]].get("class") != "primary": E(f"idAliases.{an}: an alias must point at a primary ID")
        if av.get("cardinality") not in ("many-to-one", "one-to-one"): E(f"idAliases.{an}: cardinality must be many-to-one or one-to-one")
        if not av.get("origin"): E(f"idAliases.{an}: origin is required")
    AP = D.get("aliasProvenance")
    for an, av in D.get("idAliases", {}).items():
        if not an.startswith("$") and av.get("provenance") and not AP:
            E(f"idAliases.{an}: provenance is set but aliasProvenance is missing")
    if AP:
        weak = False
        for mn in AP["precedence"]:
            if mn not in AP["methods"]: E(f"aliasProvenance.precedence: unknown method '{mn}'"); continue
            if not AP["methods"][mn]["authoritative"]: weak = True
            elif weak: E(f"aliasProvenance.precedence: authoritative method '{mn}' is ranked below a non-authoritative one")
        for mn in AP["methods"]:
            if mn not in AP["precedence"]: E(f"aliasProvenance: method '{mn}' is missing from precedence")
    R = D.get("registration")
    if R:
        if R["idKind"] not in kinds: E(f"registration.idKind '{R['idKind']}' is not an idKind")
        if R["heldBy"] not in kinds: E(f"registration.heldBy '{R['heldBy']}' is not an idKind")
        for sn, sv in R["statuses"].items():
            for nx in sv["next"]:
                if nx not in R["statuses"]: E(f"registration.statuses.{sn}: next '{nx}' is not a status")
        if not any(not v["next"] for v in R["statuses"].values()): E("registration.statuses: no terminal status")
        start = next(iter(R["statuses"])); reach, todo = {start}, [start]
        while todo:
            for nx in R["statuses"].get(todo.pop(), {"next": []})["next"]:
                if nx in R["statuses"] and nx not in reach: reach.add(nx); todo.append(nx)
        for sn in R["statuses"]:
            if sn not in reach: E(f"registration.statuses.{sn}: not reachable from '{start}'")
        AD = R.get("admission")
        if AD:
            for pn, pv in AD["policies"].items():
                for rq in pv["requires"]:
                    if rq not in AD["proofs"]: E(f"registration.admission.policies.{pn}: requires unknown proof '{rq}'")
            if AD["default"] not in AD["policies"]: E(f"registration.admission.default '{AD['default']}' is not a policy")
    RP = D.get("representation")
    if RP:
        for rn, ds in RP["roles"].items():
            for dn in ds:
                if dn not in RP["decisions"]: E(f"representation.roles.{rn}: unknown decision '{dn}'")
        gated = {dn for ds in RP["roles"].values() for dn in ds}
        for dn in RP["decisions"]:
            if dn not in gated: E(f"representation.decisions.{dn}: no role can make this decision")
    for en, evd in D["events"].items():
        for pe in evd.get("publicEvidence", []):
            if pe not in evd["evidence"]: E(f"events.{en}: publicEvidence '{pe}' is not in evidence")
    EA = D.get("eventAuthorization")
    if EA:
        used = set()
        for en in D["events"]:
            rule = EA["events"].get(en)
            if not rule: E(f"eventAuthorization: event '{en}' has no entry"); continue
            if rule["by"] not in EA["by"]: E(f"eventAuthorization.{en}: unknown rule '{rule['by']}'")
            elif rule["by"] == "role":
                dec = rule.get("decision")
                if not RP or dec not in RP["decisions"]: E(f"eventAuthorization.{en}: unknown decision '{dec}'")
                else: used.add(dec)
            elif "decision" in rule: E(f"eventAuthorization.{en}: only a role rule takes a decision")
        for en in EA["events"]:
            if en not in D["events"]: E(f"eventAuthorization.{en}: not an event")
        if RP:
            for dn in RP["decisions"]:
                if dn not in used and dn not in RP.get("readDecisions", []):
                    E(f"representation.decisions.{dn}: no event requires it and it is not a read decision")
    if RP:
        if RP.get("selfRole") not in RP["roles"]: E("representation.selfRole must be one of the roles")
        for dn in RP.get("readDecisions", []):
            if dn not in RP["decisions"]: E(f"representation.readDecisions: '{dn}' is not a decision")
    idsum = "idKinds by module: " + "; ".join(f"{m}: {', '.join(v)}" for m, v in sorted(mods.items()))

# ---- 5. unused keys, assumptions ----------------------------------------------------
unused = sorted(set(keys) - used)
assumed = sorted(k for k, v in keys.items() if v["assumption"])

# ---- report -----------------------------------------------------------------------
print(f"dictionary {D['dictionaryVersion']}: {n}/{b['maxPlaceholderKeys']} placeholder keys "
      f"({b['maxPlaceholderKeys'] - n} headroom), {len(D['events'])} events, {len(D['actions'])} actions")
print(f"{len(unused)} keys not used by any manifest yet; {len(assumed)} keys depend on role-restriction ASSUMPTIONS")
if T: print(f"{len(S)} scopes, {len(C)} controls")
if idsum: print(idsum)
for w in warnings: print("WARN ", w)
for e in errors: print("ERROR", e)
print(f"\n{len(errors)} error(s), {len(warnings)} warning(s)")
if "--emit" in sys.argv:
    out = sys.argv[sys.argv.index("--emit") + 1]
    json.dump({"dictionaryVersion": D["dictionaryVersion"], "keys": sorted(keys)}, open(out, "w", encoding="utf-8"), indent=1)
sys.exit(1 if errors else 0)
