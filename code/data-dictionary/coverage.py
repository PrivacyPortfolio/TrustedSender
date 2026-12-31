#!/usr/bin/env python3
"""What the code does with the dictionary's events, actions and preferences and with the API's routes. Read from the code, never from a
status that somebody wrote down. Advice: nothing here fails a check.

    python coverage.py            one line for each kind
    python coverage.py --all      every entry

  event        logged: some code makes it. A name in a comparison, a list or a comment does not count.
  action       carried out: the API, put together as it is deployed, does something about it. Any other is recorded and answered.
  preference   asked: some code reads its value before it acts
  route        in the OpenAPI file and served by the API's router
  map          an action in eventActions that nothing carries out: a promise that should not be there

A new file counts once it is added to git. It says that the code exists. Whether it is right is for the tests, and nothing here says that it is deployed."""
import ast
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
PREFERENCES_API = os.path.join(ROOT, "code", "TrustedSenderPreferences")


def sources(root=ROOT):
    """The text of each Python file that is in git, tests and examples left out. Whatever else lies in the folder is not the repository's."""
    listed = subprocess.run(["git", "ls-files", "-z", "--", "code", "config"], cwd=root, capture_output=True, check=True).stdout
    for name in listed.decode("utf-8").split("\0"):
        path, parts = os.path.join(root, name), name.split("/")
        if name.endswith(".py") and not parts[-1].startswith("test_") and not {"tests", "examples"} & set(parts) and os.path.exists(path):
            with open(path, encoding="utf-8") as f:
                yield f.read()


def _constants(tree) -> dict:
    """{NAME: text} for what a module sets at its top level, also as A, B = "x", "y"."""
    found = {}
    for node in tree.body:
        if isinstance(node, ast.Assign):
            for target in node.targets:
                pairs = zip(target.elts, node.value.elts) if isinstance(target, ast.Tuple) and isinstance(node.value, ast.Tuple) else [(target, node.value)]
                found.update({t.id: v.value for t, v in pairs if isinstance(t, ast.Name) and isinstance(v, ast.Constant) and isinstance(v.value, str)})
    return found


def used(texts) -> tuple[set, set]:
    """(names that are logged as an event, names that are asked for with .value(entity, name))"""
    trees = [ast.parse(t) for t in texts]
    everywhere = {}
    for tree in trees:
        everywhere.update(_constants(tree))
    logged, asked = set(), set()
    for tree in trees:
        here = _constants(tree)
        tables = [n.value for n in tree.body if isinstance(n, ast.Assign) and isinstance(n.value, ast.Dict)]      # {a kind of notice: (..., the event)}
        logged |= {c.value for t in tables for v in t.values for c in ast.walk(v) if isinstance(c, ast.Constant) and isinstance(c.value, str)}

        def text(node):
            if isinstance(node, ast.Constant):
                return node.value if isinstance(node.value, str) else None
            return here.get(node.id) if isinstance(node, ast.Name) else everywhere.get(node.attr) if isinstance(node, ast.Attribute) else None
        for node in ast.walk(tree):
            if isinstance(node, ast.Dict):
                logged |= {text(v) for k, v in zip(node.keys, node.values) if isinstance(k, ast.Constant) and k.value == "type"}
            elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                if node.args and node.func.attr in ("log", "_log", "_record"):
                    logged.add(text(node.args[0]))
                if len(node.args) == 2 and node.func.attr == "value":
                    asked.add(text(node.args[1]))
    return logged - {None}, asked - {None}          # words that are no event or preference are dropped by whoever compares


def report() -> dict:
    """{kind: (what the code does, {name: whether it does})}"""
    import yaml
    for folder in (os.path.join(ROOT, "code", "TrustedSenderService"), PREFERENCES_API):
        if folder not in sys.path:
            sys.path.insert(0, folder)
    import app
    with open(os.path.join(HERE, "dictionary.source.json"), encoding="utf-8") as f:
        d = json.load(f)
    with open(os.path.join(PREFERENCES_API, "trustedsender-preferences-api.yaml"), encoding="utf-8") as f:
        paths = yaml.safe_load(f)["paths"]
    logged, asked = used(sources())
    # no client is called while it is put together
    desk = app.build_deps(ddb=None, s3=None, events_table="-", state_table="-", bucket="-", dictionary=d, requests_table="-", owner="-", system="-").desk
    served = {(o.method, o.template) for o in app.OPERATIONS}
    routes = [(m.upper(), p) for p, ms in paths.items() for m in ms if m in ("get", "put", "post", "patch", "delete")]
    offered = {row["action"] for event, rows in d["eventActions"].items() if not event.startswith("$") for row in rows}
    return {"event": ("logged", {n: n in logged for n in d["events"]}),
            "action": ("carried out", {n: n in desk.carried_out for n in d["actions"]}),
            "preference": ("asked", {n: n in asked for n in d["registration"]["preferences"] if not n.startswith("$")}),
            "route": ("served by the API's router (the token and signing in have Lambdas of their own)", {" ".join(r): r in served for r in routes}),
            "map": ("carried out", {n: n in desk.carried_out for n in offered})}


def lines(found: dict) -> list[str]:
    out = []
    for kind, (what, names) in found.items():
        left = [n for n, yes in names.items() if not yes]
        out.append(f"{kind}: {len(names) - len(left)} of {len(names)} {what}" + (f". Not: {', '.join(left)}" if left else ""))
    return out


def main(argv) -> int:
    found = report()
    if "--all" in argv:
        for kind, (what, names) in found.items():
            print(f"{kind}\n" + "\n".join(f"  {what if yes else 'NOT ' + what:32} {n}" for n, yes in names.items()))
    else:
        print("\n".join(lines(found)))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
