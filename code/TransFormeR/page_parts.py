"""page_parts: what a captured page, form or email template is made of. Reads text, changes nothing, fetches nothing.

A captured file is data to examine: scripts are cut out and hashed, never run."""
import re
from dataclasses import dataclass, field
from html.parser import HTMLParser

# How other tools write a value that is filled in at send time. TrustedSender's own way is the first.
PLACEHOLDERS = [("trustedsender", r"\{\{\s*([A-Za-z_][\w.\- ]*?)\s*\}\}"), ("merge-tag", r"\*\|([A-Za-z_][\w:.\-]*)\|\*"),
                ("percent", r"%%([A-Za-z_][\w.\-]*)%%"), ("bracket", r"\[\[([A-Za-z_][\w.\-]*)\]\]"), ("handlebars-raw", r"\{\{\{\s*([\w.\-]+)\s*\}\}\}")]
LOGIC = re.compile(r"\{%.*?%\}|\{\{[#/^>!].*?\}\}", re.S)          # loops and conditions: no TrustedSender equivalent
CODE_TYPES = {"", "module", "text/javascript", "application/javascript", "text/ecmascript"}
CONTROLS = {"input", "select", "textarea"}
VOID_TYPES = {"submit", "button", "reset", "image"}


@dataclass
class Parts:
    title: str = ""
    language: str = ""
    meta: dict = field(default_factory=dict)
    forms: list = field(default_factory=list)      # {"id","name","action","method","endpoint","fields":[...]}
    inline: list = field(default_factory=list)     # {"kind": script|style, "text"}
    refs: list = field(default_factory=list)       # {"kind": script|style|image|frame, "href"}
    links: list = field(default_factory=list)
    placeholders: list = field(default_factory=list)  # {"syntax","name"}
    logic: list = field(default_factory=list)
    pixels: list = field(default_factory=list)
    handlers: int = 0                              # onclick= and the like


class _Reader(HTMLParser):
    def __init__(self, text):
        super().__init__(convert_charrefs=True)
        self.p, self.text = Parts(), text
        self._starts = [0] + [m.end() for m in re.finditer("\n", text)]
        self._form = self._cut = self._title = self._label = self._select = self._legend = self._option = None
        self._labels, self._outside, self._legends = {}, [], []

    def _at(self):
        line, column = self.getpos()
        return self._starts[line - 1] + column

    def _fields(self):
        return self._form["fields"] if self._form else self._outside

    def handle_starttag(self, tag, attrs):
        a = {k: v if v is not None else "" for k, v in reversed(attrs)}      # the first of two equal attributes counts, as in a browser
        self.p.handlers += sum(k.startswith("on") for k in a)
        if tag == "html":
            self.p.language = a.get("lang", "")
        elif tag == "meta" and a.get("name"):
            self.p.meta[a["name"].lower()] = a.get("content", "")
        elif tag == "title" and not self.p.title:
            self._title = []
        elif tag == "form":
            self._form = {"id": a.get("id", ""), "name": a.get("name", ""), "action": a.get("action", ""),
                          "method": (a.get("method") or "get").lower(), "endpoint": a.get("data-endpoint"), "fields": []}
            self.p.forms.append(self._form)
        elif tag in CONTROLS:
            self._control(tag, a)
        elif tag == "label":
            self._label = {"for": a.get("for", ""), "text": [], "field": None}
        elif tag == "fieldset":
            self._legends.append("")
        elif tag == "legend":
            self._legend = []
        elif tag == "option" and self._select is not None:
            self._option = {"value": a.get("value"), "text": []}
        elif tag == "script" and a.get("src"):
            self.p.refs.append({"kind": "script", "href": a["src"]})
        elif tag == "style" or (tag == "script" and a.get("type", "").lower() in CODE_TYPES):
            self._cut = (tag, self._at() + len(self.get_starttag_text()))
        elif tag == "link" and "stylesheet" in a.get("rel", "").lower() and a.get("href"):
            self.p.refs.append({"kind": "style", "href": a["href"]})
        elif tag == "img" and a.get("src"):
            self.p.refs.append({"kind": "image", "href": a["src"]})
            tiny = re.search(r"(?<![\w-])(?:width|height)\s*:\s*[01](?:px)?\s*(?:;|$)", a.get("style", ""))
            if tiny or (a.get("width") in ("0", "1") and a.get("height") in ("0", "1")):
                self.p.pixels.append(a["src"])
        elif tag == "iframe":
            self.p.refs.append({"kind": "frame", "href": a.get("src", "")})
        elif tag == "a" and a.get("href"):
            self.p.links.append(a["href"])

    handle_startendtag = handle_starttag

    def _control(self, tag, a):
        kind = a.get("type", "text").lower() if tag == "input" else tag
        if not a.get("name") or kind in VOID_TYPES:
            return
        f = {"name": a["name"], "type": kind, "required": "required" in a}
        for attribute, key in (("maxlength", "maxLength"), ("minlength", "minLength")):
            if a.get(attribute, "").isdigit():
                f[key] = int(a[attribute])
        if a.get("pattern"):
            f["pattern"] = a["pattern"]
        if kind in ("hidden", "checkbox", "radio") and "value" in a:
            f["value"] = a["value"]
        if self._legends and kind in ("checkbox", "radio"):
            f["group"] = self._legends[-1]
        f["_id"] = a.get("id", "")
        self._fields().append(f)
        if self._label is not None:
            self._label["field"] = f
        if tag == "select":
            f["options"], self._select = [], f

    def handle_endtag(self, tag):
        if self._cut and tag == self._cut[0]:
            text = self.text[self._cut[1]:self._at()]
            if text.strip():
                self.p.inline.append({"kind": tag, "text": text})
            self._cut = None
        elif tag == "form":
            self._form = None
        elif tag == "title" and self._title is not None:
            self.p.title, self._title = _squeeze(self._title), None
        elif tag == "label" and self._label is not None:
            words = _squeeze(self._label["text"])
            if self._label["field"] is not None:
                self._label["field"]["label"] = words
            elif self._label["for"]:
                self._labels[self._label["for"]] = words
            self._label = None
        elif tag == "legend" and self._legend is not None:
            if self._legends:
                self._legends[-1] = _squeeze(self._legend)
            self._legend = None
        elif tag == "fieldset" and self._legends:
            self._legends.pop()
        elif tag == "select":
            self._close_option()
            self._select = None
        elif tag == "option":
            self._close_option()

    def _close_option(self):
        if self._option is not None and self._select is not None:
            words = _squeeze(self._option["text"])
            value = words if self._option["value"] is None else self._option["value"]
            if value:
                self._select["options"].append({"value": value, "label": words})
        self._option = None

    def handle_data(self, data):
        for target in (self._title, self._legend, self._label and self._label["text"], self._option and self._option["text"]):
            if target is not None:
                target.append(data)


def _squeeze(pieces):
    return " ".join("".join(pieces).split())


def outside_code(text: str) -> list:
    """[(is_code, piece)]: the text cut at scripts, styles and comments, whose braces are not placeholders."""
    out, last = [], 0
    for m in re.finditer(r"<(script|style)\b[^>]*>.*?</\1\s*>|<!--.*?-->", text, re.S | re.I):
        out += [(False, text[last:m.start()]), (True, m.group(0))]
        last = m.end()
    return out + [(False, text[last:])]


def read(text: str) -> Parts:
    reader = _Reader(text)
    reader.feed(text)
    reader.close()
    p = reader.p
    if reader._outside:                            # controls a script collects without a <form> around them
        p.forms.append({"id": "", "name": "", "action": "", "method": "", "endpoint": None, "fields": reader._outside})
    for form in p.forms:
        for f in form["fields"]:
            label = reader._labels.get(f.pop("_id"))
            if label and not f.get("label"):
                f["label"] = label
    seen = set()
    for code, piece in outside_code(text):
        if code:
            continue
        p.logic += LOGIC.findall(piece)
        piece = LOGIC.sub("", piece)
        for syntax, pattern in reversed(PLACEHOLDERS):   # the longest brackets first, so {{{x}}} is not also {{x}}
            for m in re.finditer(pattern, piece):
                if (syntax, m.group(1)) not in seen:
                    seen.add((syntax, m.group(1)))
                    p.placeholders.append({"syntax": syntax, "name": m.group(1)})
            piece = re.sub(pattern, "", piece)
    p.placeholders.sort(key=lambda x: (x["syntax"], x["name"]))
    return p
