"""safe_copy: the words of a message and nothing that can do harm, so that somebody can tell whether they wrote it.

make(raw) -> {from, subject, date, text, truncated, attachments}. Text only: no markup, no picture, nothing loaded from anywhere. Attachments are
counted and neither named nor opened; a message inside the message is one. A web address is written so that no program makes a link of it
(hxxps://shop[.]example), and behind the words of a link stands the site that it leads to. Characters that hide or turn text around are left out.
It is still what somebody else wrote: whoever shows it has to show it as text."""
import re
import unicodedata
from email import policy
from email.header import decode_header, make_header
from email.parser import BytesParser
from html.parser import HTMLParser
from urllib.parse import urlsplit

MAX_TEXT, MAX_LINE, MAX_PARTS = 20_000, 300, 200
_ADDRESS = re.compile(r"(?i)\b(?:[a-z][a-z0-9+.-]{1,20}://|www\.)[^\s<>\"']+")
_UNSEEN = {"head", "style", "script", "title", "template", "noscript", "object", "iframe", "svg"}
_BREAKS = {"p", "div", "br", "tr", "li", "h1", "h2", "h3", "h4", "h5", "h6", "blockquote", "table", "hr"}


class Unreadable(Exception):
    pass


def _harmless(match) -> str:
    return re.sub(r"(?i)^http", "hxxp", match.group(0)).replace(".", "[.]")


def _clean(text: str) -> str:
    """No control characters, and none that are invisible or change the direction (Unicode Cf)."""
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    text = "".join(c for c in text if c in "\n\t" or unicodedata.category(c) not in ("Cc", "Cf", "Co", "Cs", "Zl", "Zp"))
    return _ADDRESS.sub(_harmless, text)


class _Words(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.out, self.unseen, self.links = [], 0, []

    def handle_starttag(self, tag, attrs):
        if tag in _UNSEEN:
            self.unseen += 1
        elif tag in _BREAKS:
            self.out.append("\n")
        elif tag == "a":
            self.links.append(dict(attrs).get("href") or "")
        elif tag == "img":
            self.out.append(" [picture] ")

    def handle_startendtag(self, tag, attrs):
        if tag not in _UNSEEN:
            self.handle_starttag(tag, attrs)
            self.handle_endtag(tag)

    def handle_endtag(self, tag):
        if tag in _UNSEEN:
            self.unseen = max(0, self.unseen - 1)
        elif tag in _BREAKS:
            self.out.append("\n")
        elif tag == "a" and self.links:
            href = self.links.pop()
            try:
                host = urlsplit(href.strip()).hostname
            except ValueError:
                host = None
            if href:
                self.out.append(f" [link to {host.replace('.', '[.]') if host else 'something else'}] ")

    def handle_data(self, data):
        if not self.unseen:
            self.out.append(re.sub(r"\s+", " ", data))


def _parts(message):
    """The parts, without looking inside a message that is attached. In order, and not without end."""
    waiting, found = [message], []
    while waiting and len(found) < MAX_PARTS:
        part = waiting.pop(0)
        if part.get_content_maintype() == "multipart" and isinstance(part.get_payload(), list):
            waiting = part.get_payload() + waiting
        else:
            found.append(part)
    return found


def _text(part) -> str:
    raw = part.get_payload(decode=True) or b""
    try:
        return raw.decode(part.get_content_charset() or "utf-8", "replace")
    except (LookupError, ValueError):
        return raw.decode("utf-8", "replace")


def _header(message, name) -> str:
    value = message.get(name)
    try:
        value = str(make_header(decode_header(str(value)))) if value is not None else ""
    except Exception:
        value = ""
    return " ".join(_clean(value).split())[:MAX_LINE]


def make(raw: bytes) -> dict:
    try:
        message = BytesParser(policy=policy.compat32).parsebytes(raw)
        parts = _parts(message)
        words, pages, attachments = [], [], 0
        for part in parts:
            kind = part.get_content_type()
            if part.get_content_disposition() == "attachment" or part.get_filename() or kind not in ("text/plain", "text/html"):
                attachments += 1
            elif kind == "text/plain":
                words.append(_text(part))
            else:
                reader = _Words()
                reader.feed(_text(part))
                reader.close()
                pages.append("".join(reader.out))
        # both, if there are both: a forger can write something else for each kind of reader
        text = "\n\n".join(filter(None, ("\n".join(words).strip(), "\n".join(pages).strip())))
        text = re.sub(r"[ \t]*\n[ \t]*", "\n", _clean(text))
        text = re.sub(r"\n{3,}", "\n\n", text).strip()
    except (RecursionError, MemoryError, Exception) as exc:            # whatever a stranger sent is not an error of ours
        raise Unreadable(type(exc).__name__) from None
    return {"from": _header(message, "From"), "subject": _header(message, "Subject"), "date": _header(message, "Date"),
            "text": text[:MAX_TEXT], "truncated": len(text) > MAX_TEXT, "attachments": attachments}
