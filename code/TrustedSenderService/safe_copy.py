"""safe_copy: the words of a message and nothing that can do harm, so that somebody can tell whether they wrote it.

make(raw) -> {from, subject, date, text, truncated, attachments}: short, for a person. Attachments are counted.
read(raw) -> {from, subject, date, text, attachments, unread}: all of it. This is what is searched for stop words and what an agent gets
(message_reader.py), so that an agent never gets a word that was not searched. attachments: the name, type and size of each. unread: why not all of it
could be read (encrypted | damaged | too-large), or None.

Text only: no markup, no picture, nothing loaded from anywhere. No attachment is ever opened; a message inside the message is one. A web address is written so that no program makes a link of it
(hxxps://shop[.]example), and behind the words of a link stands the site that it leads to. Characters that hide or turn text around are left out.
It is still what somebody else wrote: whoever shows it has to show it as text."""
import re
import unicodedata
from email import errors, policy
from email.header import decode_header, make_header
from email.parser import BytesParser
from html.parser import HTMLParser
from urllib.parse import urlsplit

MAX_TEXT, MAX_LINE, MAX_PARTS = 20_000, 300, 200
MAX_READ = 2_000_000                                                     # characters; what is longer counts as not read
_ENCODINGS = {"", "7bit", "8bit", "binary", "quoted-printable", "base64"}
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
        elif tag == "body":
            self.unseen = 0                                              # a head that nobody closed ends here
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
    """(the parts, whether these are all, what holds them together), without looking inside a message that is attached. In order, and not without end."""
    waiting, found, around = [message], [], []
    while waiting and len(found) < MAX_PARTS:
        part = waiting.pop(0)
        if part.get_content_maintype() == "multipart" and isinstance(part.get_payload(), list):
            waiting = part.get_payload() + waiting
            around.append(part)
        else:
            found.append(part)
    return found, not waiting, around


def _text(part) -> tuple:
    """(the text, whether it could be read as what it says it is)"""
    encoding = str(part.get("Content-Transfer-Encoding", "")).strip().lower()
    raw = part.get_payload(decode=True) or b""
    sound = encoding in _ENCODINGS and not any(isinstance(d, errors.InvalidBase64LengthDefect) for d in part.defects)
    charset = part.get_content_charset() or "utf-8"
    for name in dict.fromkeys((charset, "utf-8")):
        try:
            return raw.decode(name), sound
        except (LookupError, ValueError):
            pass
    try:                                                                # many say utf-8 or ascii and mean this
        "".encode(charset)
        return raw.decode("cp1252", "replace"), sound
    except (LookupError, ValueError):
        return raw.decode("utf-8", "replace"), False


def _plain(value) -> str:
    try:
        value = str(make_header(decode_header(str(value)))) if value is not None else ""
    except Exception:
        value = str(value)
    return " ".join(_clean(value).split())


def _encrypted(parts) -> bool:
    """Any part, also one that a sender calls an attachment: the words may be in there."""
    return any(part.get_content_type() in ("multipart/encrypted", "application/pkcs7-mime", "application/x-pkcs7-mime", "application/pgp-encrypted")
               or str(part.get_filename() or "").lower().endswith(".p7m") for part in parts)


def _attachment(part) -> dict:
    """From its headers and the length of what is there. It is not decoded."""
    payload = part.get_payload()
    size = len(payload) if isinstance(payload, str) else None
    if size is not None and str(part.get("Content-Transfer-Encoding", "")).strip().lower() == "base64":
        size = (size - payload.count("\n") - payload.count("\r")) * 3 // 4
    return {"name": _plain(part.get_filename()), "type": part.get_content_type(), **({} if size is None else {"size": size})}


def read(raw: bytes) -> dict:
    try:
        message = BytesParser(policy=policy.compat32).parsebytes(raw)
        parts, all_of_them, around = _parts(message)
        unread = "encrypted" if _encrypted(around + parts) else None if all_of_them else "too-large"
        words, pages, attachments = [], [], []
        for part in parts:
            kind = part.get_content_type()
            if part.get_content_maintype() == "multipart":                # it says that it has parts, and they cannot be told apart
                unread = unread or "damaged"
            elif part.get_content_disposition() == "attachment" or part.get_filename() or kind not in ("text/plain", "text/html"):
                attachments.append(_attachment(part))
            else:
                text, sound = _text(part)
                unread = unread or (None if sound else "damaged")
                if "-----BEGIN PGP MESSAGE-----" in text:
                    unread = "encrypted"
                if kind == "text/plain":
                    words.append(text)
                else:
                    reader = _Words()
                    reader.feed(text)
                    reader.close()
                    pages.append("".join(reader.out))
        # both, if there are both: a forger can write something else for each kind of reader
        text = "\n\n".join(filter(None, ("\n".join(words).strip(), "\n".join(pages).strip())))
        if len(text) > MAX_READ:
            text, unread = text[:MAX_READ], unread or "too-large"
        text = re.sub(r"[ \t]*\n[ \t]*", "\n", _clean(text))
        text = re.sub(r"\n{3,}", "\n\n", text).strip()
        return {"from": _plain(message.get("From")), "subject": _plain(message.get("Subject")), "date": _plain(message.get("Date")),
                "text": text, "attachments": attachments, "unread": unread}
    except (RecursionError, MemoryError, Exception) as exc:            # whatever a stranger sent is not an error of ours
        raise Unreadable(type(exc).__name__) from None


def outgoing(sender: str, subject: str, text: str | None, html: str | None) -> dict:
    """The words of a message that has not been sent yet, as read() gives them."""
    pages = []
    if html:
        reader = _Words()
        reader.feed(html)
        reader.close()
        pages.append("".join(reader.out))
    return {"from": _plain(sender), "subject": _plain(subject), "date": "", "text": _clean("\n\n".join([text or "", *pages])).strip(), "attachments": [], "unread": None}


def make(raw: bytes) -> dict:
    whole = read(raw)
    return {**{k: whole[k][:MAX_LINE] for k in ("from", "subject", "date")}, "text": whole["text"][:MAX_TEXT], "truncated": len(whole["text"]) > MAX_TEXT,
            "attachments": len(whole["attachments"])}
