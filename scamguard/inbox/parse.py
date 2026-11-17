"""Turn a raw email into the parts a scam check needs.

What scammers hide, and where we look for it:
* The real link behind the text you see: <a href="evil.top">paypal.com</a>
* QR codes in images and PDF attachments (filters can't read them)
* A friendly display name on a stranger's address: "PayPal" <x@gmail.com>
* A Reply-To that sends your answer somewhere else
* Failed sender checks (SPF, DKIM, DMARC) recorded by YOUR mail server

Nothing here opens a link, runs a script or executes an attachment.
"""

from __future__ import annotations

import email
import re
from dataclasses import dataclass, field
from email import policy
from email.message import EmailMessage
from email.utils import getaddresses
from html.parser import HTMLParser

from ..extract import registrable_domain

MAX_BODY_CHARS = 20000
MAX_IMAGES = 6
MAX_PDFS = 3
MAX_IMAGE_BYTES = 5 * 1024 * 1024
MAX_PDF_BYTES = 10 * 1024 * 1024


@dataclass
class EmailDoc:
    message_id: str = ""
    subject: str = ""
    from_name: str = ""
    from_address: str = ""
    from_domain: str = ""
    reply_to_domain: str = ""
    auth: dict[str, str] = field(default_factory=dict)  # {"spf": "pass", "dmarc": "fail"}
    text: str = ""
    anchors: list[tuple[str, str]] = field(default_factory=list)  # (href, text shown)
    images: list[bytes] = field(default_factory=list)
    pdfs: list[bytes] = field(default_factory=list)
    attachment_names: list[str] = field(default_factory=list)


class _HTMLText(HTMLParser):
    """HTML -> visible text, plus every link's real target and shown text."""

    SKIP = {"script", "style", "head", "title", "noscript"}
    BREAKS = {"br", "p", "div", "tr", "li", "h1", "h2", "h3", "h4", "table"}

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []
        self.anchors: list[tuple[str, str]] = []
        self._skip = 0
        self._href: str | None = None
        self._anchor_text: list[str] = []

    def handle_starttag(self, tag, attrs):
        if tag in self.SKIP:
            self._skip += 1
        elif tag == "a":
            self._href = dict(attrs).get("href") or ""
            self._anchor_text = []
        elif tag in self.BREAKS:
            self.parts.append("\n")

    def handle_endtag(self, tag):
        if tag in self.SKIP and self._skip:
            self._skip -= 1
        elif tag == "a" and self._href is not None:
            self.anchors.append((self._href.strip(), " ".join("".join(self._anchor_text).split())))
            self._href = None

    def handle_data(self, data):
        if self._skip:
            return
        self.parts.append(data)
        if self._href is not None:
            self._anchor_text.append(data)

    def text(self) -> str:
        return re.sub(r"[ \t\r\f\v]+", " ", re.sub(r"\n\s*\n+", "\n", "".join(self.parts))).strip()


def html_to_text(html: str) -> tuple[str, list[tuple[str, str]]]:
    parser = _HTMLText()
    try:
        parser.feed(html)
        parser.close()
    except Exception:  # malformed HTML: keep whatever we got
        pass
    return parser.text(), parser.anchors


def _first_auth_results(message: EmailMessage) -> dict[str, str]:
    """SPF/DKIM/DMARC results, from the TOP Authentication-Results header only.

    Your own mail server adds the top one. Lower ones may have been written by
    the sender, so they can't be trusted.
    """
    headers = message.get_all("Authentication-Results") or []
    if not headers:
        return {}
    found = {}
    for check in ("spf", "dkim", "dmarc"):
        match = re.search(rf"\b{check}=(\w+)", str(headers[0]), re.I)
        if match:
            found[check] = match.group(1).lower()
    return found


def _address(header_value: str) -> tuple[str, str]:
    pairs = getaddresses([header_value or ""])
    return pairs[0] if pairs else ("", "")


def _domain_of(address: str) -> str:
    return registrable_domain(address.rsplit("@", 1)[-1].lower()) if "@" in address else ""


def parse_email(raw: bytes) -> EmailDoc:
    message = email.message_from_bytes(raw, policy=policy.default)
    name, address = _address(str(message.get("From", "")))
    _, reply_to = _address(str(message.get("Reply-To", "")))
    doc = EmailDoc(
        message_id=str(message.get("Message-ID", "")).strip(),
        subject=" ".join(str(message.get("Subject", "")).split())[:300],
        from_name=name.strip(),
        from_address=address.strip().lower(),
        from_domain=_domain_of(address),
        reply_to_domain=_domain_of(reply_to),
        auth=_first_auth_results(message),
    )

    plain: list[str] = []
    html_text: list[str] = []
    for part in message.walk():
        if part.is_multipart():
            continue
        content_type = part.get_content_type()
        filename = part.get_filename() or ""
        if filename:
            doc.attachment_names.append(filename[:200])
        try:
            if content_type == "text/plain" and not filename:
                plain.append(part.get_content())
            elif content_type == "text/html" and not filename:
                text, anchors = html_to_text(part.get_content())
                html_text.append(text)
                doc.anchors.extend(anchors)
            elif content_type.startswith("image/") and len(doc.images) < MAX_IMAGES:
                data = part.get_payload(decode=True) or b""
                if 0 < len(data) <= MAX_IMAGE_BYTES:
                    doc.images.append(data)
            elif (content_type == "application/pdf" or filename.lower().endswith(".pdf")) and len(doc.pdfs) < MAX_PDFS:
                data = part.get_payload(decode=True) or b""
                if 0 < len(data) <= MAX_PDF_BYTES:
                    doc.pdfs.append(data)
        except Exception:  # one broken part must not hide the rest of the email
            continue

    # Plain text if the sender gave one; otherwise the HTML's visible text.
    body = "\n".join(plain).strip() or "\n".join(html_text).strip()
    doc.text = body[:MAX_BODY_CHARS]
    return doc
