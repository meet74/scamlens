"""Find the email the person is really asking about inside what they sent us.

When someone forwards a scam to us, the message we receive is FROM THEM. If we
treated it as the suspicious email, we would judge the wrong sender. So:

* attached: "Forward as attachment" keeps the original whole. We check it.
* inline: Gmail, Outlook and Apple Mail paste the original's From/Subject into
  the body. We read them back out. The sender is then only what the forwarder's
  mail app wrote down, so no authentication result is trusted for it.
* plain: they just pasted text. There is no sender to judge at all, so the
  forwarder's own address is never used as a red flag.

Nothing here is run or opened.
"""

from __future__ import annotations

import dataclasses
import email
import re
from dataclasses import dataclass
from email import policy

from ..inbox.parse import EmailDoc, _address, _domain_of, parse_email

_MARKERS = (
    re.compile(r"^-{2,}\s*Forwarded message\s*-{2,}$", re.I),
    re.compile(r"^Begin forwarded message:$", re.I),
    re.compile(r"^-{2,}\s*Original Message\s*-{2,}$", re.I),
)
_HEADER = re.compile(r"^(From|Date|Sent|To|Cc|Subject|Reply-To):\s*(.*)$", re.I)
_FROM_LINE = re.compile(r"^From:", re.I)
_SUBJECT_LINE = re.compile(r"^Subject:", re.I)
_EMAIL = re.compile(r"[\w.+-]+@[\w.-]+\.\w+")
_SUBJECT_PREFIX = re.compile(r"^((fwd?|fw|re)\s*:\s*)+", re.I)
_MAX_HEADER_LINES = 8


@dataclass
class Submission:
    doc: EmailDoc
    kind: str  # "attached" | "inline" | "plain"
    empty: bool


def _is_empty(doc: EmailDoc) -> bool:
    return not (doc.text.strip() or doc.anchors or doc.images or doc.pdfs or doc.attachment_names)


def _attached(raw: bytes) -> bytes | None:
    message = email.message_from_bytes(raw, policy=policy.default)
    for part in message.walk():
        if part.get_content_type() == "message/rfc822":
            payload = part.get_payload(0)
            return payload.as_bytes() if hasattr(payload, "as_bytes") else None
    for part in message.walk():
        if (part.get_filename() or "").lower().endswith(".eml"):
            data = part.get_payload(decode=True)
            if data:
                return data
    return None


def _clean(line: str) -> str:
    return re.sub(r"^[>*\s]+", "", line.replace("*", "")).strip()


def _find_marker(lines: list[str]) -> int | None:
    """Index of the line where the forwarded header block starts, or None."""
    cleaned = [_clean(line) for line in lines]
    for index, line in enumerate(cleaned):
        if any(marker.match(line) for marker in _MARKERS):
            return index + 1
    for index, line in enumerate(cleaned):
        if _FROM_LINE.match(line) and any(_SUBJECT_LINE.match(n) for n in cleaned[index + 1:index + 5]):
            return index
    return None


def _read_block(lines: list[str], start: int) -> tuple[dict[str, str], int]:
    """The header lines after a marker, and the index where the body starts."""
    fields: dict[str, str] = {}
    index = start
    while index < len(lines) and not _clean(lines[index]):  # Apple leaves a blank line first
        index += 1
    taken = 0
    while index < len(lines) and taken < _MAX_HEADER_LINES:
        line = _clean(lines[index])
        if not line:
            break
        match = _HEADER.match(line)
        if not match:
            break
        fields.setdefault(match.group(1).lower(), match.group(2).strip())
        taken += 1
        index += 1
    while index < len(lines) and not _clean(lines[index]):
        index += 1
    return fields, index


def _sender(value: str) -> tuple[str, str]:
    name, address = _address(value)
    if not _EMAIL.fullmatch(address.strip()):
        found = _EMAIL.search(value)
        if not found:
            return "", ""
        address = found.group(0)
        name = value[: found.start()]
    name = re.sub(r"(?i)\[?mailto:?", "", name)
    return name.strip(" \t\"'<>[]()"), address.strip().lower()


def extract_submission(raw: bytes) -> Submission:
    inner = _attached(raw)
    if inner is not None:
        doc = parse_email(inner)
        return Submission(doc, "attached", _is_empty(doc))

    outer = parse_email(raw)
    lines = outer.text.splitlines()
    start = _find_marker(lines)
    if start is not None:
        fields, body_start = _read_block(lines, start)
        name, address = _sender(fields.get("from", ""))
        if address:
            doc = dataclasses.replace(
                outer, from_name=name, from_address=address, from_domain=_domain_of(address),
                reply_to_domain="", auth={}, subject=fields.get("subject", "")[:300],
                text="\n".join(lines[body_start:]).strip(),
            )
            return Submission(doc, "inline", _is_empty(doc))

    doc = dataclasses.replace(
        outer, from_name="", from_address="", from_domain="", reply_to_domain="", auth={},
        subject=_SUBJECT_PREFIX.sub("", outer.subject).strip(),
    )
    return Submission(doc, "plain", _is_empty(doc))
