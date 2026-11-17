"""Telling you about a risky email: a short Telegram message.

Alerts go from your own bot to your own chat. Links and addresses in them
are defanged (evil[.]top), so an alert never contains anything tappable.
"""

from __future__ import annotations

import logging
import re
from typing import Protocol

import httpx

from ..models import CheckResult, Verdict
from ..reply import _FLAGS, _reveal_lines, MAX_FLAGS
from .parse import EmailDoc

log = logging.getLogger(__name__)

_HEADLINE = {
    Verdict.LIKELY_SCAM: "🚨 Likely scam email",
    Verdict.SUSPICIOUS: "⚠️ Suspicious email",
}
_ACTION = {
    Verdict.LIKELY_SCAM: "It's labelled in your inbox. Don't click its links, scan its QR codes or open its attachments.",
    Verdict.SUSPICIOUS: "It's labelled in your inbox. Check with the sender through a contact you already have before acting on it.",
}


class Alerter(Protocol):
    async def send(self, text: str) -> None: ...


class NoAlerter:
    async def send(self, text: str) -> None:
        return None


class TelegramAlerter:
    def __init__(self, token: str, chat_id: str, client: httpx.AsyncClient | None = None):
        self._url = f"https://api.telegram.org/bot{token}/sendMessage"
        self._chat_id = chat_id
        self._client = client or httpx.AsyncClient(timeout=10.0)

    async def send(self, text: str) -> None:
        response = await self._client.post(self._url, json={
            "chat_id": self._chat_id,
            "text": text[:4000],
            "link_preview_options": {"is_disabled": True},
        })
        response.raise_for_status()


_LINKISH = re.compile(r"(?i)\b((?:https?://)?(?:[a-z0-9-]+\.)+[a-z]{2,})(/\S*)?")


def defang_text(text: str) -> str:
    """'Verify at paypal-help.top/x' -> 'Verify at paypal-help[.]top' (path dropped)."""
    return _LINKISH.sub(lambda m: re.sub(r"^https?://", "", m.group(1)).replace(".", "[.]"), text)


def alert_title(text: str) -> str:
    """First line without its emoji: '🚨 Likely scam email' -> 'Likely scam email'."""
    first = text.strip().splitlines()[0] if text.strip() else ""
    return re.sub(r"^[^A-Za-z0-9]+", "", first).strip()


def minimal_alert(text: str) -> str:
    """Headline plus the action line only: no From, Subject or reasons."""
    lines = [line for line in text.strip().splitlines() if line.strip()]
    if len(lines) < 2:
        return "\n".join(lines)
    return lines[0] + "\n" + lines[-1]


def format_alert(doc: EmailDoc, result: CheckResult) -> str:
    lines = [_HEADLINE[result.verdict], ""]
    local, _, domain = doc.from_address.partition("@")
    address = f"{local}@{domain.replace('.', '[.]')}" if domain else doc.from_address
    sender = f"{defang_text(doc.from_name)} <{address}>" if doc.from_name else address
    lines.append(f"From: {sender}"[:200])
    if doc.subject:
        lines.append(f"Subject: {defang_text(doc.subject)}"[:200])

    reasons = [_FLAGS[s.code]["en"] for s in result.signals if s.code in _FLAGS]
    reasons = list(dict.fromkeys(reasons))[:MAX_FLAGS]
    if not reasons and result.ai and result.ai.is_scam:
        reasons = [_FLAGS["ai_flag"]["en"]]
    if reasons:
        lines += ["", "Why:", *[f"• {r}" for r in reasons]]

    reveal = _reveal_lines(result, "en")
    hidden = [s.evidence for s in result.signals if s.code == "link_text_mismatch" and s.evidence]
    if hidden:
        shown, _, real = hidden[0].partition(" -> ")
        reveal.append(f"🔗 A link shows {shown.replace('.', '[.]')} but goes to {real.replace('.', '[.]')}")
    if reveal:
        lines += ["", *reveal]

    lines += ["", _ACTION[result.verdict]]
    return "\n".join(lines)
