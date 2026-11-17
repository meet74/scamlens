"""The three follow-up answers as plain text sections, for the web and email.

The Telegram and WhatsApp bots show these behind three buttons. A web page or
an email has no buttons, so it shows all three at once. The text is exactly
what the buttons give, minus lines that only make sense in a chat bot (the
"/country" hint).
"""

from __future__ import annotations

from .followup import BUTTON_LABELS, PAID, REPORT, WHAT, Session, follow_up_text
from .models import CheckResult, Verdict


def advice_sections(result: CheckResult, country_code: str = "") -> list[tuple[str, str]]:
    """[(title, text)] for "What should I do?", "I clicked or paid", "How to report"."""
    if result.verdict is Verdict.NO_RED_FLAGS:
        return []
    lang = result.language if result.language in ("en", "hi", "gu") else "en"
    session = Session(result.scam_type, lang, 0.0)
    sections = []
    for key in (WHAT, PAID, REPORT):
        text = follow_up_text(key, session, lang, country_code)
        kept = [line for line in text.splitlines() if "/country" not in line]
        sections.append((BUTTON_LABELS[key][lang], "\n".join(kept).strip()))
    return sections
