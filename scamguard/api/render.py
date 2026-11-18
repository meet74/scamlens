"""Turn a CheckResult into the JSON the contract describes.

reply.py builds one text blob for chat apps. The API needs the pieces apart
(headline, reasons, advice, report), so they are assembled here from the same
phrase tables. Nothing here ever says a message is "safe".
"""

from __future__ import annotations

import re

from ..followup import country_lines
from ..models import CheckResult, Strength, Verdict
from ..reply import (
    ACTIONS as _ACTION, FLAG_TEXT as _FLAGS, HEADLINES as _HEADLINE, PARTIAL_NOTES as _PARTIAL,
    AI_FLAG_CONFIDENCE, MAX_FLAGS, display_codes, media_note_text, reveal_lines as _reveal_lines,
)

_LEADING_SYMBOLS = re.compile(r"^[^\w]+")  # drop emoji and variation selectors before the words


def _plain(text: str) -> str:
    return _LEADING_SYMBOLS.sub("", text).strip()


def build_response(result: CheckResult, country: str = "") -> dict:
    lang = result.language if result.language in ("en", "hi", "gu") else "en"
    verdict = result.verdict

    reasons: list[str] = []
    if verdict is not Verdict.NO_RED_FLAGS:
        order = {Strength.HARD: 0, Strength.SOFT: 1, Strength.WEAK: 2}
        codes = [s.code for s in sorted(result.signals, key=lambda s: order[s.strength])]
        if result.ai and result.ai.is_scam and result.ai.confidence >= AI_FLAG_CONFIDENCE:
            codes.append("ai_flag")
        reasons = [_FLAGS[c][lang] for c in display_codes(codes) if c in _FLAGS][:MAX_FLAGS]
        reasons += [_plain(line) for line in _reveal_lines(result, lang)]

    advice = _ACTION[verdict][lang]
    if not result.fully_checked:
        advice += " " + _PARTIAL[lang]
    media_note = getattr(result, "media_note", "") or ""
    if media_note:
        advice += " " + media_note_text(str(media_note), lang).replace("\n", " ")

    checked = list(result.checked)
    if getattr(result, "transcript_used", False) and "transcript" not in checked:
        checked.append("transcript")

    report = country_lines(country, lang, "short") if verdict is not Verdict.NO_RED_FLAGS else ""
    if not isinstance(report, str):
        report = " ".join(report)

    return {
        "status": "done",
        "verdict": verdict.value,
        "headline": _plain(_HEADLINE[verdict][lang]),
        "reasons": reasons,
        "advice": advice,
        "report": report,
        "scam_type": result.scam_type or "",
        "checked": checked,
        "language": result.language,
    }
