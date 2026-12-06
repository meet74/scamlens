"""Build the shared service from environment variables (see .env.example)."""

from __future__ import annotations

import os

from .ai_judge import BudgetedJudge, ClaudeJudge, NoAIJudge
from .pipeline import ScamGuardService
from .reputation import NoReputation, OnlineReputation
from .unmask import LinkUnmasker, NoUnmasker


def _flag(name: str, default: str = "false") -> bool:
    return os.getenv(name, default).strip().lower() in {"1", "true", "yes", "on"}


def disclosures_from_env(env=os.environ, whatsapp: bool = False, api: bool = False):
    """The facts /privacy needs that the service object does not hold."""
    from .web.app import Disclosures

    def on(name: str, default: str = "false") -> bool:
        return (env.get(name) or default).strip().lower() in {"1", "true", "yes", "on"}

    reputation = on("SCAMGUARD_REPUTATION")
    return Disclosures(
        whatsapp=whatsapp, api=api,
        link_lookup=on("SCAMGUARD_UNMASK_LINKS", "true"),
        domain_lookup=reputation,
        safe_browsing=reputation and bool((env.get("SAFE_BROWSING_API_KEY") or "").strip()),
        contact_email=(env.get("FG_CONTACT_EMAIL") or "").strip(),
    )


def feedback_from_env(env=os.environ):
    """"Was this right?" answers are kept only when FG_FEEDBACK_DB names a file (see docs/FEEDBACK.md)."""
    from .feedback import Feedback, FeedbackStore

    path = (env.get("FG_FEEDBACK_DB") or "").strip()
    return Feedback(FeedbackStore(path) if path else None)


def build_service() -> ScamGuardService:
    ai = ClaudeJudge() if os.getenv("ANTHROPIC_API_KEY") else NoAIJudge()

    if _flag("SCAMGUARD_REPUTATION"):
        reputation = OnlineReputation(safe_browsing_key=os.getenv("SAFE_BROWSING_API_KEY"))
    else:
        reputation = NoReputation()

    ai_channels = {"telegram", "cli"}
    if _flag("SCAMGUARD_AI_ON_WHATSAPP"):
        ai_channels.add("whatsapp")
    if _flag("SCAMGUARD_AI_ON_WEB"):  # off by default: web text would go to Anthropic
        ai_channels.add("web")

    # Cost guard: at most this many AI calls a day per process. 0 = no cap.
    cap = int(os.getenv("SCAMGUARD_AI_DAILY_CAP", "500") or 500)
    if cap > 0 and not isinstance(ai, NoAIJudge):
        ai = BudgetedJudge(ai, cap)

    # On by default: we only ever ask known link shorteners where a link goes.
    unmasker = LinkUnmasker() if _flag("SCAMGUARD_UNMASK_LINKS", "true") else NoUnmasker()

    return ScamGuardService(reputation=reputation, ai=ai, ai_channels=ai_channels, unmasker=unmasker,
                            feedback=feedback_from_env())
