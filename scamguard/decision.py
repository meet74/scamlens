"""Layer 4: one decision from all the votes.

The whole safety design lives in this small file:

* Hard evidence wins. One hard signal -> LIKELY_SCAM.
* The AI can raise the risk. It can never lower it. If rules found a red
  flag and the AI says "looks fine", the red flag stands.
* Nothing found never becomes "safe" - only "no red flags found".
"""

from __future__ import annotations

from .models import AIJudgement, Signal, Strength, Verdict

AI_CONFIDENT = 0.8
AI_WORTH_A_WARNING = 0.5


def decide(signals: list[Signal], ai: AIJudgement | None) -> Verdict:
    hard = [s for s in signals if s.strength is Strength.HARD]
    soft = {s.code for s in signals if s.strength is Strength.SOFT}
    weak = {s.code for s in signals if s.strength is Strength.WEAK}

    ai_says_scam = ai is not None and ai.is_scam
    ai_confident = ai_says_scam and ai.confidence >= AI_CONFIDENT
    ai_warns = ai_says_scam and ai.confidence >= AI_WORTH_A_WARNING

    if hard:
        return Verdict.LIKELY_SCAM
    if ai_confident:
        return Verdict.LIKELY_SCAM
    if len(soft) >= 2:
        return Verdict.LIKELY_SCAM
    if len(soft) == 1 and len(weak) >= 2:
        return Verdict.LIKELY_SCAM
    if len(soft) == 1 and ai_warns:
        return Verdict.LIKELY_SCAM
    if soft or ai_warns or len(weak) >= 2:
        return Verdict.SUSPICIOUS
    return Verdict.NO_RED_FLAGS
