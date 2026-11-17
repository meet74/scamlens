"""Score the checker against labelled messages.

    python evals/run_evals.py            # rules only (no keys needed)

Prints the numbers that the plan's pass targets are written against, and
lists every miss so you can see exactly what to fix.
"""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from scamguard.models import IncomingMessage, Verdict  # noqa: E402
from scamguard.pipeline import check_message  # noqa: E402
from scamguard.reply import detect_language  # noqa: E402


async def main() -> int:
    rows = [json.loads(line) for line in (Path(__file__).parent / "messages.jsonl").read_text(encoding="utf-8").splitlines() if line.strip()]
    scams = [r for r in rows if r["label"] == "scam"]
    legit = [r for r in rows if r["label"] == "legit"]
    caught = flagged_likely = missed = false_alarm = lang_ok = 0
    notes: list[str] = []

    for row in rows:
        result = await check_message(IncomingMessage("eval", "eval", row["text"]))
        expected_lang = row["lang"] if row["lang"] in ("hi", "gu") else "en"
        lang_ok += detect_language(row["text"]) == expected_lang
        if row["label"] == "scam":
            if result.verdict is Verdict.NO_RED_FLAGS:
                missed += 1
                notes.append(f"MISSED       {row['id']} ({row['type']}, {row['lang']})")
            else:
                caught += 1
                flagged_likely += result.verdict is Verdict.LIKELY_SCAM
        elif result.verdict is Verdict.LIKELY_SCAM:
            false_alarm += 1
            notes.append(f"FALSE ALARM  {row['id']} ({row['type']}, {row['lang']}): {[s.code for s in result.signals]}")
        elif result.verdict is Verdict.SUSPICIOUS:
            notes.append(f"over-cautious {row['id']} ({row['type']}, {row['lang']}): {[s.code for s in result.signals]}")

    print(f"Messages: {len(rows)}  ({len(scams)} scams, {len(legit)} legitimate)")
    print(f"Scams flagged (likely or suspicious): {caught}/{len(scams)} = {caught / len(scams):.0%}   target 95%")
    print(f"  of which 'likely scam':             {flagged_likely}/{len(scams)}")
    print(f"Scams missed ('no red flags'):        {missed}/{len(scams)}")
    print(f"Legit marked 'likely scam':           {false_alarm}/{len(legit)} = {false_alarm / len(legit):.0%}   target 10% or less")
    print(f"Reply language correct:               {lang_ok}/{len(rows)} = {lang_ok / len(rows):.0%}   target 98%")
    for note in notes:
        print(" ", note)
    return 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
