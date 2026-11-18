"""Inbox Guard from the terminal.

Check saved emails (no accounts needed):
    python -m scamguard.inbox check evals/emails/*.eml

Watch your inbox:
    python -m scamguard.inbox watch            # runs until you stop it
    python -m scamguard.inbox watch --once     # one pass, then exit
    python -m scamguard.inbox watch --dry-run  # check and alert, but don't label
    python -m scamguard.inbox watch --backfill 20   # also check the 20 newest emails

Settings come from environment variables; see .env.example.
"""

from __future__ import annotations

import argparse
import asyncio
import logging
import os
import sys
from pathlib import Path

from ..ai_judge import ClaudeJudge, NoAIJudge
from ..config import _flag
from ..models import Verdict
from ..reputation import NoReputation, OnlineReputation
from ..unmask import LinkUnmasker, NoUnmasker
from .alerters import build_alerter
from .alerts import NoAlerter, format_alert
from .checks import check_email
from .mailbox import ImapMailbox
from .parse import parse_email
from .watcher import InboxGuard
from ..envfile import load as load_env


def _components():
    ai = NoAIJudge()
    if _flag("SCAMGUARD_AI_ON_EMAIL", "false") and os.environ.get("ANTHROPIC_API_KEY"):
        ai = ClaudeJudge()  # opt-in: email text goes to Anthropic for the review
    reputation = OnlineReputation(os.environ.get("SAFE_BROWSING_API_KEY")) if _flag("SCAMGUARD_REPUTATION", "false") else NoReputation()
    unmasker = LinkUnmasker() if _flag("SCAMGUARD_UNMASK_LINKS", "true") else NoUnmasker()
    return reputation, ai, unmasker


async def _check_files(paths: list[str]) -> int:
    reputation, ai, unmasker = _components()
    worst = 0
    for path in paths:
        doc = parse_email(Path(path).read_bytes())
        result = await check_email(doc, reputation, ai, unmasker)
        print(f"== {path}")
        if result.verdict is Verdict.NO_RED_FLAGS:
            print("No red flags found.")
        else:
            print(format_alert(doc, result))
            worst = max(worst, 2 if result.verdict is Verdict.LIKELY_SCAM else 1)
        print("Signals:", ", ".join(s.code for s in result.signals) or "-")
        print()
    return worst


def _build_guard(args) -> InboxGuard:
    user, password = os.environ.get("IMAP_USER"), os.environ.get("IMAP_PASSWORD")
    if not user or not password:
        raise SystemExit("Set IMAP_USER and IMAP_PASSWORD (for Gmail: an app password). See README.")
    label = not args.dry_run and _flag("INBOX_LABELS", "true")
    mailbox = ImapMailbox(
        host=os.environ.get("IMAP_HOST", "imap.gmail.com"),
        user=user,
        password=password,
        folder=os.environ.get("IMAP_FOLDER", "INBOX"),
        writable=label,
    )
    alerter = build_alerter()
    if isinstance(alerter, NoAlerter):
        logging.warning("No alerts configured: set INBOX_ALERTS (email, ntfy or telegram). See README.")
    level = Verdict.LIKELY_SCAM if os.environ.get("INBOX_ALERT_LEVEL", "suspicious") == "likely_scam" else Verdict.SUSPICIOUS
    reputation, ai, unmasker = _components()
    return InboxGuard(
        mailbox, Path(os.environ.get("INBOX_STATE_FILE", ".inbox_guard_state.json")),
        alerter=alerter, reputation=reputation, ai=ai, unmasker=unmasker,
        label=label, alert_level=level, backfill=args.backfill,
    )


async def _once(guard: InboxGuard):
    """One pass. A digest alerter would otherwise lose its buffer at exit, so flush it."""
    outcomes = await guard.poll_once()
    flush = getattr(guard.alerter, "flush_if_due", None)
    if flush:
        try:
            await flush(force=True)
        except Exception as exc:
            logging.warning("digest flush failed: %s", type(exc).__name__)
    return outcomes


def main(argv: list[str] | None = None) -> None:
    load_env()  # fill unset settings from .env when run outside Docker
    parser = argparse.ArgumentParser(prog="python -m scamguard.inbox", description="Inbox Guard")
    sub = parser.add_subparsers(dest="command", required=True)
    check = sub.add_parser("check", help="check saved .eml files")
    check.add_argument("files", nargs="+")
    watch = sub.add_parser("watch", help="watch an inbox over IMAP")
    watch.add_argument("--once", action="store_true", help="one pass, then exit")
    watch.add_argument("--dry-run", action="store_true", help="don't add labels")
    watch.add_argument("--backfill", type=int, default=0, help="also check the N newest emails on first run")
    watch.add_argument("--interval", type=float, default=float(os.environ.get("INBOX_POLL_SECONDS", "60")))
    args = parser.parse_args(argv)

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    logging.getLogger("httpx").setLevel(logging.WARNING)  # its INFO lines include the bot token
    logging.getLogger("httpcore").setLevel(logging.WARNING)

    if args.command == "check":
        sys.exit(asyncio.run(_check_files(args.files)))
    guard = _build_guard(args)
    if args.once:
        outcomes = asyncio.run(_once(guard))
        flagged = sum(1 for o in outcomes if o.verdict not in (None, Verdict.NO_RED_FLAGS))
        print(f"Checked {len(outcomes)} new email(s); flagged {flagged}.")
        guard.mailbox.close()
    else:
        print("Inbox Guard is watching. Press Ctrl+C to stop.")
        try:
            asyncio.run(guard.run_forever(args.interval))
        except KeyboardInterrupt:
            pass
        finally:
            guard.mailbox.close()


if __name__ == "__main__":
    main()
