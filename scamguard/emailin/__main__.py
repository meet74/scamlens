"""Email-in from the terminal.

Try it offline on saved emails (no accounts, nothing is sent):
    python -m scamguard.emailin check evals/forwards/*.eml \\
        --address guard@example.org --authserv-id mx.example.org --open

Run it against its own dedicated mailbox:
    python -m scamguard.emailin run              # until you stop it
    python -m scamguard.emailin run --once       # one pass, then exit
    python -m scamguard.emailin run --dry-run    # decide and log, but send nothing

Settings come from EMAILIN_* and SMTP_* environment variables; see .env.example.
Email-in is OFF unless EMAILIN_ENABLED=true.
"""

from __future__ import annotations

import argparse
import asyncio
import logging
import os
import sys
from pathlib import Path

from ..ai_judge import BudgetedJudge, ClaudeJudge, NoAIJudge
from ..config import _flag
from ..inbox.mailbox import ImapMailbox
from ..mailer import SmtpMailer, SmtpSettings
from ..pipeline import RateLimiter
from ..reputation import NoReputation, OnlineReputation
from ..unmask import LinkUnmasker, NoUnmasker
from .policy import EmailInSettings
from .responder import EmailInResponder
from ..envfile import load as load_env


def _list(value: str) -> frozenset[str]:
    return frozenset(item.strip().lower() for item in value.replace(";", ",").split(",") if item.strip())


def build_settings(env=os.environ) -> EmailInSettings:
    """Read EMAILIN_* variables and apply every startup safety check."""
    if (env.get("EMAILIN_ENABLED") or "").strip().lower() not in {"1", "true", "yes", "on"}:
        raise SystemExit("Email-in is off. Set EMAILIN_ENABLED=true to turn it on. See README.")
    for name in ("EMAILIN_ADDRESS", "EMAILIN_IMAP_USER", "EMAILIN_IMAP_PASSWORD", "EMAILIN_AUTHSERV_ID", "SMTP_HOST"):
        if not (env.get(name) or "").strip():
            raise SystemExit(f"Email-in needs {name}. See README.")
    user = env["EMAILIN_IMAP_USER"].strip()
    if user.lower() == (env.get("IMAP_USER") or "").strip().lower():
        raise SystemExit("Email-in needs its own mailbox; it must never share the Inbox Guard account.")
    allowed = _list(env.get("EMAILIN_ALLOWED_SENDERS") or "")
    is_open = (env.get("EMAILIN_OPEN") or "").strip().lower() in {"1", "true", "yes", "on"}
    if not is_open and not allowed:
        raise SystemExit(
            "Email-in is closed by default. Set EMAILIN_ALLOWED_SENDERS (for example "
            "mum@example.com,@family.example), or EMAILIN_OPEN=true to answer any authenticated sender."
        )
    smtp = SmtpSettings.from_env(env)
    address = env["EMAILIN_ADDRESS"].strip()
    own = {address, user, smtp.from_address if smtp else "", env.get("IMAP_USER") or ""}
    return EmailInSettings(
        address=address,
        authserv_id=env["EMAILIN_AUTHSERV_ID"].strip().lower(),
        allowed_senders=allowed,
        open=is_open,
        per_sender_per_hour=int(env.get("EMAILIN_PER_SENDER_PER_HOUR") or 5),
        max_replies_per_day=int(env.get("EMAILIN_MAX_REPLIES_PER_DAY") or 200),
        max_bytes=int(env.get("EMAILIN_MAX_BYTES") or 10 * 1024 * 1024),
        default_country=(env.get("EMAILIN_DEFAULT_COUNTRY") or "").strip().upper(),
        plus_addressing=(env.get("EMAILIN_PLUS_ADDRESSING") or "").strip().lower() in {"1", "true", "yes", "on"},
        own_addresses=frozenset(a.strip().lower() for a in own if a and a.strip()),
    )


def build_responder(env=os.environ, dry_run: bool = False, backfill: int = 0) -> EmailInResponder:
    settings = build_settings(env)
    smtp = SmtpSettings.from_env(env)
    mailbox = ImapMailbox(
        host=env.get("EMAILIN_IMAP_HOST") or "imap.gmail.com",
        user=env["EMAILIN_IMAP_USER"].strip(),
        password=env["EMAILIN_IMAP_PASSWORD"],
        folder=env.get("EMAILIN_IMAP_FOLDER") or "INBOX",
        writable=False,  # always read-only: email-in never changes the mailbox
    )
    ai = NoAIJudge()
    if (env.get("SCAMGUARD_AI_ON_EMAILIN") or "").strip().lower() in {"1", "true", "yes", "on"} \
            and env.get("ANTHROPIC_API_KEY"):
        ai = ClaudeJudge()
        cap = int(env.get("SCAMGUARD_AI_DAILY_CAP") or 500)
        if cap > 0:
            ai = BudgetedJudge(ai, cap)
    reputation = OnlineReputation(env.get("SAFE_BROWSING_API_KEY")) if _flag("SCAMGUARD_REPUTATION") else NoReputation()
    unmasker = LinkUnmasker() if _flag("SCAMGUARD_UNMASK_LINKS", "true") else NoUnmasker()
    return EmailInResponder(
        mailbox, Path(env.get("EMAILIN_STATE_FILE") or ".emailin_state.json"), SmtpMailer(smtp), settings,
        reputation=reputation, ai=ai, unmasker=unmasker, dry_run=dry_run, backfill=backfill,
    )


class _Offline:
    """A mailer that refuses to send: the offline `check` command never emails."""

    async def send(self, message) -> None:
        raise RuntimeError("offline check never sends")


async def _check_files(paths: list[str], address: str, authserv_id: str, is_open: bool) -> int:
    settings = EmailInSettings(
        address=address, authserv_id=authserv_id.lower(), open=is_open,
        allowed_senders=_list(os.environ.get("EMAILIN_ALLOWED_SENDERS", "")),
        own_addresses=frozenset({address.lower()}),
    )
    huge = RateLimiter(10**9, 1.0)
    responder = EmailInResponder(None, Path("unused"), _Offline(), settings, dry_run=True,
                                 sender_limiter=huge, daily_limiter=RateLimiter(10**9, 1.0))
    for path in paths:
        decision, reply, _ = await responder.process(Path(path).read_bytes())
        print(f"== {path}")
        if reply is None:
            print(f"dropped: {decision.reason}")
        else:
            print(f"Subject: {reply['Subject']}\n")
            print(reply.get_content())
        print()
    return 0


def main(argv: list[str] | None = None) -> None:
    load_env()  # fill unset settings from .env when run outside Docker
    parser = argparse.ArgumentParser(prog="python -m scamguard.emailin", description="Email-in")
    sub = parser.add_subparsers(dest="command", required=True)
    check = sub.add_parser("check", help="offline: show what would happen for saved .eml files")
    check.add_argument("files", nargs="+")
    check.add_argument("--address", required=True, help="the address people forward to")
    check.add_argument("--authserv-id", required=True, help="your provider's name in Authentication-Results")
    check.add_argument("--open", action="store_true", help="answer any authenticated sender")
    run = sub.add_parser("run", help="watch the dedicated mailbox and reply")
    run.add_argument("--once", action="store_true", help="one pass, then exit")
    run.add_argument("--dry-run", action="store_true", help="decide and log, send nothing")
    run.add_argument("--backfill", type=int, default=0, help="also answer the N newest emails on first run")
    run.add_argument("--interval", type=float, default=60.0)
    args = parser.parse_args(argv)

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    for noisy in ("httpx", "httpcore"):
        logging.getLogger(noisy).setLevel(logging.WARNING)

    if args.command == "check":
        sys.exit(asyncio.run(_check_files(args.files, args.address, args.authserv_id, args.open)))

    responder = build_responder(dry_run=args.dry_run, backfill=args.backfill)
    if args.once:
        outcomes = asyncio.run(responder.poll_once())
        print(f"Looked at {len(outcomes)} new email(s).")
        responder.mailbox.close()
    else:
        print("Email-in is running. Press Ctrl+C to stop.")
        try:
            asyncio.run(responder.run_forever(args.interval))
        except KeyboardInterrupt:
            pass
        finally:
            responder.mailbox.close()


if __name__ == "__main__":
    main()
