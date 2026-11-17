"""Watch the dedicated mailbox and answer forwarded mail, at most once each.

Safety rules, all enforced here or in policy.py:
* The mailbox is opened read-only. Nothing is deleted, moved or marked.
* The position in the mailbox is saved BEFORE a message is handled
  (commit_before), so a crash or a failed send never causes a second reply.
* A message that fails any policy rule, or any rate limit, gets NO answer.
* Nothing is logged except a short hash of the message id, a fixed reason
  and the verdict and signal codes. Never an address, subject or text.
"""

from __future__ import annotations

import email
import hashlib
import logging
from email import policy as email_policy
from email.message import EmailMessage
from pathlib import Path

from ..ai_judge import AIJudge, NoAIJudge
from ..inbox.checks import check_email
from ..inbox.parse import MAX_BODY_CHARS
from ..inbox.watcher import Outcome, UidPoller
from ..mailer import Mailer, build_message
from ..models import CheckResult
from ..pipeline import RateLimiter
from ..reputation import Reputation
from ..unmask import Unmasker
from .forwarded import extract_submission
from .policy import Decision, EmailInSettings, normalise, should_reply
from .reply import compose_email_reply, country_for, empty_reply

log = logging.getLogger(__name__)

MAX_AI_IMAGES = 2


def _tag(message, fallback: str) -> str:
    return hashlib.sha256((str(message.get("Message-ID", "")).strip() or fallback).encode()).hexdigest()[:10]


class EmailInResponder(UidPoller):
    commit_before = True

    def __init__(
        self,
        mailbox,
        state_path: Path,
        mailer: Mailer,
        settings: EmailInSettings,
        *,
        reputation: Reputation | None = None,
        ai: AIJudge | None = None,
        unmasker: Unmasker | None = None,
        dry_run: bool = False,
        sender_limiter: RateLimiter | None = None,
        daily_limiter: RateLimiter | None = None,
        backfill: int = 0,
    ):
        super().__init__(mailbox, state_path, backfill)
        self.mailer, self.settings, self.dry_run = mailer, settings, dry_run
        self.reputation, self.ai, self.unmasker = reputation, ai or NoAIJudge(), unmasker
        self.sender_limiter = sender_limiter or RateLimiter(settings.per_sender_per_hour, 3600.0)
        self.daily_limiter = daily_limiter or RateLimiter(settings.max_replies_per_day, 86400.0)

    async def process(self, raw: bytes) -> tuple[Decision, EmailMessage | None, CheckResult | None]:
        """Everything except fetching and sending: decide, check, and build the reply."""
        message = email.message_from_bytes(raw, policy=email_policy.default)
        decision = should_reply(message, self.settings)
        if not decision.reply:
            return decision, None, None

        sender_key = hashlib.sha256(normalise(decision.to).encode()).hexdigest()
        if not self.sender_limiter.allow(sender_key) or not self.daily_limiter.allow("all"):
            return Decision(False, "rate_limited"), None, None  # silent: no notice is sent

        submission = extract_submission(raw)
        country = country_for(message, decision.to, self.settings)
        if submission.empty:
            subject, body = empty_reply()
            result = None
        else:
            doc = submission.doc
            if not isinstance(self.ai, NoAIJudge):
                for image in doc.images[:MAX_AI_IMAGES]:
                    reading = await self.ai.judge_image(image)
                    if reading is not None and reading.text:
                        doc.text = (doc.text + "\n" + reading.text)[:MAX_BODY_CHARS]
            result = await check_email(doc, self.reputation, self.ai, self.unmasker)
            if submission.kind == "plain":  # no sender was judged, so don't claim it was
                result.checked = tuple(c for c in result.checked if c != "sender")
            subject, body = compose_email_reply(result, country, self.settings, submission.kind)

        reply = build_message(
            from_address=self.settings.address, to=decision.to, subject=subject, body=body,
            auto="auto-replied", in_reply_to=str(message.get("Message-ID", "")).strip(),
            idstring="fg-reply",
            extra_headers={"X-Family-Guard-Reply": "1", "Precedence": "auto_reply"},
        )
        return decision, reply, result

    async def _check_one(self, uid: int) -> Outcome:
        tag = hashlib.sha256(str(uid).encode()).hexdigest()[:10]
        try:
            if await self._call(self.mailbox.size, uid) > self.settings.max_bytes:
                log.info("emailin %s action=dropped reason=too_big", tag)  # before fetching
                return Outcome(uid, None)
            raw = await self._call(self.mailbox.fetch, uid)
            tag = _tag(email.message_from_bytes(raw, policy=email_policy.default), tag)
            decision, reply, result = await self.process(raw)
            if reply is None:
                log.info("emailin %s action=dropped reason=%s", tag, decision.reason)
                return Outcome(uid, None)
            if self.dry_run:
                action = "dry_run"
            else:
                await self.mailer.send(reply)
                action = "replied"
            verdict = result.verdict.value if result else "empty"
            signals = ",".join(s.code for s in result.signals) if result and result.signals else "-"
            log.info("emailin %s action=%s verdict=%s signals=%s", tag, action, verdict, signals)
            return Outcome(uid, result.verdict if result else None)
        except Exception as exc:  # never answered, never retried (the position is already saved)
            log.warning("emailin %s action=failed error=%s", tag, type(exc).__name__)
            return Outcome(uid, None)
