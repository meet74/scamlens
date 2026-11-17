"""More ways to tell the owner about a risky email: email, ntfy, a daily digest.

All of them keep the one-method contract `send(text)`. Alert text comes only
from format_alert(): defanged, and never the body of the email.

Nothing here ever emails anyone but the owner. The recipient is fixed when the
alerter is built; there is no per-call recipient.
"""

from __future__ import annotations

import hashlib
import hmac
import logging
import os
import secrets
from datetime import datetime
from email import message_from_bytes, policy
from email.utils import parseaddr
from urllib.parse import urlsplit

import httpx

from ..mailer import Mailer, SmtpMailer, SmtpSettings, build_message
from .alerts import Alerter, NoAlerter, TelegramAlerter, alert_title, minimal_alert

log = logging.getLogger(__name__)

ALERT_HEADER = "X-Family-Guard-Alert"
SUBJECT_PREFIX = "Family Guard:"


class EmailAlerter:
    """Mail the alert to the owner, with a marker only we can make."""

    def __init__(self, mailer: Mailer, from_address: str, to: str, secret: str,
                 body_limit: int = 4000):
        self._mailer, self._from, self._to = mailer, from_address, to
        self._secret, self._limit = secret.encode(), body_limit

    def _mark(self) -> str:
        nonce = secrets.token_hex(8)
        return f"v1.{nonce}.{hmac.new(self._secret, nonce.encode(), hashlib.sha256).hexdigest()}"

    async def send(self, text: str) -> None:
        title = alert_title(text)
        subject = title if title.startswith(SUBJECT_PREFIX) else f"{SUBJECT_PREFIX} {title}"
        message = build_message(
            from_address=self._from, to=self._to, subject=subject, body=text[: self._limit],
            extra_headers={ALERT_HEADER: self._mark()},
        )
        await self._mailer.send(message)

    def is_own_alert(self, raw: bytes) -> bool:
        """True for an alert we sent ourselves, so it is never checked again."""
        try:
            headers = message_from_bytes(raw, policy=policy.default)
            mark = str(headers.get(ALERT_HEADER, "")).strip()
            if mark:
                parts = mark.split(".")
                if len(parts) == 3 and parts[0] == "v1":
                    expected = hmac.new(self._secret, parts[1].encode(), hashlib.sha256).hexdigest()
                    return hmac.compare_digest(expected, parts[2])
                return False  # a marker that does not verify is a forgery: check the mail
            return self._looks_like_our_alert(headers)
        except Exception as exc:
            log.warning("alert marker check failed: %s", type(exc).__name__)
            return False

    def _looks_like_our_alert(self, headers) -> bool:
        """Fallback for providers that strip our header: needs DMARC to vouch for From."""
        sender = parseaddr(str(headers.get("From", "")))[1].lower()
        to = parseaddr(str(headers.get("To", "")))[1].lower()
        if sender != self._from.lower() or to != self._to.lower():
            return False
        if str(headers.get("Auto-Submitted", "")).strip().lower() != "auto-generated":
            return False
        if not str(headers.get("Subject", "")).startswith(SUBJECT_PREFIX):
            return False
        auth = (headers.get_all("Authentication-Results") or [""])[0]
        return "dmarc=pass" in str(auth).lower().replace(" ", "")


class NtfyAlerter:
    """Push to a phone through ntfy. Minimal by default: public topics are guessable."""

    def __init__(self, topic: str, base_url: str = "https://ntfy.sh", token: str = "",
                 detail: str = "minimal", client: httpx.AsyncClient | None = None):
        parts = urlsplit(base_url)
        local = parts.hostname in ("localhost", "127.0.0.1")
        if parts.scheme != "https" and not (parts.scheme == "http" and local):
            raise ValueError("NTFY_URL must start with https://")
        self._topic, self._url, self._token, self._detail = topic, base_url, token, detail
        self._client = client or httpx.AsyncClient(timeout=10.0)

    async def send(self, text: str) -> None:
        message = text[:3000] if self._detail == "full" else minimal_alert(text)
        headers = {"Authorization": f"Bearer {self._token}"} if self._token else {}
        response = await self._client.post(self._url, headers=headers, json={
            "topic": self._topic, "title": "Family Guard", "message": message,
            "priority": 4, "tags": ["warning"],
        })
        response.raise_for_status()


class MultiAlerter:
    """Send to every alerter. One failing never blocks the others."""

    def __init__(self, alerters: list[Alerter]):
        self._alerters = list(alerters)

    async def send(self, text: str) -> None:
        failures = 0
        for alerter in self._alerters:
            try:
                await alerter.send(text)
            except Exception as exc:
                failures += 1
                log.warning("alert via %s failed: %s", type(alerter).__name__, type(exc).__name__)
        if self._alerters and failures == len(self._alerters):
            raise RuntimeError("all alerters failed")

    async def flush_if_due(self, force: bool = False) -> None:
        for alerter in self._alerters:
            flush = getattr(alerter, "flush_if_due", None)
            if flush:
                await flush(force)

    def is_own_alert(self, raw: bytes) -> bool:
        return any(
            check(raw) for check in (getattr(a, "is_own_alert", None) for a in self._alerters) if check
        )


class DigestAlerter:
    """Hold alerts in memory and send one summary a day. Lost if we crash: accepted."""

    MAX_ITEMS = 50

    def __init__(self, inner: Alerter, hour: int = 18, now=datetime.now):
        self._inner, self._hour, self._now = inner, hour, now
        self._items: list[str] = []
        self._dropped = 0
        self._last_flush = None  # date of the last successful flush

    async def send(self, text: str) -> None:
        if len(self._items) < self.MAX_ITEMS:
            self._items.append(text[:1000])
        else:
            self._dropped += 1

    async def flush_if_due(self, force: bool = False) -> None:
        if not self._items:
            return
        now = self._now()
        due = force or (now.hour >= self._hour and self._last_flush != now.date())
        if not due:
            return
        count = len(self._items) + self._dropped
        text = f"Family Guard: {count} risky email{'s' if count != 1 else ''} today\n\n"
        text += "\n\n---\n\n".join(self._items)
        if self._dropped:
            text += f"\n\n(and {self._dropped} more)"
        text += "\n\nThey are labelled in your inbox. Don't click their links, scan their QR codes or open their attachments."
        try:
            await self._inner.send(text)
        except Exception as exc:
            log.warning("digest send failed: %s", type(exc).__name__)
            return  # keep the buffer; try again next time
        self._items, self._dropped, self._last_flush = [], 0, now.date()

    def is_own_alert(self, raw: bytes) -> bool:
        check = getattr(self._inner, "is_own_alert", None)
        return bool(check and check(raw))


def _need(env, name: str, why: str) -> str:
    value = (env.get(name) or "").strip()
    if not value:
        raise SystemExit(f"{why} needs {name}. See README.")
    return value


def build_alerter(env=os.environ) -> Alerter:
    raw = env.get("INBOX_ALERTS")
    if raw is None or not raw.strip():
        names = ["telegram"] if env.get("TELEGRAM_BOT_TOKEN") and env.get("TELEGRAM_ALERT_CHAT_ID") else []
    else:
        names = [n.strip().lower() for n in raw.split(",") if n.strip()]
    alerters: list[Alerter] = []
    for name in dict.fromkeys(names):
        if name == "email":
            smtp = SmtpSettings.from_env(env)
            if smtp is None:
                raise SystemExit("Email alerts need SMTP_HOST. See README.")
            to = (env.get("INBOX_ALERT_EMAIL_TO") or env.get("IMAP_USER") or "").strip()
            if not to:
                raise SystemExit("Email alerts need INBOX_ALERT_EMAIL_TO (or IMAP_USER). See README.")
            if not smtp.from_address:
                raise SystemExit("Email alerts need SMTP_FROM (or SMTP_USER). See README.")
            secret = (env.get("INBOX_ALERT_SECRET") or "").strip()
            if not secret:
                if not smtp.password:
                    raise SystemExit("Email alerts need INBOX_ALERT_SECRET (or SMTP_PASSWORD). See README.")
                secret = hashlib.sha256(b"fg-alert:" + smtp.password.encode()).hexdigest()
            digest = (env.get("INBOX_ALERT_EMAIL_MODE") or "instant").strip().lower() == "digest"
            alerter: Alerter = EmailAlerter(SmtpMailer(smtp), smtp.from_address, to, secret,
                                            body_limit=60000 if digest else 4000)
            if digest:
                alerter = DigestAlerter(alerter, hour=int(env.get("INBOX_DIGEST_HOUR") or 18))
            alerters.append(alerter)
        elif name == "ntfy":
            topic = _need(env, "NTFY_TOPIC", "ntfy alerts")
            alerters.append(NtfyAlerter(
                topic, base_url=env.get("NTFY_URL") or "https://ntfy.sh", token=env.get("NTFY_TOKEN") or "",
                detail=(env.get("NTFY_DETAIL") or "minimal").strip().lower()))
        elif name == "telegram":
            token = _need(env, "TELEGRAM_BOT_TOKEN", "Telegram alerts")
            chat = _need(env, "TELEGRAM_ALERT_CHAT_ID", "Telegram alerts")
            alerters.append(TelegramAlerter(token, chat))
        else:
            raise SystemExit(f"Unknown INBOX_ALERTS entry {name!r}. Use email, ntfy or telegram.")
    if not alerters:
        return NoAlerter()
    return alerters[0] if len(alerters) == 1 else MultiAlerter(alerters)
