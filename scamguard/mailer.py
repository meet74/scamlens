"""Sending email with the standard library (smtplib), shared by two features.

* Inbox Guard alert emails, which go only to the owner.
* Email-in replies, which go only to the person who forwarded something.

Rules in this file:
* The connection is always encrypted (STARTTLS or implicit TLS). There is no
  plaintext mode.
* One recipient per message. A `to` that looks like a list is refused.
* CR and LF are stripped from every header value, so nothing a sender writes
  can add a header (such as Bcc).
* Messages are marked as automatic so that other robots do not answer them.
"""

from __future__ import annotations

import asyncio
import logging
import os
import re
import smtplib
import ssl
from dataclasses import dataclass
from email.message import EmailMessage
from email.utils import formatdate, make_msgid
from typing import Protocol

log = logging.getLogger(__name__)


@dataclass(frozen=True)
class SmtpSettings:
    host: str
    from_address: str
    port: int = 587
    user: str = ""
    password: str = ""
    security: str = "starttls"  # or "ssl"

    @classmethod
    def from_env(cls, env=os.environ) -> "SmtpSettings | None":
        host = (env.get("SMTP_HOST") or "").strip()
        if not host:
            return None
        port = int(env.get("SMTP_PORT") or 587)
        user = env.get("SMTP_USER") or env.get("IMAP_USER") or ""
        password = env.get("SMTP_PASSWORD") or env.get("IMAP_PASSWORD") or ""
        security = (env.get("SMTP_SECURITY") or ("ssl" if port == 465 else "starttls")).strip().lower()
        if security not in ("starttls", "ssl"):
            raise SystemExit("SMTP_SECURITY must be starttls or ssl. Plaintext SMTP is not supported.")
        return cls(host=host, from_address=env.get("SMTP_FROM") or user, port=port,
                   user=user, password=password, security=security)


class Mailer(Protocol):
    async def send(self, message: EmailMessage) -> None: ...


class SmtpMailer:
    def __init__(self, settings: SmtpSettings, timeout: float = 20.0):
        self.settings, self.timeout = settings, timeout

    async def send(self, message: EmailMessage) -> None:
        await asyncio.to_thread(self._send_sync, message)  # smtplib blocks

    def _send_sync(self, message: EmailMessage) -> None:
        s = self.settings
        recipient = str(message["To"] or "").strip()
        _check_recipient(recipient)
        context = ssl.create_default_context()
        if s.security == "ssl":
            server = smtplib.SMTP_SSL(s.host, s.port, context=context, timeout=self.timeout)
        else:
            server = smtplib.SMTP(s.host, s.port, timeout=self.timeout)
        try:
            if s.security != "ssl":
                server.starttls(context=context)
            if s.user:
                server.login(s.user, s.password)
            server.send_message(message, from_addr=s.from_address, to_addrs=[recipient])
        finally:
            try:
                server.quit()
            except Exception:
                pass


def _clean(value: str) -> str:
    return re.sub(r"[\r\n]+", " ", value).strip()


def _check_recipient(to: str) -> None:
    if not to or re.search(r"[,;\s<>]", to) or to.count("@") != 1:
        raise ValueError("exactly one plain recipient address is required")


def build_message(*, from_address: str, to: str, subject: str, body: str,
                  auto: str = "auto-generated", in_reply_to: str = "",
                  extra_headers: dict[str, str] | None = None,
                  idstring: str = "fg") -> EmailMessage:
    to, from_address = _clean(to), _clean(from_address)
    _check_recipient(to)
    message = EmailMessage()
    message["From"] = f"Family Guard <{from_address}>"
    message["To"] = to
    message["Subject"] = _clean(subject)[:150]
    message["Date"] = formatdate(localtime=True)
    message["Message-ID"] = make_msgid(idstring=idstring, domain=from_address.rsplit("@", 1)[-1] or None)
    message["Auto-Submitted"] = _clean(auto)
    message["X-Auto-Response-Suppress"] = "All"
    reference = _clean(in_reply_to)
    if reference:
        message["In-Reply-To"] = reference
        message["References"] = reference
    for name, value in (extra_headers or {}).items():
        message[_clean(name)] = _clean(value)
    message.set_content(body, charset="utf-8")
    return message
