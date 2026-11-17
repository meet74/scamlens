"""When Family Guard may reply to an email, and when it must stay silent.

Replying to email is how robots hurt people: auto-reply loops, backscatter to
forged senders, and being used to send text to strangers. So the answer is
"no" unless ALL ten rules pass, checked in order. The first failing rule's
fixed reason is the only thing ever logged about the decision.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from email.message import EmailMessage
from email.utils import getaddresses

from .authres import parse_auth_results, sender_is_authenticated


@dataclass(frozen=True)
class EmailInSettings:
    address: str
    authserv_id: str
    allowed_senders: frozenset[str] = frozenset()  # "a@b.org" or "@b.org"
    open: bool = False
    per_sender_per_hour: int = 5
    max_replies_per_day: int = 200
    max_bytes: int = 10 * 1024 * 1024
    default_country: str = ""
    plus_addressing: bool = False
    own_addresses: frozenset[str] = frozenset()  # address, SMTP_FROM, EMAILIN_IMAP_USER, IMAP_USER


@dataclass(frozen=True)
class Decision:
    reply: bool
    reason: str
    to: str = ""


_ADDRESS = re.compile(r"^[^@\s<>]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")
_BULK_PRECEDENCE = {"bulk", "junk", "list", "auto_reply"}
_ROBOT_HEADERS = (
    "List-Id", "List-Unsubscribe", "List-Post", "X-Auto-Response-Suppress", "X-Autoreply",
    "X-Autorespond", "X-Loop", "X-Family-Guard-Reply", "X-Family-Guard-Alert",
)
_ROLE_LOCALS = {
    "mailer-daemon", "postmaster", "abuse", "listserv", "majordomo", "bounce", "bounces",
    "notification", "notifications", "autoreply", "auto-reply",
}
_ROLE_PARTS = ("noreply", "no-reply", "no_reply", "donotreply", "do-not-reply", "do_not_reply")


def normalise(address: str) -> str:
    """Lower-case, and drop a '+tag': Mum+x@Gmail.com -> mum@gmail.com."""
    local, sep, domain = address.strip().lower().partition("@")
    return local.split("+", 1)[0] + sep + domain


def _addresses(message: EmailMessage, *names: str) -> list[str]:
    values = [str(v) for name in names for v in (message.get_all(name) or [])]
    return [addr for _, addr in getaddresses(values) if addr]


def _no(reason: str) -> Decision:
    return Decision(False, reason)


def should_reply(message: EmailMessage, settings: EmailInSettings) -> Decision:
    try:
        return _decide(message, settings)
    except Exception:  # a message we cannot even read gets no answer
        return _no("bad_message")


def _decide(message: EmailMessage, settings: EmailInSettings) -> Decision:
    # 1. From must be exactly one plain address.
    senders = getaddresses([str(v) for v in message.get_all("From") or []])
    if len(senders) != 1:
        return _no("bad_from")
    sender = senders[0][1].strip()
    if len(sender) > 254 or not _ADDRESS.match(sender):
        return _no("bad_from")
    normal = normalise(sender)
    local, _, domain = normal.partition("@")

    # 2. Never answer ourselves.
    own = {normalise(a) for a in settings.own_addresses | {settings.address} if a}
    if normal in own:
        return _no("own_address")

    # 3. Robots must not answer robots.
    auto = message.get("Auto-Submitted")
    if auto is not None and str(auto).strip().lower() != "no":
        return _no("auto_submitted")

    # 4. Bulk mail and mailing lists.
    if str(message.get("Precedence", "")).strip().lower() in _BULK_PRECEDENCE:
        return _no("bulk")
    if any(message.get(name) is not None for name in _ROBOT_HEADERS):
        return _no("bulk")

    # 5. Bounces have an empty envelope sender.
    if str(message.get("Return-Path", "")).strip() == "<>":
        return _no("null_sender")

    # 6. Role and no-reply addresses.
    if local in _ROLE_LOCALS or local.startswith("bounce") or any(p in local for p in _ROLE_PARTS):
        return _no("role_address")

    # 7. A reply to something we sent.
    threads = " ".join(str(message.get(h, "")) for h in ("In-Reply-To", "References"))
    if ".fg-reply@" in threads:
        return _no("reply_to_ours")

    # 8. It must really be addressed to us.
    ours = normalise(settings.address)
    recipients = _addresses(message, "To", "Cc", "Delivered-To", "X-Original-To")
    if ours not in {normalise(a) for a in recipients}:
        return _no("not_addressed_to_us")

    # 9. Closed by default: only listed senders, unless the operator opened it.
    if not settings.open:
        allowed = {a.strip().lower() for a in settings.allowed_senders if a.strip()}
        listed = {normalise(a) for a in allowed if not a.startswith("@")}
        domains = {a for a in allowed if a.startswith("@")}
        if normal not in listed and f"@{domain}" not in domains:
            return _no("not_allowed")

    # 10. Our mail provider must vouch for who sent it (blocks forged senders).
    if not sender_is_authenticated(parse_auth_results(message), domain, settings.authserv_id):
        return _no("auth_failed")

    return Decision(True, "ok", to=sender)  # Reply-To is never used
