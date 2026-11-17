"""The text of an email-in reply. Plain text, fixed subject, nothing quoted.

A reply never includes the original subject, body or addresses, and every web
address in it is defanged (evil[.]top). So even if someone tricks us into
replying, the reply cannot carry their text or a tappable link to anyone.
"""

from __future__ import annotations

from email.utils import getaddresses

from ..advice import advice_sections
from ..countries import parse_country
from ..models import CheckResult, Verdict
from ..reply import compose_reply
from .policy import EmailInSettings

SUBJECTS = {
    Verdict.LIKELY_SCAM: "Family Guard check: Likely a scam",
    Verdict.SUSPICIOUS: "Family Guard check: Suspicious",
    Verdict.NO_RED_FLAGS: "Family Guard check: No red flags found",
}
EMPTY_SUBJECT = "Family Guard check: I found nothing to check"
MAX_REPLY_CHARS = 6000

_CC_TLDS = {"uk": "GB", "in": "IN", "ca": "CA", "au": "AU", "nz": "NZ", "sg": "SG", "us": "US"}

_FOOTER = (
    "This is an automated reply from Family Guard. It can miss things, so when money or personal "
    "details are involved, check with the organization yourself using a number from its official "
    "website.\n"
    "Family Guard stored nothing you sent.\n"
    "Please don't forward this reply to the scammer."
)
_PLAIN_NOTE = (
    "Note: I could not see who sent the original, so I checked only its wording, links and "
    "attachments. For the best check, use \"Forward as attachment\"."
)
_PLUS_HINT = (
    "Tip: add your country to my address to get the right reporting contacts, for example "
    "{example}."
)


def country_for(message, from_address: str, settings: EmailInSettings) -> str:
    """Country code for reporting advice, or ''. Never reads the message text."""
    if settings.plus_addressing:
        ours_local, _, ours_domain = settings.address.strip().lower().partition("@")
        values = [str(v) for name in ("To", "Delivered-To") for v in (message.get_all(name) or [])]
        for _, address in getaddresses(values):
            local, _, domain = address.strip().lower().partition("@")
            if domain == ours_domain and local.split("+", 1)[0] == ours_local and "+" in local:
                code = parse_country(local.split("+", 1)[1])
                if code:
                    return code
    tld = from_address.strip().lower().rsplit(".", 1)[-1] if "@" in from_address else ""
    if tld in _CC_TLDS:
        return _CC_TLDS[tld]
    return settings.default_country.strip().upper()


def compose_email_reply(result: CheckResult, country: str, settings: EmailInSettings,
                        kind: str) -> tuple[str, str]:
    parts = [compose_reply(result, country)]
    for title, text in advice_sections(result, country):
        parts.append(f"== {title} ==\n{text}")
    notes = []
    if kind == "plain":
        notes.append(_PLAIN_NOTE)
    if settings.plus_addressing and not country:
        local, _, domain = settings.address.partition("@")
        notes.append(_PLUS_HINT.format(example=f"{local}+gb@{domain}"))
    footer = "\n".join([*notes, _FOOTER])
    main = "\n\n".join(parts)
    room = MAX_REPLY_CHARS - len(footer) - 2
    if len(main) > room:  # keep the footer; trim the advice
        main = main[: room - 1].rstrip() + "…"
    body = main + "\n\n" + footer
    return SUBJECTS[result.verdict], body


def empty_reply() -> tuple[str, str]:
    body = (
        "I couldn't find anything to check in your email.\n\n"
        "To check a suspicious email: open it, choose Forward as attachment (best) or Forward, and "
        "send it to this address. You can also paste the text of a message, or attach a screenshot "
        "or PDF.\n\n" + _FOOTER
    )
    return EMPTY_SUBJECT, body
