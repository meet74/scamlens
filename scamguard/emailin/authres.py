"""Read the sender-verification result that OUR mail provider wrote.

Our provider (Gmail, Fastmail...) checks SPF, DKIM and DMARC when mail arrives
and records the answer in an Authentication-Results header at the TOP of the
message. We trust only that header, and only when its authserv-id (the name
before the first ";") is the provider we configured. Anything below it could
have been written by the sender. We do no DNS lookups of our own.

Everything here fails closed: when in doubt, the sender is NOT authenticated.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from ..extract import registrable_domain


@dataclass(frozen=True)
class AuthResults:
    authserv_id: str = ""
    spf: str = ""
    spf_domain: str = ""
    dkim_pass_domains: tuple[str, ...] = ()
    dmarc: str = ""
    dmarc_from: str = ""


def _strip_comments(value: str) -> str:
    for _ in range(2):  # twice: handles one level of nested parentheses
        value = re.sub(r"\([^()]*\)", "", value)
    return value


def _domain(value: str) -> str:
    value = value.strip().strip("<>\"'").lower()
    return value.rsplit("@", 1)[-1] if "@" in value else value


def parse_auth_results(message) -> AuthResults:
    """Parse the TOP Authentication-Results header only."""
    headers = message.get_all("Authentication-Results") or []
    if not headers:
        return AuthResults()
    value = _strip_comments(" ".join(str(headers[0]).split()))
    parts = value.split(";")
    first = parts[0].split()
    authserv_id = first[0].lower() if first else ""
    spf = spf_domain = dmarc = dmarc_from = ""
    dkim: list[str] = []
    for part in parts[1:]:
        tokens = part.split()
        if not tokens or "=" not in tokens[0]:
            continue
        method, _, result = tokens[0].partition("=")
        method, result = method.lower(), result.lower()
        props = {}
        for token in tokens[1:]:
            if "=" in token:
                key, _, val = token.partition("=")
                props.setdefault(key.lower(), val)
        if method == "spf" and not spf:
            spf, spf_domain = result, _domain(props.get("smtp.mailfrom", ""))
        elif method == "dkim" and result == "pass":
            domain = _domain(props.get("header.d", "") or props.get("header.i", ""))
            if domain:
                dkim.append(domain)
        elif method == "dmarc" and not dmarc:
            dmarc, dmarc_from = result, _domain(props.get("header.from", ""))
    return AuthResults(authserv_id, spf, spf_domain, tuple(dkim), dmarc, dmarc_from)


def sender_is_authenticated(auth: AuthResults, from_domain: str, authserv_id: str) -> bool:
    """True only if our provider vouches for the From domain. Fails closed."""
    if not authserv_id or not auth.authserv_id or auth.authserv_id != authserv_id.strip().lower():
        return False
    if auth.dmarc == "fail" or not from_domain:
        return False
    org = registrable_domain(from_domain.lower())

    def aligned(domain: str) -> bool:
        return bool(domain) and registrable_domain(domain.lower()) == org

    if auth.dmarc == "pass" and (not auth.dmarc_from or aligned(auth.dmarc_from)):
        return True
    if any(aligned(d) for d in auth.dkim_pass_domains):
        return True
    return auth.spf == "pass" and aligned(auth.spf_domain)
