"""Layer 2: reputation lookups for links.

Two checks, both optional and both allowed to fail without breaking a reply:

* Google Safe Browsing - is the link on Google's list of unsafe sites?
  (Free for non-commercial use only; a paid service must use Web Risk.)
* Domain age via RDAP - scam sites are usually days old.

IMPORTANT: we never open the link itself. We only ask third parties about it.

The network clients below follow the public API documentation but have not
been exercised against the live services yet - do that in Phase 2.
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Protocol

import httpx

from . import __version__
from .extract import Link
from .models import Signal, Strength

log = logging.getLogger(__name__)

NEW_DOMAIN_DAYS = 30


class Reputation(Protocol):
    async def check(self, links: list[Link]) -> tuple[list[Signal], bool]:
        """Return (signals, ok). ok=False means a lookup failed."""
        ...


class NoReputation:
    """Used when no lookups are configured. Finds nothing, reports ok."""

    async def check(self, links: list[Link]) -> tuple[list[Signal], bool]:
        return [], True


class OnlineReputation:
    def __init__(self, safe_browsing_key: str | None = None, check_domain_age: bool = True,
                 client: httpx.AsyncClient | None = None, timeout: float = 4.0):
        self._key = safe_browsing_key
        self._check_age = check_domain_age
        self._client = client or httpx.AsyncClient(timeout=timeout)

    async def check(self, links: list[Link]) -> tuple[list[Signal], bool]:
        signals: list[Signal] = []
        ok = True
        if not links:
            return signals, ok
        if self._key:
            try:
                for host in await self._safe_browsing_matches(links):
                    signals.append(Signal("known_unsafe_link", Strength.HARD, "reputation", host))
            except Exception as exc:  # network trouble must never crash a check
                ok = False
                log.warning("safe browsing lookup failed: %s", type(exc).__name__)
        if self._check_age:
            for link in links[:3]:  # cap the work per message
                if link.is_ip:
                    continue
                try:
                    age = await self._domain_age_days(link.domain)
                except Exception as exc:
                    ok = False
                    log.warning("domain age lookup failed: %s", type(exc).__name__)
                    continue
                if age is not None and age < NEW_DOMAIN_DAYS:
                    signals.append(Signal("very_new_website", Strength.SOFT, "reputation", link.domain))
        return signals, ok

    async def _safe_browsing_matches(self, links: list[Link]) -> list[str]:
        body = {
            "client": {"clientId": "family-scam-guard", "clientVersion": __version__},
            "threatInfo": {
                "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE"],
                "platformTypes": ["ANY_PLATFORM"],
                "threatEntryTypes": ["URL"],
                "threatEntries": [
                    {"url": l.raw if "://" in l.raw else "http://" + l.raw} for l in links
                ],
            },
        }
        response = await self._client.post(
            "https://safebrowsing.googleapis.com/v4/threatMatches:find",
            params={"key": self._key},
            json=body,
        )
        response.raise_for_status()
        matched = {m["threat"]["url"] for m in response.json().get("matches", [])}
        return [l.host for l in links if any(l.host in url for url in matched)]

    async def _domain_age_days(self, domain: str) -> int | None:
        response = await self._client.get(f"https://rdap.org/domain/{domain}", follow_redirects=True)
        if response.status_code == 404:
            return None
        response.raise_for_status()
        for event in response.json().get("events", []):
            if event.get("eventAction") == "registration":
                registered = datetime.fromisoformat(event["eventDate"].replace("Z", "+00:00"))
                return (datetime.now(timezone.utc) - registered).days
        return None
