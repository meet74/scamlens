"""Find out where a shortened link really goes, without visiting it.

A link like bit.ly/3xYz hides its destination. We ask the SHORTENER (and only
known shorteners) for its redirect, read the Location header, and stop the
moment the next hop is not a shortener. We never request the destination
itself, so we never load a scam page.

Safety rules in this file:
* We only ever connect to hosts on the SHORTENERS list. That list is fixed,
  so a message cannot make our server call an internal address (SSRF).
* At most MAX_HOPS redirects, short timeouts, and no response bodies read.
* Any failure returns None: the check carries on without it.

Side effect worth knowing: some shorteners count our request as a click.
"""

from __future__ import annotations

import logging
import re
from typing import Protocol
from urllib.parse import urljoin, urlsplit

import httpx

from . import __version__
from .extract import Link, registrable_domain
from .rules import SHORTENERS

log = logging.getLogger(__name__)

MAX_HOPS = 5
_PLAIN_HOST = re.compile(r"[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?")
REDIRECT_CODES = {301, 302, 303, 307, 308}


class Unmasker(Protocol):
    async def unmask(self, link: Link) -> str | None:
        """The real destination URL, or None if unknown."""
        ...


class NoUnmasker:
    async def unmask(self, link: Link) -> str | None:
        return None


def _is_shortener(url: str) -> bool:
    host = (urlsplit(url).hostname or "").lower()
    if not _PLAIN_HOST.fullmatch(host):  # "127.0.0.1\\.bit.ly" is not a bit.ly address, whatever the suffix says
        return False
    return registrable_domain(host) in SHORTENERS


class LinkUnmasker:
    def __init__(self, client: httpx.AsyncClient | None = None, timeout: float = 4.0):
        self._client = client or httpx.AsyncClient(
            timeout=timeout,
            follow_redirects=False,
            headers={"User-Agent": f"FamilyGuard-LinkCheck/{__version__} (+open-source scam checker)"},
        )

    async def unmask(self, link: Link) -> str | None:
        url = link.raw if "://" in link.raw else "https://" + link.raw
        if url.startswith("http://"):
            url = "https://" + url[len("http://"):]
        for _ in range(MAX_HOPS):
            if not _is_shortener(url):
                return None  # never connect to anything that is not a shortener
            try:
                location = await self._redirect_target(url)
            except Exception as exc:
                log.warning("unmask failed: %s", type(exc).__name__)
                return None
            if not location:
                return None
            url = urljoin(url, location)
            if not url.startswith(("http://", "https://")):
                return None
            if not _is_shortener(url):
                return url  # the real destination; we stop before visiting it
        return None  # too many hops: give up rather than keep following

    async def _redirect_target(self, url: str) -> str | None:
        response = await self._client.head(url)
        if response.status_code in REDIRECT_CODES:
            return response.headers.get("location")
        if response.status_code in (403, 405):  # some shorteners refuse HEAD
            async with self._client.stream("GET", url) as streamed:  # body is never read
                if streamed.status_code in REDIRECT_CODES:
                    return streamed.headers.get("location")
        return None


def defang(url: str) -> str:
    """Show a destination without making it a tappable link: evil.top -> evil[.]top"""
    host = (urlsplit(url if "://" in url else "http://" + url).hostname or url).lower()
    return host.replace(".", "[.]")
