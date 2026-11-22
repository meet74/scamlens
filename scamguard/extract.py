"""Pull links, phone numbers and payment IDs out of a message.

Scammers disguise links ("hxxp://", "paypa1 [.] com") so that filters miss
them. We undo the common disguises before looking.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import urlsplit

from .normalize import normalize

# Two-part public suffixes we need to know to find the registrable domain.
_TWO_PART_SUFFIXES = {
    "co.in", "gov.in", "org.in", "net.in", "ac.in", "nic.in", "gc.ca",
    "co.uk", "org.uk", "gov.uk", "com.au", "co.nz", "com.br", "co.za",
    "bank.in", "gov.au", "com.sg", "gov.sg", "govt.nz", "com.ng", "com.pk",
    "com.ph", "com.my", "co.ke", "ac.uk", "nhs.uk",
}

_URL_RE = re.compile(
    r"""(?ix)
    \b(
      (?:https?://|www\.)[^\s<>"'ऀ-ॿ઀-૿]+      # explicit scheme or www
      |
      (?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+                    # bare domain
      (?:com|net|org|in|ca|info|biz|co|io|me|app|xyz|top|click|icu|shop|
         live|online|site|link|vip|cc|ly|gl|gd|us|uk|ru|cn|tk|ml|ga|cf|gq|
         support|help|loan|work|rest|buzz|cfd|sbs|store|tech|pro|club|gy|id|at|asia)
      (?:/[^\s<>"']*)?
    )"""
)
_PHONE_RE = re.compile(r"(?<![\w.])(\+?\d[\d\s().-]{8,16}\d)(?![\w])")
_UPI_RE = re.compile(
    r"\b[a-z0-9._-]{2,}@(?:upi|ybl|paytm|okaxis|oksbi|okhdfcbank|okicici|ibl|axl|apl|"
    r"sbi|icici|hdfcbank|axisbank|kotak|yesbank|pnb|jio|airtel|freecharge)\b",
    re.I,
)


@dataclass(frozen=True)
class Link:
    raw: str
    host: str  # lower-case hostname, e.g. "secure.sbi-kyc.top"
    domain: str  # registrable domain, e.g. "sbi-kyc.top"
    tld: str  # e.g. "top"
    is_ip: bool = False
    is_punycode: bool = False


def refang(text: str) -> str:
    """Undo common link disguises so a hidden link can be found and checked."""
    out = re.sub(r"(?i)\bhxxp(s?)\b", r"http\1", text)
    out = re.sub(r"\s*[\[\(\{]\s*(?:\.|dot)\s*[\]\)\}]\s*", ".", out, flags=re.I)
    out = re.sub(r"(?i)\s*[\[\(\{]\s*:\s*[\]\)\}]\s*", ":", out)
    out = re.sub(r"(?i)(https?):\s*//\s*", r"\1://", out)
    return out


def registrable_domain(host: str) -> str:
    parts = host.split(".")
    if len(parts) <= 2:
        return host
    last_two = ".".join(parts[-2:])
    if last_two in _TWO_PART_SUFFIXES and len(parts) >= 3:
        return ".".join(parts[-3:])
    return last_two


def extract_links(text: str) -> list[Link]:
    links: list[Link] = []
    seen: set[str] = set()
    for match in _URL_RE.finditer(refang(normalize(text))):
        raw = match.group(1).rstrip(".,;:!?)]}'\"")
        if "@" in raw.split("/")[0] and "://" not in raw:
            continue  # an email address or UPI id, not a link
        start = match.start(1)
        if start > 0 and text[start - 1 : start] == "@":
            continue
        candidate = raw if "://" in raw else "http://" + raw
        try:
            host = (urlsplit(candidate).hostname or "").lower().strip(".")
        except ValueError:
            continue
        if not host or host in seen:
            continue
        seen.add(host)
        is_ip = bool(re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", host))
        domain = host if is_ip else registrable_domain(host)
        links.append(
            Link(
                raw=raw,
                host=host,
                domain=domain,
                tld="" if is_ip else host.rsplit(".", 1)[-1],
                is_ip=is_ip,
                is_punycode="xn--" in host,
            )
        )
    return links


def extract_phone_numbers(text: str) -> list[str]:
    numbers = []
    for match in _PHONE_RE.finditer(text):
        digits = re.sub(r"\D", "", match.group(1))
        if 10 <= len(digits) <= 13:
            numbers.append(digits)
    return list(dict.fromkeys(numbers))


def extract_upi_ids(text: str) -> list[str]:
    return list(dict.fromkeys(m.group(0).lower() for m in _UPI_RE.finditer(text)))
