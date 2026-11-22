"""WhatsApp media helpers: limits, safe download, per-sender limit, user texts.

Kept apart from whatsapp_app.py so the webhook file stays readable. Nothing in
here logs content, media bytes, media URLs or full phone numbers.

Meta facts this relies on (check the current docs before going live):
  * The webhook carries a media id (sometimes a url). We ask Graph for the
    id's short-lived URL, then download it with the access token.
  * The URL expires after about 5 minutes, so we download immediately. On a
    404 we ask for the URL again, once.
  * Limits: images 5 MB, video and audio 16 MB, documents 100 MB (we accept
    PDF only, up to 10 MB).
"""

from __future__ import annotations

import time
from collections import OrderedDict, deque
from typing import Callable

import httpx

from ..countries import country_from_phone
from ..reply import detect_language

MB = 1024 * 1024
MAX_BYTES = {"image": 5 * MB, "video": 16 * MB, "audio": 16 * MB, "document": 10 * MB}
SLOW_KINDS = ("video", "audio")  # these get a "Checking..." message first
VIDEO_MIMES = ("video/mp4", "video/3gpp")


class MediaError(Exception):
    """Base class. The message never contains a URL or an id."""


class MediaTooLarge(MediaError):
    pass


class MediaGone(MediaError):
    """The media URL had expired (404), even after asking for a fresh one."""


class MediaUnavailable(MediaError):
    pass


def mask_number(number: str) -> str:
    """'14165550199' -> '***0199'. Only the last 4 digits are ever logged."""
    digits = "".join(c for c in str(number) if c.isdigit())
    return "***" + digits[-4:] if digits else "***"


def base_mime(mime: str) -> str:
    return (mime or "").split(";")[0].strip().lower()


async def fetch_media(client: httpx.AsyncClient, graph_version: str, auth: dict,
                      media_id: str, max_bytes: int,
                      base: str = "https://graph.facebook.com") -> bytes:
    """Resolve a media id to bytes. Raises MediaTooLarge / MediaGone / MediaUnavailable."""
    for _attempt in (1, 2):
        try:
            meta = await client.get(f"{base.rstrip('/')}/{graph_version}/{media_id}", headers=auth)
            if meta.status_code == 404:
                continue
            meta.raise_for_status()
            info = meta.json()
            url = info.get("url")
            if int(info.get("file_size") or 0) > max_bytes:
                raise MediaTooLarge("declared size over limit")
            if not url:
                raise MediaUnavailable("no url")
            async with client.stream("GET", url, headers=auth) as media:
                if media.status_code == 404:  # expired URL: query the id again
                    continue
                media.raise_for_status()
                chunks, total = [], 0
                async for chunk in media.aiter_bytes():
                    total += len(chunk)
                    if total > max_bytes:
                        raise MediaTooLarge("actual size over limit")
                    chunks.append(chunk)
            return b"".join(chunks)
        except MediaError:
            raise
        except (httpx.HTTPError, ValueError) as exc:
            # Type name only: httpx error text can include the URL.
            raise MediaUnavailable(type(exc).__name__) from None
    raise MediaGone("media url expired twice")


class SenderRateLimit:
    """Max `limit` checks per sender per `window` seconds; one 'please wait' per block."""

    def __init__(self, limit: int = 10, window: float = 600.0,
                 clock: Callable[[], float] = time.monotonic, capacity: int = 10000):
        self._limit, self._window, self._clock, self._capacity = limit, window, clock, capacity
        self._hits: OrderedDict[str, deque] = OrderedDict()
        self._told: set[str] = set()

    def hit(self, key: str) -> str:
        """'ok', 'notice' (blocked, tell them once) or 'silent' (blocked, already told)."""
        now = self._clock()
        times = self._hits.setdefault(key, deque())
        self._hits.move_to_end(key)
        while times and now - times[0] >= self._window:
            times.popleft()
        if len(times) >= self._limit:
            if key in self._told:
                return "silent"
            self._told.add(key)
            return "notice"
        self._told.discard(key)
        times.append(now)
        while len(self._hits) > self._capacity:
            old, _ = self._hits.popitem(last=False)
            self._told.discard(old)
        return "ok"


# ---- language and texts -----------------------------------------------------

def pick_language(caption: str, number: str) -> str:
    """Caption script first, then the sender's country, else English.

    'en+hi' means send English and Hindi together (Indian number, no caption to
    go on: we can't tell Hindi, Gujarati or English readers apart from a number).
    """
    if (caption or "").strip():
        return detect_language(caption)
    return "en+hi" if country_from_phone(number) == "IN" else "en"


_TEXT = {
    "checking_video": {
        "en": "Checking your video, this takes a few seconds…",
        "hi": "आपका वीडियो जांच रहा हूं, कुछ सेकंड लगेंगे…",
        "gu": "તમારો વીડિયો તપાસી રહ્યો છું, થોડી સેકન્ડ લાગશે…",
    },
    "checking_audio": {
        "en": "Checking your voice note, this takes a few seconds…",
        "hi": "आपका वॉइस नोट जांच रहा हूं, कुछ सेकंड लगेंगे…",
        "gu": "તમારી વૉઇસ નોટ તપાસી રહ્યો છું, થોડી સેકન્ડ લાગશે…",
    },
    "too_big": {
        "en": "This file is too big for me ({limit} MB is the most). Please send a shorter clip or a smaller file, or type what it says.",
        "hi": "यह फ़ाइल मेरे लिए बहुत बड़ी है (ज़्यादा से ज़्यादा {limit} MB)। छोटी क्लिप या छोटी फ़ाइल भेजें, या जो उसमें है वह लिख दें।",
        "gu": "આ ફાઇલ મારા માટે ખૂબ મોટી છે (વધુમાં વધુ {limit} MB). નાની ક્લિપ કે નાની ફાઇલ મોકલો, અથવા તેમાં જે છે તે લખો.",
    },
    "failed": {
        "en": "I couldn't download that file from WhatsApp. Please send it again, or type what it says.",
        "hi": "मैं वह फ़ाइल WhatsApp से डाउनलोड नहीं कर सका। कृपया उसे दोबारा भेजें, या जो उसमें है वह लिख दें।",
        "gu": "હું તે ફાઇલ WhatsApp પરથી ડાઉનલોડ કરી શક્યો નહીં. કૃપા કરીને ફરી મોકલો, અથવા તેમાં જે છે તે લખો.",
    },
    "help_types": {
        "en": "I can check text, photos, screenshots, videos, voice notes and PDFs for signs of a scam. Please send one of those.",
        "hi": "मैं टेक्स्ट, फ़ोटो, स्क्रीनशॉट, वीडियो, वॉइस नोट और PDF में ठगी के संकेत जांच सकता हूं। कृपया इनमें से कुछ भेजें।",
        "gu": "હું ટેક્સ્ટ, ફોટા, સ્ક્રીનશૉટ, વીડિયો, વૉઇસ નોટ અને PDF માં છેતરપિંડીના સંકેતો તપાસી શકું છું. કૃપા કરીને આમાંથી કંઈક મોકલો.",
    },
    "wait": {
        "en": "You've sent a lot of checks in a short time. Please wait about 10 minutes and try again.",
        "hi": "आपने कम समय में बहुत जांचें भेजी हैं। कृपया लगभग 10 मिनट रुककर फिर कोशिश करें।",
        "gu": "તમે ટૂંકા સમયમાં ઘણી તપાસ મોકલી છે. કૃપા કરીને લગભગ 10 મિનિટ રાહ જોઈને ફરી પ્રયાસ કરો.",
    },
}


def text(key: str, lang: str = "en", **fmt) -> str:
    table = _TEXT[key]
    parts = [table.get(code, table["en"]) for code in lang.split("+")]
    return "\n\n".join(p.format(**fmt) for p in parts)
