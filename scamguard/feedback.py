"""The "Was this right?" loop: feedback that never touches message content.

Flow:
  1. A verdict is shown. We issue a random check_id and hold a tiny record for
     at most one hour, in memory only:
         verdict, scam_type, language, channel, country,
         the names of the rules/signals that fired, whether AI review ran.
     The record is built from fixed vocabularies, so free text cannot get in.
  2. The person taps "Yes, right" or "No, wrong". The record is looked up by
     check_id, used once, and one row is written to a small SQLite table:
         the same fields + correct + the day (no time).
     No IP, phone number, user id, text, link, file or sender is ever stored.
  3. Without FG_FEEDBACK_DB nothing is offered and nothing is written.
"""

from __future__ import annotations

import re
import secrets
import sqlite3
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass
from datetime import date, datetime, timezone
from pathlib import Path

from .countries import COUNTRIES
from .models import CheckResult

CHECK_ID_TTL = 3600.0  # a verdict can be rated for one hour
MAX_PENDING = 20_000  # memory bound: oldest verdicts are forgotten first
CHANNELS = {"web", "api", "whatsapp", "telegram", "cli"}
LANGUAGES = {"en", "hi", "gu"}
SCAM_TYPES = {
    "bank_or_kyc", "delivery", "government_impersonation", "digital_arrest", "investment", "job_or_task",
    "upi_fraud", "extortion", "romance_or_family", "prize", "tech_support", "phishing", "invoice_fraud",
    "malware", "other",
}
VERDICTS = {"likely_scam", "suspicious", "no_red_flags"}
_SIGNAL_NAME = re.compile(r"^[a-z0-9_]{1,48}$")
_CHECK_ID = re.compile(r"^[A-Za-z0-9_-]{16,32}$")

# Button ids: "fb:y:<check_id>" and "fb:n:<check_id>" (well inside Telegram's 64 byte limit).
YES, NO = "fb:y:", "fb:n:"

LABELS = {
    "yes": {"en": "Yes, right", "hi": "हां, सही", "gu": "હા, સાચું"},
    "no": {"en": "No, wrong", "hi": "नहीं, गलत", "gu": "ના, ખોટું"},
    "ask": {"en": "Was this check right?", "hi": "क्या यह जांच सही थी?", "gu": "શું આ તપાસ સાચી હતી?"},
    "thanks": {
        "en": "Thank you. I saved only your answer, not your message.",
        "hi": "धन्यवाद। मैंने सिर्फ़ आपका जवाब सहेजा है, आपका संदेश नहीं।",
        "gu": "આભાર. મેં ફક્ત તમારો જવાબ સાચવ્યો છે, તમારો સંદેશ નહીં.",
    },
    "gone": {
        "en": "That check is too old to rate now. Thank you for trying.",
        "hi": "यह जांच अब रेट करने के लिए बहुत पुरानी है। कोशिश के लिए धन्यवाद।",
        "gu": "આ તપાસ હવે રેટ કરવા માટે બહુ જૂની છે. પ્રયાસ બદલ આભાર.",
    },
    "privacy": {
        "en": "If you tap Yes or No on \"Was this check right?\", I save one line: the verdict, kind of scam, language, app, country, warning-sign names, whether AI review ran, your answer and the day. Never your message, link, file, number or name.",
        "hi": "अगर आप \"क्या यह जांच सही थी?\" पर हां या नहीं दबाते हैं, तो मैं एक पंक्ति सहेजता हूं: नतीजा, ठगी का प्रकार, भाषा, ऐप, देश, चेतावनी के नाम, AI समीक्षा हुई या नहीं, आपका जवाब और तारीख। आपका संदेश, लिंक, फ़ाइल, नंबर या नाम कभी नहीं।",
        "gu": "જો તમે \"શું આ તપાસ સાચી હતી?\" પર હા કે ના દબાવો, તો હું એક લીટી સાચવું છું: પરિણામ, છેતરપિંડીનો પ્રકાર, ભાષા, એપ, દેશ, ચેતવણીના નામ, AI સમીક્ષા થઈ કે નહીં, તમારો જવાબ અને તારીખ. તમારો સંદેશ, લિંક, ફાઇલ, નંબર કે નામ ક્યારેય નહીં.",
    },
    "slow": {
        "en": "That is a lot of answers in a short time. Please try again later.",
        "hi": "थोड़े समय में बहुत जवाब हो गए। कृपया बाद में कोशिश करें।",
        "gu": "થોડા સમયમાં ઘણા જવાબ થઈ ગયા. કૃપા કરીને પછી પ્રયાસ કરો.",
    },
}


def label(key: str, language: str = "en") -> str:
    return LABELS[key].get(language, LABELS[key]["en"])


def buttons(check_id: str, language: str = "en") -> tuple[tuple[str, str], ...]:
    return ((YES + check_id, label("yes", language)), (NO + check_id, label("no", language)))


def parse_button(data: str) -> tuple[str, bool] | None:
    """'fb:y:<id>' -> (id, True); anything else -> None."""
    for prefix, correct in ((YES, True), (NO, False)):
        if data.startswith(prefix):
            check_id = data[len(prefix):]
            return (check_id, correct) if _CHECK_ID.match(check_id) else None
    return None


@dataclass(frozen=True)
class CheckRecord:
    """All we remember about a verdict while we wait to be told if it was right."""

    verdict: str
    scam_type: str
    language: str
    channel: str
    country: str
    signals: tuple[str, ...]
    ai_review: bool


def make_record(result: CheckResult, channel: str, country: str = "") -> CheckRecord:
    """Build a record from a result. Only fixed vocabularies pass; everything else is dropped."""
    names = sorted({s.code for s in result.signals if _SIGNAL_NAME.match(s.code or "")})
    code = (country or "").upper()
    scam = result.scam_type if result.scam_type in SCAM_TYPES else ("" if result.verdict.value == "no_red_flags" else "other")
    return CheckRecord(
        verdict=result.verdict.value if result.verdict.value in VERDICTS else "suspicious",
        scam_type=scam,
        language=result.language if result.language in LANGUAGES else "en",
        channel=channel if channel in CHANNELS else "api",
        country=code if code in COUNTRIES else "",
        signals=tuple(names[:40]),
        ai_review="AI review" in result.checked,
    )


class FeedbackStore:
    """One small SQLite file. One row per answer. Counts and labels only."""

    def __init__(self, path: str | Path):
        self.path = str(path)
        self._lock = threading.Lock()
        self._db = sqlite3.connect(self.path, check_same_thread=False)
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS feedback ("
            " day TEXT NOT NULL, verdict TEXT NOT NULL, scam_type TEXT NOT NULL,"
            " language TEXT NOT NULL, channel TEXT NOT NULL, country TEXT NOT NULL,"
            " signals TEXT NOT NULL, ai_review INTEGER NOT NULL, correct INTEGER NOT NULL)"
        )
        self._db.commit()

    def add(self, record: CheckRecord, correct: bool, day: date | None = None) -> None:
        day = day or datetime.now(timezone.utc).date()
        with self._lock:
            self._db.execute(
                "INSERT INTO feedback VALUES (?,?,?,?,?,?,?,?,?)",
                (day.isoformat(), record.verdict, record.scam_type, record.language, record.channel,
                 record.country, ",".join(record.signals), int(record.ai_review), int(correct)),
            )
            self._db.commit()

    def report(self, start: str, end: str) -> list[dict]:
        """Counts by verdict x correct x scam_type x language x channel, days start..end inclusive."""
        with self._lock:
            rows = self._db.execute(
                "SELECT verdict, correct, scam_type, language, channel, COUNT(*) FROM feedback"
                " WHERE day >= ? AND day <= ? GROUP BY 1,2,3,4,5 ORDER BY 1,2,3,4,5",
                (start, end),
            ).fetchall()
        keys = ("verdict", "correct", "scam_type", "language", "channel", "n")
        return [dict(zip(keys, r)) for r in rows]

    def count(self) -> int:
        with self._lock:
            return self._db.execute("SELECT COUNT(*) FROM feedback").fetchone()[0]

    def close(self) -> None:
        with self._lock:
            self._db.close()


class Feedback:
    """Pending check ids (memory, 1 hour) + the store + a rate limit. One per service."""

    def __init__(self, store: FeedbackStore | None, ttl: float = CHECK_ID_TTL, clock=time.monotonic,
                 per_hour: int = 30, capacity: int = MAX_PENDING):
        from .pipeline import RateLimiter  # here, because pipeline imports this module

        self._store, self._ttl, self._clock, self._capacity = store, ttl, clock, capacity
        self._pending: OrderedDict[str, tuple[float, CheckRecord]] = OrderedDict()
        self._limiter = RateLimiter(per_hour, 3600.0, clock=clock)

    @property
    def enabled(self) -> bool:
        return self._store is not None

    def issue(self, record: CheckRecord) -> str:
        """A new random check_id for this verdict, or "" when feedback is off."""
        if not self.enabled:
            return ""
        self._purge()
        check_id = secrets.token_urlsafe(16)
        self._pending[check_id] = (self._clock(), record)
        while len(self._pending) > self._capacity:
            self._pending.popitem(last=False)
        return check_id

    def offer(self, result: CheckResult, channel: str, country: str = "") -> str:
        return self.issue(make_record(result, channel, country)) if self.enabled else ""

    def is_pending(self, check_id: str) -> bool:
        self._purge()
        return check_id in self._pending

    def forget(self, check_id: str) -> None:
        self._pending.pop(check_id, None)

    def _purge(self) -> None:
        now = self._clock()
        while self._pending:
            oldest = next(iter(self._pending))
            if now - self._pending[oldest][0] <= self._ttl:
                break
            del self._pending[oldest]

    def submit(self, check_id: str, correct: bool, who: str) -> str:
        """Record one answer. Returns "ok", "gone" (unknown, used or expired), "limited" or "off".

        `who` is an IP hash or phone number used only as an in-memory rate limit key.
        """
        if not self.enabled:
            return "off"
        if not self._limiter.allow(who):
            return "limited"
        self._purge()
        held = self._pending.pop(check_id, None)  # popped first: a second answer finds nothing
        if held is None:
            return "gone"
        self._store.add(held[1], correct)
        return "ok"

    def pending_count(self) -> int:
        return len(self._pending)
