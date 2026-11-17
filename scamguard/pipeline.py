"""Run one check end to end, and the service both channels share.

    channel adapter -> ScamGuardService.handle() -> Reply -> channel adapter

A check, step by step:
  1. Gather the evidence: the text, plus for an image what the AI reads from
     it and what any QR code contains.
  2. Unmask short links by asking the shortener where they point.
  3. Three votes: rules, reputation lookups, AI judge.
  4. One decision, then a short reply with follow-up buttons.

Nothing in this file knows about Telegram or WhatsApp.
"""

from __future__ import annotations

import hashlib
import logging
import time
from collections import OrderedDict, deque

from .ai_judge import AIJudge, NoAIJudge
from .countries import COUNTRIES, country_from_phone, lookup, parse_country
from .decision import decide
from .extract import extract_links
from .followup import Sessions, buttons, follow_up_text
from .images import decode_qr, pdf_qr_codes, pdf_text
from .models import CheckResult, IncomingMessage, Reply, Verdict
from .reply import compose_reply, detect_language, service_text
from .reputation import NoReputation, Reputation
from .rules import SHORTENERS, link_signals, qr_signals, run_rules, scam_type_from_signals
from .unmask import NoUnmasker, Unmasker

log = logging.getLogger(__name__)

MAX_TEXT_CHARS = 6000
MAX_LINKS_TO_UNMASK = 3
GREETINGS = {
    "hi", "hello", "hey", "start", "/start", "help", "/help", "namaste",
    "नमस्ते", "હેલો", "નમસ્તે", "हेलो",
}
DELETE_COMMANDS = {"/delete", "delete my data"}
PRIVACY_COMMANDS = {"/privacy", "privacy"}


async def check_message(
    msg: IncomingMessage,
    reputation: Reputation | None = None,
    ai: AIJudge | None = None,
    unmasker: Unmasker | None = None,
    *,
    pdf: bytes | None = None,
) -> CheckResult:
    reputation = reputation or NoReputation()
    ai = ai or NoAIJudge()
    unmasker = unmasker or NoUnmasker()
    caption = msg.text.strip()[:MAX_TEXT_CHARS]
    checked = ["wording"]

    # 1. Evidence. For an image: QR codes (local) and the AI's reading.
    qr_codes: list[str] = []
    image_text = ""
    judgement = None
    ai_missing = False
    if msg.image:
        qr_codes = decode_qr(msg.image)
        reading = await ai.judge_image(msg.image, caption)
        if reading is not None:
            image_text, judgement = reading.text, reading.judgement
            checked.append("screenshot")
        elif not isinstance(ai, NoAIJudge):
            ai_missing = True
        if qr_codes:
            checked.append("qr")
        if reading is None and not qr_codes and not caption:
            return CheckResult(Verdict.NO_RED_FLAGS, language=detect_language(caption),
                               readable=False, from_image=True)

    # A PDF (web upload): QR codes and text are read locally, like an email attachment.
    pdf_words = ""
    if pdf:
        qr_codes = list(dict.fromkeys([*qr_codes, *pdf_qr_codes(pdf)]))[:6]
        pdf_words = pdf_text(pdf)
        checked.append("PDF")
        if qr_codes and "qr" not in checked:
            checked.append("qr")
        if not msg.image and not caption and not pdf_words and not qr_codes:
            return CheckResult(Verdict.NO_RED_FLAGS, language="en", readable=False, from_image=True)

    text = "\n".join(part for part in (caption, image_text, pdf_words, *qr_codes) if part)[:MAX_TEXT_CHARS]

    # 2. Vote 1: rules on the words, the links and any QR codes.
    signals = run_rules(text)
    signals.extend(qr_signals(qr_codes, text))

    # 3. Unmask short links, then judge where they really go.
    links = extract_links(text)
    unmasked, hidden_signals, hidden_links = await unmask_links(links, unmasker)
    signals.extend(hidden_signals)
    links.extend(hidden_links)
    if unmasked:
        checked.append("short links")

    # 4. Vote 2: reputation of every link, including unmasked destinations.
    rep_signals, rep_ok = await reputation.check(links)
    signals.extend(rep_signals)
    if links and not isinstance(reputation, NoReputation):
        checked.append("link reputation")

    # 5. Vote 3: AI judge (already done for images).
    if not msg.image:
        judgement = await ai.judge(text)
        ai_missing = judgement is None and not isinstance(ai, NoAIJudge)
    if judgement is not None:
        checked.append("AI review")

    signals = _dedupe(signals)
    verdict = decide(signals, judgement)
    scam_type = ""
    if verdict is not Verdict.NO_RED_FLAGS:
        if judgement and judgement.is_scam and judgement.scam_type not in ("", "none"):
            scam_type = judgement.scam_type
        else:
            scam_type = scam_type_from_signals(signals) or "other"

    return CheckResult(
        verdict=verdict,
        signals=signals,
        language=detect_language(text),
        fully_checked=rep_ok and not ai_missing,
        ai=judgement,
        scam_type=scam_type,
        unmasked=unmasked,
        qr_codes=qr_codes,
        from_image=bool(msg.image),
        checked=tuple(checked),
    )


async def unmask_links(links, unmasker: Unmasker):
    """Ask shorteners where links go. Returns (pairs, signals, destination links)."""
    unmasked: list[tuple[str, str]] = []
    signals, found = [], []
    for link in [l for l in links if l.domain in SHORTENERS][:MAX_LINKS_TO_UNMASK]:
        destination = await unmasker.unmask(link)
        if destination:
            unmasked.append((link.host, destination))
            hidden = extract_links(destination)
            signals.extend(link_signals(hidden))
            found.extend(hidden)
    return unmasked, signals, found


def dedupe_signals(signals):
    return _dedupe(signals)


def _dedupe(signals):
    unique = {}
    for signal in signals:
        current = unique.get(signal.code)
        if current is None or signal.strength.value == "hard":
            unique[signal.code] = signal
    order = {"hard": 0, "soft": 1, "weak": 2}
    return sorted(unique.values(), key=lambda s: order[s.strength.value])


class RateLimiter:
    """At most `limit` checks per user per `window` seconds. In memory only.

    Memory is bounded: at most `max_keys` people are remembered, oldest first
    out, and a person with no recent hits is forgotten.
    """

    def __init__(self, limit: int = 20, window: float = 3600.0, clock=time.monotonic,
                 max_keys: int = 50_000):
        self._limit, self._window, self._clock = limit, window, clock
        self.max_keys = max_keys
        self._hits: OrderedDict[str, deque[float]] = OrderedDict()

    def allow(self, key: str) -> bool:
        now = self._clock()
        hits = self._hits.get(key)
        if hits is not None:
            while hits and now - hits[0] > self._window:
                hits.popleft()
            if not hits:
                del self._hits[key]  # nothing recent: forget this key
                hits = None
            else:
                self._hits.move_to_end(key)
        if hits is None:
            if self._limit <= 0:
                return False
            while len(self._hits) >= self.max_keys:
                self._hits.popitem(last=False)
            hits = self._hits[key] = deque()
        elif len(hits) >= self._limit:
            return False
        hits.append(now)
        return True

    def forget(self, key: str) -> None:
        self._hits.pop(key, None)


class ScamGuardService:
    """What both channels call. One message in, one Reply out."""

    def __init__(
        self,
        reputation: Reputation | None = None,
        ai: AIJudge | None = None,
        ai_channels: set[str] | None = None,
        limiter: RateLimiter | None = None,
        unmasker: Unmasker | None = None,
        sessions: Sessions | None = None,
    ):
        self._reputation = reputation or NoReputation()
        self._ai = ai or NoAIJudge()
        # Channels where the AI vote may be used. WhatsApp is off by default
        # because of Meta's AI-provider terms; see the plan.
        self._ai_channels = ai_channels if ai_channels is not None else {"telegram"}
        self._limiter = limiter or RateLimiter()
        self._unmasker = unmasker or NoUnmasker()
        self._sessions = sessions or Sessions()
        # Country per person, only if they set it with /country. In memory.
        self._countries: dict[str, str] = {}

    def country_for(self, msg: IncomingMessage) -> str:
        key = f"{msg.channel}:{msg.user_id}"
        if key in self._countries:
            return self._countries[key]
        if msg.channel == "whatsapp":  # WhatsApp ids are phone numbers
            return country_from_phone(msg.user_id)
        return ""

    def _set_country(self, key: str, text: str, language: str) -> Reply:
        parts = text.split(maxsplit=1)
        code = parse_country(parts[1]) if len(parts) > 1 else None
        if code is None:
            names = ", ".join(c.name for c in COUNTRIES.values())
            return Reply(service_text("country_help", language).format(list=names))
        self._countries[key] = code
        country = lookup(code)
        if country:
            return Reply(service_text("country_set", language).format(name=country.name))
        return Reply(service_text("country_unknown", language).format(name=code))

    def ai_enabled_for(self, channel: str) -> bool:
        """True when a real AI judge may be used for this channel."""
        return channel in self._ai_channels and not isinstance(self._ai, NoAIJudge)

    async def check(self, msg: IncomingMessage, *, pdf: bytes | None = None,
                    allow_ai: bool = True) -> CheckResult:
        """Run the checks and return the raw result (web and email-in format it themselves)."""
        ai = self._ai if (msg.channel in self._ai_channels and allow_ai) else NoAIJudge()
        result = await check_message(msg, self._reputation, ai, self._unmasker, pdf=pdf)

        # Privacy: log the outcome, never the message or who sent it.
        key = f"{msg.channel}:{msg.user_id}"
        who = hashlib.sha256(key.encode()).hexdigest()[:10]
        log.info(
            "check channel=%s user=%s image=%s verdict=%s signals=%s full=%s",
            msg.channel, who, result.from_image, result.verdict.value,
            ",".join(s.code for s in result.signals) or "-", result.fully_checked,
        )
        return result

    async def handle(self, msg: IncomingMessage) -> Reply:
        key = f"{msg.channel}:{msg.user_id}"
        text = msg.text.strip()
        language = detect_language(text)

        country = self.country_for(msg)
        if msg.button:
            session = self._sessions.get(key)
            return Reply(follow_up_text(msg.button, session, language, country))
        if not msg.image:
            if not text:
                return Reply(service_text("empty", language))
            lowered = text.lower()
            if lowered in GREETINGS:
                return Reply(service_text("welcome", language))
            if lowered.split()[0] == "/country":
                return self._set_country(key, text, language)
            if lowered in DELETE_COMMANDS:
                self._sessions.forget(key)
                self._countries.pop(key, None)
                self._limiter.forget(key)
                return Reply(service_text("deleted", language))
            if lowered in PRIVACY_COMMANDS:
                return Reply(service_text("privacy", language))
        if not self._limiter.allow(key):
            return Reply(service_text("rate_limited", language))

        result = await self.check(msg)

        if not result.readable:
            needs_ai = msg.channel not in self._ai_channels or isinstance(self._ai, NoAIJudge)
            return Reply(service_text("image_needs_text" if needs_ai else "image_unreadable", language))
        if result.verdict is Verdict.NO_RED_FLAGS:
            self._sessions.forget(key)
            return Reply(compose_reply(result, country))
        self._sessions.remember(key, result.scam_type, result.language)
        return Reply(compose_reply(result, country), buttons(result.language))

    def unsupported_reply(self, language: str = "en") -> Reply:
        return Reply(service_text("unsupported", language))
