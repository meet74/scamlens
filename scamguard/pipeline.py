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

import asyncio
import hashlib
import logging
import time
from collections import OrderedDict, deque

from .ai_judge import AIJudge, NoAIJudge
from .countries import COUNTRIES, country_from_phone, lookup, parse_country
from .decision import decide
from .extract import extract_links
from . import feedback as fb
from .followup import Sessions, buttons, follow_up_text
from .images import decode_qr, pdf_inspect_async
from .media.audio import MAX_AUDIO_BYTES, NoTranscriber, Transcriber, Transcript, default_transcriber
from .media.video import TOO_LARGE, TOO_LONG, analyze_video
from .models import AIJudgement, CheckResult, ImageReading, IncomingMessage, Reply, Signal, Strength, Verdict
from .reply import compose_reply, detect_language, media_note_text, service_text
from .reputation import NoReputation, Reputation
from .rules import SHORTENERS, link_signals, qr_signals, run_rules, scam_type_from_signals
from .unmask import NoUnmasker, Unmasker

log = logging.getLogger(__name__)

MAX_TEXT_CHARS = 6000
MAX_LINKS_TO_UNMASK = 3
MAX_VIDEO_FRAMES_TO_AI = 3
AI_IMAGE_SOFT = 0.8  # ai_generated at or above this: SOFT signal
AI_IMAGE_WEAK = 0.5  # from here up to the SOFT line: WEAK signal

# media_note values (reply.py turns them into words in each language)
NOTE_VIDEO_TOO_LONG = "video too long"
NOTE_VIDEO_TOO_LARGE = "video too large"
NOTE_VIDEO_UNREADABLE = "couldn't read video"
NOTE_PDF_UNREADABLE = "couldn't read PDF"
NOTE_AUDIO_TOO_LARGE = "audio too large"
NOTE_NO_TRANSCRIPT = "couldn't transcribe"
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
    transcriber: Transcriber | None = None,
) -> CheckResult:
    reputation = reputation or NoReputation()
    ai = ai or NoAIJudge()
    unmasker = unmasker or NoUnmasker()
    transcriber = transcriber or NoTranscriber()
    caption = msg.text.strip()[:MAX_TEXT_CHARS]
    checked = ["wording"]
    media_notes: list[str] = []
    media_missing = False  # a media part could not be checked: not fully_checked
    ai_generated: float | None = None
    ai_generated_reason = ""

    # 1. Evidence. For an image: QR codes (local) and the AI's reading.
    qr_codes: list[str] = []
    image_text = ""
    judgement = None
    ai_missing = False
    if msg.image:
        qr_codes = await asyncio.to_thread(decode_qr, msg.image)  # off the event loop: big images take a while
        reading = await ai.judge_image(msg.image, caption)
        if reading is not None:
            image_text, judgement = reading.text, reading.judgement
            ai_generated, ai_generated_reason = _best_ai_generated(None, "", reading)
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
    pdf = pdf or msg.document  # a document sent by a channel is treated as a PDF
    if pdf:
        reading_pdf = await pdf_inspect_async(pdf)  # isolated, memory-limited worker process
        pdf_words = reading_pdf.text
        qr_codes = list(dict.fromkeys([*qr_codes, *reading_pdf.qr]))[:6]
        if not reading_pdf.ok:  # the worker died or timed out: say so rather than pretend the PDF was read
            media_notes.append(NOTE_PDF_UNREADABLE)
            media_missing = True
        checked.append("PDF")
        if qr_codes and "qr" not in checked:
            checked.append("qr")
        if not msg.image and not caption and not pdf_words and not qr_codes:
            return CheckResult(Verdict.NO_RED_FLAGS, language="en", readable=False, from_image=True)

    # A video: frames (QR + AI image check) and the audio track as text.
    spoken: list[str] = []
    transcript: Transcript | None = None
    frame_read = False
    video_text = ""
    if msg.video:
        parts = await analyze_video(msg.video)
        if parts.status == TOO_LONG:
            media_notes.append(NOTE_VIDEO_TOO_LONG)
        elif parts.status == TOO_LARGE:
            media_notes.append(NOTE_VIDEO_TOO_LARGE)
        elif not parts.ok:
            media_notes.append(NOTE_VIDEO_UNREADABLE)
        if not parts.ok:
            media_missing = True
        else:
            checked.append("video")
            for frame in parts.frames:
                qr_codes = list(dict.fromkeys([*qr_codes, *await asyncio.to_thread(decode_qr, frame)]))[:6]
            if qr_codes and "qr" not in checked:
                checked.append("qr")
            video_text, judgement, ai_generated, ai_generated_reason, frame_read, frames_failed = (
                await _read_frames(ai, parts.frames, caption, judgement, ai_generated, ai_generated_reason)
            )
            ai_missing = ai_missing or frames_failed
            if parts.audio_wav:
                transcript = await transcriber.transcribe(parts.audio_wav, "audio/wav")
                if transcript is None or not transcript.text.strip():
                    transcript = None
                    media_notes.append(NOTE_NO_TRANSCRIPT)
                    media_missing = True

    if msg.audio:
        if len(msg.audio) > MAX_AUDIO_BYTES:
            media_notes.append(NOTE_AUDIO_TOO_LARGE)
            media_missing = True
        else:
            got = await transcriber.transcribe(msg.audio, msg.audio_mime)
            if got is None or not got.text.strip():
                media_notes.append(NOTE_NO_TRANSCRIPT)
                media_missing = True
            else:
                transcript = got

    if transcript is not None:
        spoken.append(transcript.text.strip())
        checked.append("voice")

    text = "\n".join(
        part for part in (caption, image_text, video_text, pdf_words, *spoken, *qr_codes) if part
    )[:MAX_TEXT_CHARS]

    if (msg.video or msg.audio) and not text.strip() and not frame_read and ai_generated is None:
        # Nothing at all could be read from the media.
        return CheckResult(Verdict.NO_RED_FLAGS, language="en", readable=False,
                           from_image=bool(msg.video), fully_checked=False,
                           media_note="; ".join(dict.fromkeys(media_notes)))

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

    # 5. Vote 3: AI judge (already done for images; a video's frames count as images,
    #    and its caption or transcript is text that still needs the text judge).
    if not msg.image:
        if msg.video and not (caption or spoken or pdf_words or qr_codes):
            text_judgement, asked = None, False
        else:
            text_judgement, asked = await ai.judge(text), True
        if asked and text_judgement is None and not isinstance(ai, NoAIJudge):
            ai_missing = True
        judgement = _stronger(judgement, text_judgement)
    if judgement is not None:
        checked.append("AI review")

    # The AI may say a picture looks AI-generated. That can only RAISE risk;
    # nothing here ever says a picture is real.
    if ai_generated is not None:
        checked.append("AI-image check")
        if ai_generated >= AI_IMAGE_SOFT:
            signals.append(Signal("ai_generated_image", Strength.SOFT, "ai", ai_generated_reason))
        elif ai_generated >= AI_IMAGE_WEAK:
            signals.append(Signal("ai_generated_image", Strength.WEAK, "ai", ai_generated_reason))

    signals = _dedupe(signals)
    verdict = decide(signals, judgement)
    scam_type = ""
    if verdict is not Verdict.NO_RED_FLAGS:
        if judgement and judgement.is_scam and judgement.scam_type not in ("", "none"):
            scam_type = judgement.scam_type
        else:
            scam_type = scam_type_from_signals(signals) or "other"

    language = detect_language(text)
    if language == "en" and transcript is not None and transcript.language in ("hi", "gu") and not caption:
        language = transcript.language  # romanised Hindi/Gujarati speech: reply in that language

    return CheckResult(
        verdict=verdict,
        signals=signals,
        language=language,
        fully_checked=rep_ok and not ai_missing and not media_missing,
        ai=judgement,
        scam_type=scam_type,
        unmasked=unmasked,
        qr_codes=qr_codes,
        from_image=bool(msg.image or msg.video),
        checked=tuple(dict.fromkeys(checked)),
        transcript_used=transcript is not None,
        media_note="; ".join(dict.fromkeys(media_notes)),
    )


def _stronger(a: AIJudgement | None, b: AIJudgement | None) -> AIJudgement | None:
    """Merge two AI votes. The scarier one wins: the AI can only raise risk."""
    if a is None or b is None:
        return a or b
    if a.is_scam != b.is_scam:
        return a if a.is_scam else b
    return a if a.confidence >= b.confidence else b


def _best_ai_generated(current: float | None, reason: str, reading: ImageReading) -> tuple[float | None, str]:
    value = reading.ai_generated
    if value is None or (current is not None and value <= current):
        return current, reason
    return value, (reading.ai_generated_reasons[0] if reading.ai_generated_reasons else "")


def _pick_frames(frames: list[bytes], count: int) -> list[bytes]:
    """Up to `count` frames spread evenly over the clip."""
    if len(frames) <= count:
        return frames
    last = len(frames) - 1
    return [frames[round(i * last / (count - 1))] for i in range(count)]


async def _read_frames(ai: AIJudge, frames: list[bytes], caption: str, judgement, ai_generated, reason):
    """Send up to 3 frames to the AI image judge (each call counts against the budget).

    Returns (text read, judgement, ai_generated, reason, any frame read, all frames failed).
    """
    texts: list[str] = []
    any_read = False
    asked = 0
    if isinstance(ai, NoAIJudge):
        return "", judgement, ai_generated, reason, False, False
    for frame in _pick_frames(frames, MAX_VIDEO_FRAMES_TO_AI):
        asked += 1
        reading = await ai.judge_image(frame, caption)
        if reading is None:
            continue
        any_read = True
        if reading.text.strip() and reading.text.strip() not in texts:
            texts.append(reading.text.strip())
        judgement = _stronger(judgement, reading.judgement)
        ai_generated, reason = _best_ai_generated(ai_generated, reason, reading)
    return "\n".join(texts), judgement, ai_generated, reason, any_read, asked > 0 and not any_read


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
        transcriber: Transcriber | None = None,
        feedback: fb.Feedback | None = None,
    ):
        self.feedback = feedback or fb.Feedback(None)  # off unless a feedback database is given
        # Voice to text: local faster-whisper if installed (FG_TRANSCRIBE=off disables), else none.
        self._transcriber = transcriber if transcriber is not None else default_transcriber()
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
        result = await check_message(msg, self._reputation, ai, self._unmasker, pdf=pdf,
                                     transcriber=self._transcriber)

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
        if msg.button.startswith("fb:"):
            return self._feedback_answer(msg.button, key, language)
        if msg.button:
            session = self._sessions.get(key)
            reply_text = follow_up_text(msg.button, session, language, country)
            if session and session.check_id and self.feedback.is_pending(session.check_id):
                return Reply(reply_text, feedback=fb.buttons(session.check_id, session.language),
                             feedback_ask=fb.label("ask", session.language))
            return Reply(reply_text)
        if not (msg.image or msg.video or msg.audio or msg.document):
            if not text:
                return Reply(service_text("empty", language))
            lowered = text.lower()
            if lowered in GREETINGS:
                return Reply(service_text("welcome", language))
            if lowered.split()[0] == "/country":
                return self._set_country(key, text, language)
            if lowered in DELETE_COMMANDS:
                last = self._sessions.get(key)
                if last and last.check_id:
                    self.feedback.forget(last.check_id)
                self._sessions.forget(key)
                self._countries.pop(key, None)
                self._limiter.forget(key)
                return Reply(service_text("deleted", language))
            if lowered in PRIVACY_COMMANDS:
                extra = " " + fb.label("privacy", language) if self.feedback.enabled else ""
                return Reply(service_text("privacy", language) + extra)
        if not self._limiter.allow(key):
            return Reply(service_text("rate_limited", language))

        result = await self.check(msg)

        if not result.readable and result.media_note:
            return Reply(media_note_text(result.media_note, language))
        if not result.readable:
            needs_ai = msg.channel not in self._ai_channels or isinstance(self._ai, NoAIJudge)
            return Reply(service_text("image_needs_text" if needs_ai else "image_unreadable", language))
        if result.verdict is Verdict.NO_RED_FLAGS:
            self._sessions.forget(key)
            check_id = self.feedback.offer(result, msg.channel, country)
            return Reply(compose_reply(result, country), **self._ask(check_id, result.language))
        check_id = self.feedback.offer(result, msg.channel, country)
        self._sessions.remember(key, result.scam_type, result.language, check_id)
        return Reply(compose_reply(result, country), buttons(result.language),
                     **self._ask(check_id, result.language))

    @staticmethod
    def _ask(check_id: str, language: str) -> dict:
        if not check_id:
            return {}
        return {"feedback": fb.buttons(check_id, language), "feedback_ask": fb.label("ask", language)}

    def _feedback_answer(self, button: str, key: str, language: str) -> Reply:
        parsed = fb.parse_button(button)
        if parsed is None:
            return Reply(fb.label("gone", language))
        session = self._sessions.get(key)
        language = session.language if session else language
        status = self.feedback.submit(parsed[0], parsed[1], key)
        return Reply(fb.label({"ok": "thanks", "limited": "slow"}.get(status, "gone"), language))

    def unsupported_reply(self, language: str = "en") -> Reply:
        return Reply(service_text("unsupported", language))
