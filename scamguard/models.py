"""The shared data shapes.

Every channel (Telegram, WhatsApp) converts what it receives into an
IncomingMessage. Everything after that point - rules, AI, decision, reply -
works only with these shapes and never knows which app the message came from.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum


class Verdict(str, Enum):
    """The only three answers a person can get. There is deliberately no SAFE."""

    LIKELY_SCAM = "likely_scam"
    SUSPICIOUS = "suspicious"
    NO_RED_FLAGS = "no_red_flags"


class Strength(str, Enum):
    HARD = "hard"  # enough on its own to say "likely scam"
    SOFT = "soft"  # a real red flag; two different ones make "likely scam"
    WEAK = "weak"  # only counts when a soft or hard signal is also present


@dataclass(frozen=True)
class Signal:
    """One red flag found by one layer."""

    code: str  # stable id, e.g. "asks_for_otp"; reply.py turns it into words
    strength: Strength
    source: str  # "rules", "reputation" or "ai"
    evidence: str = ""  # short quote or domain; never stored or logged


@dataclass(frozen=True)
class IncomingMessage:
    channel: str  # "telegram", "whatsapp", "cli", "web"
    user_id: str  # the sender's id on that channel
    text: str
    message_id: str = ""
    forwarded: bool = False
    frequently_forwarded: bool = False
    image: bytes | None = None  # a photo or screenshot, if one was sent
    media_id: str = ""  # WhatsApp sends an id; the adapter downloads the bytes
    button: str = ""  # a follow-up button the person tapped, e.g. "fu:paid"
    # v0.6 media contract (see docs/API.md). Channels fill these; the pipeline
    # reads them. Bytes are checked and then dropped, never stored.
    video: bytes | None = None  # mp4 / 3gp, up to 16 MB
    audio: bytes | None = None  # a voice note or audio file, up to 16 MB
    audio_mime: str = ""  # e.g. "audio/ogg; codecs=opus"
    document: bytes | None = None  # a PDF, up to 10 MB
    media_kind: str = ""  # "image", "video", "audio", "document" or ""


@dataclass(frozen=True)
class AIJudgement:
    """What the AI layer reports. It is one vote, never the final word."""

    is_scam: bool
    confidence: float  # 0.0 to 1.0
    scam_type: str = ""
    red_flags: tuple[str, ...] = ()


@dataclass
class CheckResult:
    verdict: Verdict
    signals: list[Signal] = field(default_factory=list)
    language: str = "en"
    fully_checked: bool = True  # False when a layer (e.g. the AI) was unavailable
    ai: AIJudgement | None = None
    scam_type: str = ""  # e.g. "bank_or_kyc"; picks the follow-up advice
    unmasked: list[tuple[str, str]] = field(default_factory=list)  # (short link, real destination)
    qr_codes: list[str] = field(default_factory=list)  # what QR codes in an image contain
    from_image: bool = False
    readable: bool = True  # False: an image we could not read at all
    checked: tuple[str, ...] = ()  # which layers ran, shown to the person
    transcript_used: bool = False  # True when spoken words (video or voice) were turned into text
    media_note: str = ""  # why media was not fully checked, e.g. "video too long"; "; "-joined


@dataclass(frozen=True)
class ImageReading:
    """What the AI read from a screenshot: its text plus its own vote."""

    text: str
    judgement: AIJudgement | None
    # How likely the picture is AI-generated (0 to 1), or None if the model did
    # not say. Only ever used to RAISE risk; a low number is never shown as "real".
    ai_generated: float | None = None
    ai_generated_reasons: tuple[str, ...] = ()


@dataclass(frozen=True)
class Reply:
    """What a channel sends back: text, plus optional buttons (id, label)."""

    text: str
    buttons: tuple[tuple[str, str], ...] = ()
    # "Was this right?" answers (id, label) and the question itself. The channel decides
    # where they fit: see docs/FEEDBACK.md.
    feedback: tuple[tuple[str, str], ...] = ()
    feedback_ask: str = ""
