"""Voice notes and audio tracks to text.

`Transcriber` is a small protocol, so tests use fakes and deployments choose:

* NoTranscriber: does nothing (the default when faster-whisper is not installed).
* WhisperTranscriber: open-source faster-whisper, local, CPU, int8.
  pip install "family-scam-guard[media]". Model size from FG_WHISPER_MODEL
  (default "base"). Audio never leaves the machine.

This module imports fine without faster-whisper installed.
"""

from __future__ import annotations

import asyncio
import importlib.util
import logging
import os
import tempfile
import threading
from dataclasses import dataclass
from typing import Protocol

from .ffmpeg import extract_wav

log = logging.getLogger(__name__)

MAX_AUDIO_SECONDS = 180
MAX_AUDIO_BYTES = 16 * 1024 * 1024
MAX_TRANSCRIPT_CHARS = 4000


@dataclass(frozen=True)
class Transcript:
    text: str
    language: str = ""  # detected language code, e.g. "hi", "en", "gu"


class Transcriber(Protocol):
    async def transcribe(self, audio: bytes, mime: str) -> Transcript | None:
        """Return the words spoken, or None if it could not be done."""
        ...


class NoTranscriber:
    """Used when no speech-to-text is installed. Voice is then not checked."""

    async def transcribe(self, audio: bytes, mime: str) -> Transcript | None:
        return None


class WhisperTranscriber:
    """faster-whisper on the local CPU. The model loads on first use."""

    def __init__(self, model_size: str | None = None, model=None):
        self._size = model_size or os.getenv("FG_WHISPER_MODEL", "base")
        self._model = model  # tests may pass a fake with .transcribe(path, ...)
        self._lock = threading.Lock()

    def _load(self):
        with self._lock:
            if self._model is None:
                from faster_whisper import WhisperModel  # lazy: optional dependency

                self._model = WhisperModel(self._size, device="cpu", compute_type="int8")
            return self._model

    def _run(self, audio: bytes, mime: str) -> Transcript | None:
        with tempfile.TemporaryDirectory(prefix="fg-audio-") as folder:
            source = os.path.join(folder, "input.bin")
            wav = os.path.join(folder, "audio.wav")
            with open(source, "wb") as handle:
                handle.write(audio)
            if not extract_wav(source, wav, MAX_AUDIO_SECONDS):  # any format -> WAV, first 180 s
                return None
            segments, info = self._load().transcribe(wav, beam_size=1, vad_filter=True)
            text = " ".join(seg.text.strip() for seg in segments).strip()
            if not text:
                return None
            return Transcript(text[:MAX_TRANSCRIPT_CHARS], str(getattr(info, "language", "") or ""))

    async def transcribe(self, audio: bytes, mime: str) -> Transcript | None:
        if not audio or len(audio) > MAX_AUDIO_BYTES:
            return None
        try:
            return await asyncio.to_thread(self._run, audio, mime)
        except Exception as exc:  # a failed transcription must never break a check
            log.warning("transcription failed: %s", type(exc).__name__)
            return None


def whisper_installed() -> bool:
    try:
        return importlib.util.find_spec("faster_whisper") is not None
    except (ImportError, ValueError):
        return False


def default_transcriber() -> Transcriber:
    """WhisperTranscriber if faster-whisper is installed and FG_TRANSCRIBE is not "off"."""
    if os.getenv("FG_TRANSCRIBE", "").strip().lower() == "off" or not whisper_installed():
        return NoTranscriber()
    return WhisperTranscriber()
