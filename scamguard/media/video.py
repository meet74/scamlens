"""Video: duration check, a few still frames, and the audio track.

All work happens in a private temp folder that is removed in a `finally`.
Nothing is logged except the outcome.
"""

from __future__ import annotations

import asyncio
import glob
import logging
import os
import tempfile
from dataclasses import dataclass, field

from .ffmpeg import extract_wav, probe_details, run_ffmpeg

log = logging.getLogger(__name__)

MAX_VIDEO_BYTES = 16 * 1024 * 1024
MAX_VIDEO_SECONDS = 180
MAX_FRAMES = 8
FRAME_EVERY_SECONDS = 2.0
MAX_FRAME_WIDTH = 1024
MAX_VIDEO_PIXELS = 7680 * 4320  # 8K UHD per frame; a 12000x12000 clip made ffmpeg use ~1 GB

# status values
OK = "ok"
TOO_LONG = "too_long"
TOO_LARGE = "too_large"
UNREADABLE = "unreadable"


@dataclass
class VideoParts:
    status: str  # "ok", "too_long", "too_large" or "unreadable"
    duration: float = 0.0
    frames: list[bytes] = field(default_factory=list)  # JPEG bytes
    audio_wav: bytes | None = None  # 16 kHz mono WAV, None when there is no audio track

    @property
    def ok(self) -> bool:
        return self.status == OK


def analyze_video_sync(data: bytes) -> VideoParts:
    """Probe, sample frames and pull out the audio. Never raises."""
    if not data:
        return VideoParts(UNREADABLE)
    if len(data) > MAX_VIDEO_BYTES:
        return VideoParts(TOO_LARGE)
    try:
        with tempfile.TemporaryDirectory(prefix="fg-video-") as folder:  # removed on exit, even on error
            return _analyze(data, folder)
    except Exception as exc:  # corrupt input must never break a check
        log.warning("video analysis failed: %s", type(exc).__name__)
        return VideoParts(UNREADABLE)


def _analyze(data: bytes, folder: str) -> VideoParts:
    source = os.path.join(folder, "input.bin")
    with open(source, "wb") as handle:
        handle.write(data)

    duration, has_audio, pixels = probe_details(source)
    if duration is None or duration <= 0:
        return VideoParts(UNREADABLE)
    if pixels > MAX_VIDEO_PIXELS:  # decoding such frames needs gigabytes; refuse before any decoding
        log.warning("video refused: frames over %d pixels", MAX_VIDEO_PIXELS)
        return VideoParts(UNREADABLE, duration=duration)
    if duration > MAX_VIDEO_SECONDS:
        return VideoParts(TOO_LONG, duration=duration)

    # About one frame every 2 s, at most 8, spread over the whole clip.
    interval = max(FRAME_EVERY_SECONDS, duration / MAX_FRAMES)
    pattern = os.path.join(folder, "frame_%02d.jpg")
    proc = run_ffmpeg(
        ["-v", "error", "-y", "-i", source, "-an",
         "-vf", f"fps=1/{interval:.3f},scale='min({MAX_FRAME_WIDTH},iw)':-2",
         "-frames:v", str(MAX_FRAMES), "-q:v", "4", pattern],
    )
    frames: list[bytes] = []
    if proc is not None:
        for path in sorted(glob.glob(os.path.join(folder, "frame_*.jpg")))[:MAX_FRAMES]:
            with open(path, "rb") as handle:
                frames.append(handle.read())

    wav: bytes | None = None
    if has_audio:
        wav_path = os.path.join(folder, "audio.wav")
        if extract_wav(source, wav_path, MAX_VIDEO_SECONDS) and os.path.exists(wav_path):
            with open(wav_path, "rb") as handle:
                content = handle.read()
            wav = content if len(content) > 1000 else None  # header only = nothing there

    if not frames and wav is None:
        return VideoParts(UNREADABLE, duration=duration)
    return VideoParts(OK, duration=duration, frames=frames, audio_wav=wav)


async def analyze_video(data: bytes) -> VideoParts:
    """Async wrapper: ffmpeg runs in a worker thread."""
    return await asyncio.to_thread(analyze_video_sync, data)
