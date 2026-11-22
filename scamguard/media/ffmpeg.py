"""Thin, safe wrappers around the ffmpeg command line.

No shell, every call has a timeout, and callers keep files inside a temp
folder that they delete in a `finally`.
"""

from __future__ import annotations

import logging
import re
import shutil
import subprocess

log = logging.getLogger(__name__)

FFMPEG_TIMEOUT = 60  # seconds per ffmpeg call
_DURATION = re.compile(r"Duration:\s*(\d+):(\d+):(\d+(?:\.\d+)?)")
_VIDEO_SIZE = re.compile(r"Stream #\S+.*?: Video:.*?[ ,](\d{2,6})x(\d{2,6})(?=[ ,\[])")


def ffmpeg_path() -> str | None:
    return shutil.which("ffmpeg")


def ffmpeg_available() -> bool:
    return ffmpeg_path() is not None


def run_ffmpeg(args: list[str], timeout: float = FFMPEG_TIMEOUT) -> subprocess.CompletedProcess | None:
    """Run ffmpeg with `args`. Returns None if it is missing or times out."""
    exe = ffmpeg_path()
    if exe is None:
        return None
    try:
        return subprocess.run(
            [exe, "-hide_banner", "-nostdin", *args],
            capture_output=True, timeout=timeout, check=False, shell=False,
        )
    except (subprocess.TimeoutExpired, OSError) as exc:
        log.warning("ffmpeg failed: %s", type(exc).__name__)
        return None


def probe_details(path: str) -> tuple[float | None, bool, int]:
    """(duration in seconds or None if unreadable, has an audio stream, pixels per frame or 0 if unknown)."""
    # `ffmpeg -i file` with no output exits non-zero but prints the stream info.
    proc = run_ffmpeg(["-i", path], timeout=20)
    if proc is None:
        return None, False, 0
    info = proc.stderr.decode("utf-8", "replace")
    match = _DURATION.search(info)
    if not match:
        return None, False, 0
    hours, minutes, seconds = int(match.group(1)), int(match.group(2)), float(match.group(3))
    has_audio = bool(re.search(r"Stream #\S+.*: Audio:", info))
    size = _VIDEO_SIZE.search(info)
    pixels = int(size.group(1)) * int(size.group(2)) if size else 0
    return hours * 3600 + minutes * 60 + seconds, has_audio, pixels


def probe(path: str) -> tuple[float | None, bool]:
    """(duration in seconds or None if unreadable, has an audio stream)."""
    duration, has_audio, _ = probe_details(path)
    return duration, has_audio


def extract_wav(path: str, out_path: str, max_seconds: int) -> bool:
    """Convert any audio or video file to 16 kHz mono WAV. True on success."""
    proc = run_ffmpeg(
        ["-v", "error", "-y", "-i", path, "-vn", "-t", str(max_seconds), "-ac", "1", "-ar", "16000",
         "-c:a", "pcm_s16le", "-f", "wav", out_path],
    )
    return proc is not None and proc.returncode == 0
