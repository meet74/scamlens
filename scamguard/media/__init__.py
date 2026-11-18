"""Media engine: video frames and voice transcripts. Everything runs in memory or
in a temp folder that is deleted at once. Media bytes are never logged or stored.

ffmpeg is needed for video and voice (apt install ffmpeg). Without it every
function here fails soft: the check goes on with what it can read.
"""

from .audio import (
    NoTranscriber,
    Transcriber,
    Transcript,
    WhisperTranscriber,
    default_transcriber,
)
from .video import (
    MAX_VIDEO_BYTES,
    MAX_VIDEO_SECONDS,
    VideoParts,
    analyze_video,
    analyze_video_sync,
)

__all__ = [
    "MAX_VIDEO_BYTES", "MAX_VIDEO_SECONDS", "NoTranscriber", "Transcriber", "Transcript",
    "VideoParts", "WhisperTranscriber", "analyze_video", "analyze_video_sync", "default_transcriber",
]
