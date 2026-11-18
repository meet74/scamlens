"""Decide what an uploaded file really is from its first bytes.

The filename and the declared MIME type are never trusted. The declared type is
used only to tell an .m4a audio file from an .mp4 video, because both share the
same container signature.
"""

from __future__ import annotations

MB = 1024 * 1024
LIMITS = {"image": 5 * MB, "document": 10 * MB, "video": 16 * MB, "audio": 16 * MB}

_HEIF_BRANDS = {b"heic", b"heix", b"hevc", b"hevx", b"mif1", b"msf1", b"avif", b"avis"}
_M4A_BRANDS = {b"M4A ", b"M4B ", b"M4P "}


def sniff(data: bytes, declared: str = "") -> tuple[str, str] | None:
    """Return (kind, mime) with kind in image/document/video/audio, or None if unsupported."""
    head = data[:16]
    if head[:3] == b"\xff\xd8\xff":
        return "image", "image/jpeg"
    if head[:8] == b"\x89PNG\r\n\x1a\n":
        return "image", "image/png"
    if head[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "image", "image/webp"
    if head[:5] == b"%PDF-":
        return "document", "application/pdf"
    if head[:4] == b"OggS":
        return "audio", "audio/ogg"
    if head[:5] == b"#!AMR":
        return "audio", "audio/amr"
    if head[4:8] == b"ftyp":
        brand = head[8:12]
        if brand in _HEIF_BRANDS:
            return None
        if brand in _M4A_BRANDS or declared.lower().startswith("audio/"):
            return "audio", "audio/mp4"
        return "video", "video/3gpp" if brand[:2] == b"3g" else "video/mp4"
    if len(head) >= 2 and head[0] == 0xFF and head[1] & 0xF0 == 0xF0 and head[1] & 0x06 == 0:
        return "audio", "audio/aac"  # ADTS frame, layer bits 00
    if head[:3] == b"ID3":
        return "audio", "audio/mpeg"
    if len(head) >= 2 and head[0] == 0xFF and head[1] & 0xE0 == 0xE0 and head[1] & 0x06 != 0:
        return "audio", "audio/mpeg"  # MPEG audio frame sync
    return None
