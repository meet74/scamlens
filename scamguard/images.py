"""QR codes in images, decoded locally with OpenCV.

Why QR codes matter: a common Indian scam is "scan this QR code to RECEIVE
your refund / prize / payment". Scanning a UPI QR code can only SEND money.
We decode the code on our own server (no AI, no third party) and check what
it contains: a web link goes through the link checks, and a UPI payment
request is flagged.

OpenCV is optional. Without it, QR decoding is skipped and nothing breaks.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import subprocess
import sys
from typing import NamedTuple

log = logging.getLogger(__name__)

MAX_QR_CODES = 4

# Refuse to decode huge images (a small file can expand to gigabytes of pixels).
# The limit is checked from the file header BEFORE any decoding (image_dimensions),
# and the same number is given to OpenCV as a second line of defence. It must be
# set before OpenCV is imported.
MAX_IMAGE_PIXELS = 25_000_000  # 5000 x 5000; a 12 MP phone photo is well inside
os.environ["OPENCV_IO_MAX_IMAGE_PIXELS"] = str(MAX_IMAGE_PIXELS)

try:  # optional dependency: pip install "family-scam-guard[images]"
    import cv2
    import numpy as np
except ImportError:  # pragma: no cover - depends on the environment
    cv2 = None
    np = None


def qr_supported() -> bool:
    return cv2 is not None


def image_dimensions(data: bytes) -> tuple[int, int] | None:
    """(width, height) read from a PNG, JPEG or WebP header without decoding. None if unreadable."""
    try:
        if data[:8] == b"\x89PNG\r\n\x1a\n" and data[12:16] == b"IHDR":
            return int.from_bytes(data[16:20], "big"), int.from_bytes(data[20:24], "big")
        if data[:2] == b"\xff\xd8":
            i, n = 2, len(data)
            while i + 9 < n:
                if data[i] != 0xFF:
                    i += 1
                    continue
                marker = data[i + 1]
                if marker == 0xFF:  # fill byte
                    i += 1
                    continue
                if marker in (0xD8, 0x01) or 0xD0 <= marker <= 0xD7:
                    i += 2
                    continue
                if marker in (0xC0, 0xC1, 0xC2, 0xC3, 0xC5, 0xC6, 0xC7, 0xC9, 0xCA, 0xCB, 0xCD, 0xCE, 0xCF):
                    return int.from_bytes(data[i + 7 : i + 9], "big"), int.from_bytes(data[i + 5 : i + 7], "big")
                i += 2 + int.from_bytes(data[i + 2 : i + 4], "big")
            return None
        if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
            kind = data[12:16]
            if kind == b"VP8X":
                return 1 + int.from_bytes(data[24:27], "little"), 1 + int.from_bytes(data[27:30], "little")
            if kind == b"VP8L":
                bits = int.from_bytes(data[21:25], "little")
                return 1 + (bits & 0x3FFF), 1 + ((bits >> 14) & 0x3FFF)
            if kind == b"VP8 ":
                return int.from_bytes(data[26:28], "little") & 0x3FFF, int.from_bytes(data[28:30], "little") & 0x3FFF
    except (IndexError, ValueError):
        pass
    return None


def image_too_large(data: bytes) -> bool:
    """True when the header says the picture has more than MAX_IMAGE_PIXELS pixels."""
    dims = image_dimensions(data)
    return dims is not None and dims[0] * dims[1] > MAX_IMAGE_PIXELS


def decode_qr(image: bytes) -> list[str]:
    """Return the text inside every QR code found. Never raises."""
    if cv2 is None or not image:
        return []
    if image_too_large(image):
        log.warning("image refused: over %d pixels", MAX_IMAGE_PIXELS)
        return []
    try:
        pixels = cv2.imdecode(np.frombuffer(image, dtype=np.uint8), cv2.IMREAD_COLOR)
    except Exception as exc:
        log.warning("image decode failed: %s", type(exc).__name__)
        return []
    return decode_qr_pixels(pixels)


def decode_qr_pixels(pixels) -> list[str]:
    """Same as decode_qr, for an image already in memory as a pixel array."""
    if cv2 is None or pixels is None:
        return []
    try:
        if pixels.ndim == 3 and pixels.shape[2] == 4:
            pixels = cv2.cvtColor(pixels, cv2.COLOR_BGRA2BGR)
        detector = cv2.QRCodeDetector()
        found: list[str] = []
        ok, decoded, _, _ = detector.detectAndDecodeMulti(pixels)
        if ok:
            found.extend(d for d in decoded if d)
        if not found:  # the multi-code finder misses some single codes
            single, _, _ = detector.detectAndDecode(pixels)
            if single:
                found.append(single)
        return list(dict.fromkeys(found))[:MAX_QR_CODES]
    except Exception as exc:  # a strange image must never break a check
        log.warning("qr decode failed: %s", type(exc).__name__)
        return []


def is_upi_payment(payload: str) -> bool:
    return payload.strip().lower().startswith("upi://pay")


def upi_payee(payload: str) -> str:
    """The pa= (payee address) field of a UPI QR code, e.g. 'abc@ybl'."""
    from urllib.parse import parse_qs, urlsplit

    try:
        return parse_qs(urlsplit(payload.strip()).query).get("pa", [""])[0][:60]
    except ValueError:
        return ""


MAX_PDF_PAGES = 3
MAX_PDF_BYTES = 10 * 1024 * 1024


def _pdf_qr_codes_inprocess(pdf: bytes) -> list[str]:
    """QR codes on the first pages of a PDF. Quishing emails often hide them there.

    Uses pypdfium2 (Chrome's PDF engine, Apache/BSD licence), optional. Only the
    first MAX_PDF_PAGES pages are rendered, and nothing in the PDF is run.
    """
    if cv2 is None or not pdf or len(pdf) > MAX_PDF_BYTES:
        return []
    try:
        import pypdfium2 as pdfium
    except ImportError:  # pragma: no cover
        return []
    found: list[str] = []
    try:
        document = pdfium.PdfDocument(pdf)
        try:
            for index in range(min(len(document), MAX_PDF_PAGES)):
                page = document[index]
                width, height = page.get_size()
                scale = min(2.0, (16_000_000 / max(width * height, 1)) ** 0.5)  # pixel cap
                bitmap = page.render(scale=scale)
                found.extend(decode_qr_pixels(np.ascontiguousarray(bitmap.to_numpy())))
        finally:
            document.close()
    except Exception as exc:  # a broken or hostile PDF must never break a check
        log.warning("pdf render failed: %s", type(exc).__name__)
    return list(dict.fromkeys(found))[:MAX_QR_CODES]


def _pdf_text_inprocess(pdf: bytes, max_chars: int = 6000) -> str:
    """Text on the first pages of a PDF. Never raises; '' on any failure."""
    if not pdf or len(pdf) > MAX_PDF_BYTES:
        return ""
    try:
        import pypdfium2 as pdfium

        document = pdfium.PdfDocument(pdf)
        try:
            parts: list[str] = []
            for index in range(min(len(document), MAX_PDF_PAGES)):
                page = document[index]
                try:
                    textpage = page.get_textpage()
                    try:
                        parts.append(textpage.get_text_range())
                    finally:
                        textpage.close()
                finally:
                    page.close()
                if sum(len(p) for p in parts) >= max_chars:
                    break
        finally:
            document.close()
        return "\n".join(part.strip() for part in parts if part.strip())[:max_chars]
    except Exception as exc:  # a broken or hostile PDF must never break a check
        log.warning("pdf text failed: %s", type(exc).__name__)
        return ""


# --------------------------------------------------------------------------
# PDFs are read in a separate, resource-limited process (scamguard.pdf_worker).
# A 2 MB PDF can hold a 2 GB compressed stream, and PDFium would inflate it in
# our own memory (and, run in-process, freeze every other request while it
# does). The worker has a memory ceiling and a CPU limit; if it blows either
# it simply dies, and the check goes on without the PDF's text.
# --------------------------------------------------------------------------
PDF_WORKER_TIMEOUT = 20.0  # seconds, wall clock
_PDF_WORKER_OUTPUT_MAX = 256 * 1024
_CHILD_ENV_KEYS = ("PATH", "PYTHONPATH", "TMPDIR", "LANG", "LC_ALL", "VIRTUAL_ENV", "SYSTEMROOT", "HOME")


def _worker_command(max_chars: int) -> list[str]:
    return [sys.executable, "-m", "scamguard.pdf_worker", str(int(max_chars))]


def _worker_env() -> dict[str, str]:
    """Only what Python needs: the worker never sees API keys or other settings."""
    return {k: v for k, v in os.environ.items() if k in _CHILD_ENV_KEYS}


class PdfReading(NamedTuple):
    text: str = ""
    qr: list[str] = []
    ok: bool = False  # False: the worker died, timed out or gave nonsense, so the PDF was NOT really checked


_PDF_FAILED = PdfReading()


def _parse_worker_output(returncode: int | None, out: bytes) -> PdfReading:
    if returncode != 0 or not out or len(out) > _PDF_WORKER_OUTPUT_MAX:
        log.warning("pdf worker gave no result (exit %s)", returncode)
        return _PDF_FAILED
    try:
        data = json.loads(out)
        text = data.get("text", "")
        qr = [q for q in data.get("qr", []) if isinstance(q, str)]
        return PdfReading(text if isinstance(text, str) else "", qr[:MAX_QR_CODES], True)
    except (ValueError, AttributeError):
        return _PDF_FAILED


def pdf_inspect(pdf: bytes, max_chars: int = 6000) -> PdfReading:
    """Text and QR payloads of a PDF, read in an isolated process. Never raises."""
    if not pdf or len(pdf) > MAX_PDF_BYTES:
        return _PDF_FAILED
    if sys.platform == "win32":  # no resource limits there: fall back to in-process
        return PdfReading(_pdf_text_inprocess(pdf, max_chars), _pdf_qr_codes_inprocess(pdf), True)
    try:
        done = subprocess.run(_worker_command(max_chars), input=pdf, capture_output=True,
                              timeout=PDF_WORKER_TIMEOUT, check=False, env=_worker_env())
    except (OSError, subprocess.SubprocessError) as exc:
        log.warning("pdf worker failed: %s", type(exc).__name__)
        return _PDF_FAILED
    return _parse_worker_output(done.returncode, done.stdout)


async def pdf_inspect_async(pdf: bytes, max_chars: int = 6000) -> PdfReading:
    """Same as pdf_inspect without blocking the event loop."""
    if not pdf or len(pdf) > MAX_PDF_BYTES:
        return _PDF_FAILED
    if sys.platform == "win32":
        return await asyncio.to_thread(pdf_inspect, pdf, max_chars)
    proc = None
    try:
        proc = await asyncio.create_subprocess_exec(
            *_worker_command(max_chars), stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.DEVNULL, env=_worker_env())
        out, _ = await asyncio.wait_for(proc.communicate(pdf), PDF_WORKER_TIMEOUT)
        return _parse_worker_output(proc.returncode, out)
    except (OSError, asyncio.TimeoutError, subprocess.SubprocessError) as exc:
        log.warning("pdf worker failed: %s", type(exc).__name__)
        return _PDF_FAILED
    finally:
        if proc is not None and proc.returncode is None:
            try:
                proc.kill()
                await proc.wait()
            except ProcessLookupError:  # pragma: no cover
                pass


def pdf_qr_codes(pdf: bytes) -> list[str]:
    """QR codes on the first pages of a PDF (isolated; see pdf_inspect)."""
    return pdf_inspect(pdf).qr


def pdf_text(pdf: bytes, max_chars: int = 6000) -> str:
    """Text on the first pages of a PDF (isolated; see pdf_inspect). '' on any failure."""
    return pdf_inspect(pdf, max_chars).text
