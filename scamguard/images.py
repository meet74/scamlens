"""QR codes in images, decoded locally with OpenCV.

Why QR codes matter: a common Indian scam is "scan this QR code to RECEIVE
your refund / prize / payment". Scanning a UPI QR code can only SEND money.
We decode the code on our own server (no AI, no third party) and check what
it contains: a web link goes through the link checks, and a UPI payment
request is flagged.

OpenCV is optional. Without it, QR decoding is skipped and nothing breaks.
"""

from __future__ import annotations

import logging
import os

log = logging.getLogger(__name__)

MAX_QR_CODES = 4

# Refuse to decode huge images (a small file can expand to gigabytes of pixels).
# Must be set before OpenCV is imported.
os.environ.setdefault("OPENCV_IO_MAX_IMAGE_PIXELS", str(40_000_000))

try:  # optional dependency: pip install "family-scam-guard[images]"
    import cv2
    import numpy as np
except ImportError:  # pragma: no cover - depends on the environment
    cv2 = None
    np = None


def qr_supported() -> bool:
    return cv2 is not None


def decode_qr(image: bytes) -> list[str]:
    """Return the text inside every QR code found. Never raises."""
    if cv2 is None or not image:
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


def pdf_qr_codes(pdf: bytes) -> list[str]:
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


def pdf_text(pdf: bytes, max_chars: int = 6000) -> str:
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
