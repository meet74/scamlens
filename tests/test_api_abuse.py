"""Red-team findings for the API and the media/PDF handling: each test is one real bug found by hostile input."""

from __future__ import annotations

import asyncio
import os
import resource
import struct
import subprocess
import sys
import time
import zlib

import pytest
from starlette.testclient import TestClient

from scamguard import images
from scamguard.api.app import combine_text
from scamguard.images import MAX_IMAGE_PIXELS, image_dimensions, image_too_large
from scamguard.media.ffmpeg import _VIDEO_SIZE, ffmpeg_available
from scamguard.models import Verdict
from scamguard.unmask import _is_shortener
from tests.test_api import FakeService, SCAM, make, real_service


def png_header(width: int, height: int) -> bytes:
    """A PNG that claims width x height pixels. Only the header is real; the file is a few dozen bytes."""
    def chunk(kind: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data) & 0xFFFFFFFF)

    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 1, 0, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(b"\x00" * 100)) + chunk(b"IEND", b""))


def jpeg_header(width: int, height: int) -> bytes:
    return (b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00"
            + b"\xff\xc0\x00\x0b\x08" + struct.pack(">HH", height, width) + b"\x01\x01\x11\x00" + b"\xff\xd9")


def flate_bomb_pdf(megabytes: int) -> bytes:
    """A PDF a few hundred KB long whose content stream inflates to `megabytes` of zeros."""
    packer, parts, block = zlib.compressobj(9), [], b"\x00" * (1 << 20)
    for _ in range(megabytes):
        parts.append(packer.compress(block))
    parts.append(packer.flush())
    stream = b"".join(parts)
    return (b"%PDF-1.4\n1 0 obj\n<</Type/Catalog/Pages 2 0 R>>\nendobj\n2 0 obj\n<</Type/Pages/Kids[3 0 R]/Count 1>>\nendobj\n"
            b"3 0 obj\n<</Type/Page/Parent 2 0 R/MediaBox[0 0 100 100]/Contents 4 0 R>>\nendobj\n4 0 obj\n<</Length "
            + str(len(stream)).encode() + b"/Filter/FlateDecode>>\nstream\n" + stream
            + b"\nendstream\nendobj\ntrailer\n<</Root 1 0 R>>\n%%EOF")


# ---- pixel limit ------------------------------------------------------------------------------

def test_image_dimensions_from_headers_without_decoding():
    assert image_dimensions(png_header(1234, 567)) == (1234, 567)
    assert image_dimensions(jpeg_header(4000, 3000)) == (4000, 3000)
    webp_x = b"RIFF\x00\x00\x00\x00WEBPVP8X" + b"\x0a\x00\x00\x00" + b"\x00" * 4 + (999).to_bytes(3, "little") + (499).to_bytes(3, "little")
    assert image_dimensions(webp_x) == (1000, 500)
    bits = (1999) | (999 << 14)
    assert image_dimensions(b"RIFF\x00\x00\x00\x00WEBPVP8L\x00\x00\x00\x00/" + bits.to_bytes(4, "little")) == (2000, 1000)
    lossy = b"RIFF\x00\x00\x00\x00WEBPVP8 \x00\x00\x00\x00" + b"\x00\x00\x00" + b"\x9d\x01\x2a" + struct.pack("<HH", 640, 480)
    assert image_dimensions(lossy) == (640, 480)
    assert image_dimensions(b"") is None and image_dimensions(b"\x89PNG\r\n\x1a\n") is None
    assert image_dimensions(b"\xff\xd8\xff" + b"\x00" * 3) is None


def test_pixel_limit_is_explicit_and_checked_before_decoding(monkeypatch):
    assert MAX_IMAGE_PIXELS == 25_000_000
    assert os.environ["OPENCV_IO_MAX_IMAGE_PIXELS"] == str(MAX_IMAGE_PIXELS)
    assert not image_too_large(png_header(5000, 5000)) and image_too_large(png_header(5001, 5000))
    assert image_too_large(jpeg_header(65500, 65500))
    called = []
    if images.cv2 is not None:
        monkeypatch.setattr(images.cv2, "imdecode", lambda *a, **k: called.append(1))
    assert images.decode_qr(png_header(100_000, 100_000)) == []
    assert not called  # refused from the header alone; the decoder never saw it


def test_api_refuses_a_decompression_bomb_image_with_413():
    bomb = png_header(100_000, 100_000)  # 10 gigapixels in under 100 bytes
    assert len(bomb) < 200
    fake = FakeService()
    with TestClient(make(fake)) as client:
        for payload, mime in ((bomb, "image/png"), (jpeg_header(65500, 65500), "image/jpeg")):
            r = client.post("/v1/check", files={"file": ("x", payload, mime)}, data={"text": "look"})
            assert r.status_code == 413 and r.json()["status"] == "error"
            assert "megapixels" in r.json()["message"]
        ok = client.post("/v1/check", files={"file": ("x", png_header(4000, 3000), "image/png")}, data={"text": "look"})
        assert ok.status_code == 200
    assert len(fake.messages) == 1  # only the normal-sized image reached the checker


# ---- PDF isolation ---------------------------------------------------------------------------

def test_pdf_bomb_cannot_exhaust_memory_and_the_check_goes_on():
    bomb = flate_bomb_pdf(1500)  # ~1.5 GB once inflated, 1.5 MB on the wire
    assert len(bomb) < 3 * 1024 * 1024
    before = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
    started = time.time()
    reading = images.pdf_inspect(bomb)
    assert reading.text == "" and reading.qr == [] and reading.ok is False
    assert time.time() - started < images.PDF_WORKER_TIMEOUT + 5
    worker_peak_mb = max(resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss, before) / 1024  # KB on Linux
    assert worker_peak_mb < 1400


def test_pdf_reading_does_not_block_the_event_loop():
    bomb = flate_bomb_pdf(800)

    async def run():
        gaps, stop = [], False

        async def ticker():
            last = time.perf_counter()
            while not stop:
                await asyncio.sleep(0.02)
                now = time.perf_counter()
                gaps.append(now - last)
                last = now

        task = asyncio.create_task(ticker())
        await asyncio.sleep(0.1)
        result = await images.pdf_inspect_async(bomb)
        stop = True
        await task
        return result, max(gaps)

    result, longest_gap = asyncio.run(run())
    assert result.ok is False and result.text == ""
    assert longest_gap < 0.5  # in-process PDFium froze the loop for seconds


def test_pdf_worker_still_reads_ordinary_pdfs_and_gets_no_secrets(monkeypatch):
    from tests.test_v04_core import text_pdf

    assert "Share the OTP" in images.pdf_text(text_pdf("Share the OTP to unblock your account"))
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-test-secret")
    monkeypatch.setenv("TELEGRAM_BOT_TOKEN", "123:abc")
    env = images._worker_env()
    assert "ANTHROPIC_API_KEY" not in env and "TELEGRAM_BOT_TOKEN" not in env and "PATH" in env


def test_corrupt_pdfs_return_nothing_quickly():
    for junk in (b"%PDF-1.7\n" + os.urandom(3000), b"%PDF-1.4\n" + b"[" * 50000, b"%PDF-1.4\n1 0 obj\n<<"):
        reading = images.pdf_inspect(junk)
        assert reading.text == "" and reading.qr == []


# ---- video resolution ------------------------------------------------------------------------

def test_video_size_is_read_from_ffmpeg_output():
    line = "  Stream #0:0[0x1](und): Video: h264 (High) (avc1 / 0x31637661), yuv420p(progressive), 8192x8192 [SAR 1:1 DAR 1:1], 5 fps"
    m = _VIDEO_SIZE.search(line)
    assert m and (int(m.group(1)), int(m.group(2))) == (8192, 8192)
    assert _VIDEO_SIZE.search("Stream #0:1: Audio: aac, 44100 Hz, mono") is None


@pytest.mark.skipif(not ffmpeg_available(), reason="ffmpeg not installed")
async def test_oversized_video_frames_are_refused_before_decoding(tmp_path):
    from scamguard.media import analyze_video
    from scamguard.media.video import MAX_VIDEO_PIXELS, UNREADABLE

    out = tmp_path / "big.mp4"
    subprocess.run(["ffmpeg", "-v", "error", "-y", "-f", "lavfi", "-i", "color=c=black:s=9000x9000:r=1:d=1",
                    "-c:v", "libx264", "-preset", "ultrafast", "-crf", "51", "-pix_fmt", "yuv420p", str(out)],
                   check=True, capture_output=True, timeout=120)
    assert 9000 * 9000 > MAX_VIDEO_PIXELS
    parts = await analyze_video(out.read_bytes())
    assert parts.status == UNREADABLE and not parts.frames


# ---- API input handling ----------------------------------------------------------------------

def test_long_text_keeps_its_end_so_a_trailing_link_is_still_checked():
    padding = "The weather is nice today and we are meeting for lunch. " * 130
    text = combine_text(padding + "Update KYC now: sbi-kyc-update.top/login", "", "", "")
    assert len(text) <= 6000 and text.endswith("sbi-kyc-update.top/login") and text.startswith("The weather")
    with TestClient(make(real_service())) as client:
        body = client.post("/v1/check", data={"text": padding + " Your SBI account is blocked, update KYC at sbi-kyc-update.top/login"}).json()
    assert body["verdict"] == "likely_scam"


def test_deeply_nested_json_is_400_not_500():
    with TestClient(make()) as client:
        for body in (b'{"text":' + b"[" * 100_000 + b"]" * 100_000 + b"}", b"[" * 150_000 + b"]" * 150_000):
            r = client.post("/v1/check", content=body, headers={"content-type": "application/json"})
            assert r.status_code in (400, 413) and r.json()["status"] == "error"
        r = client.post("/v1/check", content=b'{"text":' + b"[" * 100_000 + b"]" * 100_000 + b"}",
                        headers={"content-type": "application/json"})
        assert r.status_code == 400  # fits under the 256 KB cap, so it must be a clean 400


def test_non_string_source_and_country_do_not_crash():
    with TestClient(make(FakeService())) as client:
        for payload in ({"text": "hi", "source": ["x"], "country": {"a": 1}}, {"text": "hi", "source": {"a": 1}},
                        {"text": "hi", "source": 7, "country": 5}, {"text": "hi", "country": ["IN"]}):
            r = client.post("/v1/check", json=payload)
            assert r.status_code == 200, payload


def test_unknown_path_and_wrong_method_use_the_standard_error_shape():
    with TestClient(make()) as client:
        r = client.get("/nope")
        assert r.status_code == 404 and r.json() == {"status": "error", "message": "Not found."}
        r = client.get("/v1/check")
        assert r.status_code == 405 and r.json()["status"] == "error" and "POST" in r.headers.get("allow", "")
        assert client.get("/docs").status_code == 404 and client.get("/openapi.json").status_code == 404
        assert client.get("/v1/jobs/" + "0" * 32).status_code == 404


def test_oversized_text_field_in_a_form_is_413():
    with TestClient(make()) as client:
        r = client.post("/v1/check", data={"text": "a" * 300_000})
        assert r.status_code == 413 and r.json()["status"] == "error"


def test_control_characters_and_bidi_marks_do_not_break_or_hide_a_scam():
    with TestClient(make(real_service())) as client:
        for text in (SCAM.replace("OTP", "O\x00T\x07P"), "Click ‮" + SCAM + "‬", SCAM.replace("sbi", "s​bi")):
            r = client.post("/v1/check", json={"text": text})
            assert r.status_code == 200 and r.json()["verdict"] == "likely_scam"


def test_no_internal_detail_leaks_when_the_checker_blows_up():
    with TestClient(make(FakeService(boom=True))) as client:
        r = client.post("/v1/check", data={"text": "hello"})
    assert r.status_code == 500
    text = r.text
    assert "secret text" not in text and "Traceback" not in text and ".py" not in text and "RuntimeError" not in text


# ---- link unmasking ----------------------------------------------------------------------------

def test_unmasker_only_connects_to_real_shortener_hosts():
    assert _is_shortener("https://bit.ly/abc") and _is_shortener("https://www.t.co/x")
    for url in ("https://127.0.0.1\\.bit.ly/x", "https://169.254.169.254\\.t.co/latest", "https://localhost\\.is.gd/",
                "https://evil.example\\.bit.ly/", "https://bit.ly.evil.example/x", "https://127.0.0.1/"):
        assert not _is_shortener(url), url


# ---- ReDoS guard -------------------------------------------------------------------------------

@pytest.mark.parametrize("text", ["9" * 6000, "a." * 3000, "5%" * 3000, "　" * 3000, "a@" * 3000, "0" * 6000])
def test_adversarial_6000_char_inputs_are_fast(text):
    from scamguard.rules import run_rules

    started = time.perf_counter()
    run_rules(text)
    assert time.perf_counter() - started < 1.5


async def test_pipeline_says_so_when_a_pdf_could_not_be_read():
    from scamguard.models import IncomingMessage
    from scamguard.pipeline import check_message

    result = await check_message(IncomingMessage("api", "u", "please check", document=flate_bomb_pdf(800)))
    assert result.verdict is Verdict.NO_RED_FLAGS and not result.fully_checked
    assert "couldn't read PDF" in result.media_note
