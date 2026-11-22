"""End to end: the REAL WhatsApp webhook app talking to a local fake of Meta.

What is real: the FastAPI app built by ``create_app_from_env`` (the production
entry point), ``ScamGuardService`` with its rules, QR decoding, PDF reading and
ffmpeg video analysis, the HTTP client that downloads media and sends replies,
signature checking, de-duplication and the per-sender limit. Both servers run
under uvicorn (with lifespan) on ports 8093-8099.

What is faked: Meta (``fake_meta.FakeMeta``) and the speech-to-text model
(Whisper cannot be downloaded here), which returns a scripted transcript.
The AI judge is off, as it is by default on WhatsApp.

Not covered (needs a real Meta account): see the report that came with this file.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import io
import itertools
import json
import logging
import re
import subprocess
import time

import httpx
import pytest
import qrcode

from scamguard.media import Transcript
from scamguard.media.ffmpeg import ffmpeg_available
from scamguard.pipeline import ScamGuardService
from tests.e2e.fake_meta import FakeMeta, ServerThread, free_port, serve_in_thread
from tests.test_v04_core import text_pdf

APP_SECRET = "e2e-app-secret-0123456789abcdef"
VERIFY_TOKEN = "e2e-verify-token"
ACCESS_TOKEN = "EAAG-e2e-access-token"
PHONE_NUMBER_ID = "106540352242922"
DISPLAY_NUMBER = "15550001111"
VOICE_SCRIPT = "Mummy main police station mein hoon, jaldi 50000 bhejo, kisi ko mat batana"

needs_ffmpeg = pytest.mark.skipif(not ffmpeg_available(), reason="ffmpeg not installed")

TEXT_EN = "Your SBI account will be blocked today. Update KYC now at http://sbi-kyc-update.top/login and share the OTP"
TEXT_HINGLISH = "Aapka SBI account aaj block ho jayega. KYC update karo abhi http://sbi-kyc-update.top/login aur OTP bhejo"
TEXT_HI = "आपका SBI खाता आज बंद हो जाएगा। अभी KYC अपडेट करें http://sbi-kyc-update.top/login और OTP शेयर करें"
TEXT_GU = "તમારું SBI ખાતું આજે બંધ થઈ જશે. હમણાં KYC અપડેટ કરો http://sbi-kyc-update.top/login અને OTP શેર કરો"
UPI_URI = "upi://pay?pa=refund.desk@okaxis&pn=Refund%20Desk&am=4999&cu=INR"

DEVANAGARI = re.compile("[ऀ-ॿ]")
GUJARATI = re.compile("[઀-૿]")
LIKELY_SCAM = ("Likely a scam", "संभवतः धोखाधड़ी", "છેતરપિંડી")


# ---- fakes and fixtures --------------------------------------------------------

class ScriptedTranscriber:
    """Stands in for Whisper: returns the scripted transcript and remembers what it was given."""

    def __init__(self):
        self.transcript: Transcript | None = Transcript(VOICE_SCRIPT, "hi")
        self.calls: list[tuple[bytes, str]] = []

    async def transcribe(self, audio: bytes, mime: str):
        self.calls.append((audio, mime))
        return self.transcript


class Env:
    def __init__(self, meta: FakeMeta, meta_server: ServerThread, app_server: ServerThread,
                 transcriber: ScriptedTranscriber):
        self.meta, self.meta_server, self.app_server, self.transcriber = meta, meta_server, app_server, transcriber
        self.url = app_server.url
        self._numbers = itertools.count(1)
        self._ids = itertools.count(1)

    def number(self) -> str:
        """A fresh Indian number per test, so per-sender state never leaks between tests."""
        return f"9198{next(self._numbers) + int(time.time()) % 1000 * 10000:08d}"

    def wamid(self) -> str:
        return f"wamid.HBgMOTE{next(self._ids):05d}{int(time.time() * 1000) % 100000:05d}=="


@pytest.fixture(scope="module")
def env():
    meta = FakeMeta(ACCESS_TOKEN, PHONE_NUMBER_ID)
    meta_server = serve_in_thread(meta)
    transcriber = ScriptedTranscriber()
    service = ScamGuardService(transcriber=transcriber)  # real service, AI off, no network lookups
    patch = pytest.MonkeyPatch()
    for key, value in {
        "FG_ENV_FILE": "/dev/null",
        "WHATSAPP_VERIFY_TOKEN": VERIFY_TOKEN, "WHATSAPP_APP_SECRET": APP_SECRET,
        "WHATSAPP_ACCESS_TOKEN": ACCESS_TOKEN, "WHATSAPP_PHONE_NUMBER_ID": PHONE_NUMBER_ID,
        "WHATSAPP_GRAPH_VERSION": "v21.0", "WHATSAPP_GRAPH_BASE": meta_server.url,
    }.items():
        patch.setenv(key, value)
    from scamguard.channels import whatsapp_app

    patch.setattr(whatsapp_app, "build_service", lambda: service)
    app = whatsapp_app.create_app_from_env()
    app_server = ServerThread(app, free_port()).start()
    yield Env(meta, meta_server, app_server, transcriber)
    app_server.stop()
    meta_server.stop()
    patch.undo()


@pytest.fixture(autouse=True)
def clean(env):
    env.meta.reset()
    env.transcriber.transcript = Transcript(VOICE_SCRIPT, "hi")
    env.transcriber.calls.clear()
    yield
    assert env.meta.rejected == [], f"Meta rejected calls from the app: {env.meta.rejected}"


@pytest.fixture
async def client():
    async with httpx.AsyncClient(timeout=20) as c:
        yield c


# ---- Meta-shaped webhook payloads -------------------------------------------------

def sign(body: bytes, secret: str = APP_SECRET) -> str:
    return "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()


def wrap(env: Env, sender: str, *, messages=None, statuses=None, name="Asha") -> dict:
    value = {
        "messaging_product": "whatsapp",
        "metadata": {"display_phone_number": DISPLAY_NUMBER, "phone_number_id": PHONE_NUMBER_ID},
    }
    if messages is not None:
        value["contacts"] = [{"profile": {"name": name}, "wa_id": sender}]
        value["messages"] = messages
    if statuses is not None:
        value["statuses"] = statuses
    return {"object": "whatsapp_business_account",
            "entry": [{"id": "102290129340398", "changes": [{"value": value, "field": "messages"}]}]}


def message(env: Env, sender: str, kind: str, body: dict, *, mid: str | None = None, **extra) -> dict:
    return {"from": sender, "id": mid or env.wamid(), "timestamp": str(int(time.time())),
            "type": kind, kind: body, **extra}


def text_msg(env, sender, text, **kw):
    return message(env, sender, "text", {"body": text}, **kw)


async def post(env: Env, client: httpx.AsyncClient, payload: dict, *, signature: str | None = None,
               raw: bytes | None = None) -> httpx.Response:
    body = raw if raw is not None else json.dumps(payload).encode()
    headers = {"Content-Type": "application/json", "X-Hub-Signature-256": signature or sign(body)}
    return await client.post(f"{env.url}/webhook", content=body, headers=headers)


async def send(env, client, sender, msg, **kw) -> httpx.Response:
    return await post(env, client, wrap(env, sender, messages=[msg]), **kw)


def qr_png(data: str) -> bytes:
    buffer = io.BytesIO()
    qrcode.make(data).save(buffer, format="PNG")
    return buffer.getvalue()


def ffmpeg(*args: str) -> None:
    subprocess.run(["ffmpeg", "-v", "error", "-y", *args], check=True, capture_output=True)


@pytest.fixture(scope="module")
def clips(tmp_path_factory):
    folder = tmp_path_factory.mktemp("e2e-clips")
    png = folder / "qr.png"
    png.write_bytes(qr_png(UPI_URI))
    mp4, ogg = folder / "qr.mp4", folder / "voice.ogg"
    if ffmpeg_available():
        ffmpeg("-loop", "1", "-framerate", "5", "-i", str(png), "-f", "lavfi", "-i", "sine=frequency=440:duration=4",
               "-t", "4", "-vf", "scale=trunc(iw/2)*2:trunc(ih/2)*2,format=yuv420p",
               "-c:v", "libx264", "-c:a", "aac", "-shortest", str(mp4))
        ffmpeg("-f", "lavfi", "-i", "sine=frequency=300:duration=3", "-c:a", "libopus", str(ogg))
    return {"png": png.read_bytes(), "mp4": mp4.read_bytes() if mp4.exists() else b"",
            "ogg": ogg.read_bytes() if ogg.exists() else b""}


def is_scam_reply(text: str) -> bool:
    return any(marker in text for marker in LIKELY_SCAM)


def media_msg(env, sender, kind, media_id, mime, **fields):
    return message(env, sender, kind, {"id": media_id, "mime_type": mime,
                                       "sha256": "abc123=", **fields})


# ---- 1. webhook verification ----------------------------------------------------------

async def test_01_verification_handshake(env, client):
    ok = await client.get(f"{env.url}/webhook", params={
        "hub.mode": "subscribe", "hub.verify_token": VERIFY_TOKEN, "hub.challenge": "1158201444"})
    assert ok.status_code == 200 and ok.text == "1158201444"
    wrong = await client.get(f"{env.url}/webhook", params={
        "hub.mode": "subscribe", "hub.verify_token": "nope", "hub.challenge": "1158201444"})
    assert wrong.status_code == 403 and "1158201444" not in wrong.text
    missing = await client.get(f"{env.url}/webhook", params={"hub.mode": "subscribe", "hub.challenge": "9"})
    assert missing.status_code == 403
    bad_mode = await client.get(f"{env.url}/webhook", params={
        "hub.mode": "unsubscribe", "hub.verify_token": VERIFY_TOKEN, "hub.challenge": "9"})
    assert bad_mode.status_code == 403


# ---- 2. signature -------------------------------------------------------------------------

async def test_02_bad_signature_rejected_and_nothing_sent(env, client):
    who = env.number()
    payload = wrap(env, who, messages=[text_msg(env, who, TEXT_EN)])
    body = json.dumps(payload).encode()
    attempts = [
        {"signature": sign(body, "some-other-secret")},
        {"signature": "sha256=" + "0" * 64},
        {"signature": "sha1=" + hmac.new(APP_SECRET.encode(), body, hashlib.sha1).hexdigest()},
        {"signature": sign(body + b" ")},  # signed a different body
    ]
    for kw in attempts:
        r = await post(env, client, payload, raw=body, **kw)
        assert r.status_code == 401
    unsigned = await client.post(f"{env.url}/webhook", content=body, headers={"Content-Type": "application/json"})
    assert unsigned.status_code == 401
    await asyncio.sleep(0.5)
    assert env.meta.sent == []
    # A correctly signed body that is not JSON is a 400, not a crash
    junk = b"not json"
    assert (await post(env, client, {}, raw=junk)).status_code == 400
    # and the real one still works afterwards
    assert (await post(env, client, payload, raw=body)).status_code == 200
    assert len(await env.meta.wait_for(who, 1)) == 1


# ---- 3. text scams in four languages -----------------------------------------------------------

@pytest.mark.parametrize("name,text,check", [
    ("english", TEXT_EN, lambda t: "Likely a scam" in t and not DEVANAGARI.search(t) and not GUJARATI.search(t)),
    ("hinglish", TEXT_HINGLISH, lambda t: "Likely a scam" in t and not DEVANAGARI.search(t)),
    ("hindi", TEXT_HI, lambda t: "संभवतः धोखाधड़ी" in t and not GUJARATI.search(t)),
    ("gujarati", TEXT_GU, lambda t: "છેતરપિંડી" in t and not DEVANAGARI.search(t)),
])
async def test_03_text_scam_one_reply_in_right_language(env, client, name, text, check):
    who = env.number()
    r = await send(env, client, who, text_msg(env, who, text))
    assert r.status_code == 200
    sent = await env.meta.wait_for(who, 1, settle=0.5)
    assert len(sent) == 1, [m.body for m in sent]
    reply = sent[0]
    assert reply.kind == "interactive"
    assert check(reply.body), reply.body
    assert [b[0] for b in reply.buttons] == ["fu:what", "fu:paid", "fu:report"]
    assert all(0 < len(title) <= 20 for _, title in reply.buttons)
    if name == "hindi":
        assert all(DEVANAGARI.search(title) for _, title in reply.buttons)
    if name == "gujarati":
        assert all(GUJARATI.search(title) for _, title in reply.buttons)
    assert "1930" in reply.body or "cybercrime" in reply.body or name == "english"


# ---- 4. real image with a UPI QR ---------------------------------------------------------------

async def test_04_image_with_upi_qr(env, client, clips):
    who = env.number()
    mid = env.meta.add_media(clips["png"], "image/png")
    msg = media_msg(env, who, "image", mid, "image/png", caption="Refund of Rs 4999 is ready. Scan to receive money")
    assert (await send(env, client, who, msg)).status_code == 200
    sent = await env.meta.wait_for(who, 1, settle=0.5)
    assert len(sent) == 1, [m.body for m in sent]
    body = sent[0].body
    assert is_scam_reply(body)
    assert re.search(r"QR|scan|receive", body, re.I), body
    assert "money" in body.lower() or "pay" in body.lower()
    assert sent[0].buttons
    kinds = [k for k, _ in env.meta.media_requests]
    assert kinds == ["info", "download"]


async def test_04b_image_without_caption_still_flags_qr(env, client, clips):
    who = env.number()
    mid = env.meta.add_media(clips["png"], "image/png")
    await send(env, client, who, media_msg(env, who, "image", mid, "image/png"))
    sent = await env.meta.wait_for(who, 1, settle=0.5)
    assert len(sent) == 1
    assert re.search(r"QR|UPI|pay", sent[0].body, re.I), sent[0].body


# ---- 5. real video --------------------------------------------------------------------------------

@needs_ffmpeg
async def test_05_video_checking_then_result_in_order(env, client, clips):
    who = env.number()
    env.transcriber.transcript = Transcript("Please scan the code to receive your refund", "en")
    mid = env.meta.add_media(clips["mp4"], "video/mp4", delay=0.3)
    msg = media_msg(env, who, "video", mid, "video/mp4", caption="Refund of Rs 4999. Scan to receive money")
    assert (await send(env, client, who, msg)).status_code == 200
    sent = await env.meta.wait_for(who, 2, settle=0.5)
    assert len(sent) == 2, [m.body for m in sent]
    assert sent[0].kind == "text" and "Checking" in sent[0].body
    assert is_scam_reply(sent[1].body), sent[1].body
    assert sent[0].seq < sent[1].seq
    assert env.transcriber.calls and env.transcriber.calls[0][1] == "audio/wav"


# ---- 6. voice note ----------------------------------------------------------------------------------

@needs_ffmpeg
async def test_06_voice_note_checking_then_scam(env, client, clips):
    who = env.number()
    mid = env.meta.add_media(clips["ogg"], "audio/ogg; codecs=opus")
    msg = media_msg(env, who, "audio", mid, "audio/ogg; codecs=opus", voice=True)
    assert (await send(env, client, who, msg)).status_code == 200
    sent = await env.meta.wait_for(who, 2, settle=0.5)
    assert len(sent) == 2, [m.body for m in sent]
    assert "Checking" in sent[0].body and "voice note" in sent[0].body
    assert is_scam_reply(sent[1].body), sent[1].body
    assert sent[1].buttons
    audio, mime = env.transcriber.calls[0]
    assert audio.startswith(b"OggS") and "ogg" in mime  # the real opus bytes reached the transcriber


@needs_ffmpeg
async def test_06b_voice_note_nothing_heard(env, client, clips):
    who = env.number()
    env.transcriber.transcript = None
    mid = env.meta.add_media(clips["ogg"], "audio/ogg; codecs=opus")
    await send(env, client, who, media_msg(env, who, "audio", mid, "audio/ogg; codecs=opus", voice=True))
    sent = await env.meta.wait_for(who, 2, settle=0.5)
    assert len(sent) == 2 and "Checking" in sent[0].body
    assert not is_scam_reply(sent[1].body) and sent[1].body.strip()


# ---- 7. documents -------------------------------------------------------------------------------------

async def test_07_pdf_with_scam_text(env, client):
    who = env.number()
    pdf = text_pdf("URGENT your SBI account is blocked. Update KYC at http://sbi-kyc-update.top/login and share the OTP")
    mid = env.meta.add_media(pdf, "application/pdf")
    msg = media_msg(env, who, "document", mid, "application/pdf", filename="notice.pdf")
    assert (await send(env, client, who, msg)).status_code == 200
    sent = await env.meta.wait_for(who, 1, settle=0.5)
    assert len(sent) == 1, [m.body for m in sent]
    assert is_scam_reply(sent[0].body), sent[0].body


async def test_07b_non_pdf_document_gets_help_text(env, client):
    who = env.number()
    mid = env.meta.add_media(b"PK\x03\x04 not a pdf", "application/vnd.openxmlformats-officedocument.wordprocessingml.document")
    msg = media_msg(env, who, "document", mid, "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                    filename="offer.docx")
    assert (await send(env, client, who, msg)).status_code == 200
    sent = await env.meta.wait_for(who, 1, settle=0.5)
    assert len(sent) == 1
    assert "text, photos, screenshots, videos, voice notes and PDFs" in sent[0].body or "PDF" in sent[0].body
    assert [k for k, _ in env.meta.media_requests] == []  # never downloaded


# ---- 8. expired media url -----------------------------------------------------------------------------------

async def test_08_expired_once_then_retry_works(env, client, clips):
    who = env.number()
    mid = env.meta.add_media(clips["png"], "image/png", expire_first=1)
    msg = media_msg(env, who, "image", mid, "image/png", caption="Refund Rs 4999, scan to receive money")
    await send(env, client, who, msg)
    sent = await env.meta.wait_for(who, 1, settle=0.5)
    assert len(sent) == 1 and is_scam_reply(sent[0].body), [m.body for m in sent]
    assert env.meta.media[mid].meta_lookups == 2  # asked Meta for a fresh url once


async def test_08b_expired_twice_friendly_failure(env, client, clips):
    who = env.number()
    mid = env.meta.add_media(clips["png"], "image/png", expire_first=2)
    await send(env, client, who, media_msg(env, who, "image", mid, "image/png"))
    sent = await env.meta.wait_for(who, 1, settle=0.5)
    assert len(sent) == 1, [m.body for m in sent]
    assert "couldn't download" in sent[0].body and not sent[0].buttons
    assert env.meta.media[mid].meta_lookups == 2  # no endless retrying


async def test_08c_expired_twice_but_caption_is_still_checked(env, client, clips):
    who = env.number()
    mid = env.meta.add_media(clips["png"], "image/png", expire_first=2)
    msg = media_msg(env, who, "image", mid, "image/png", caption=TEXT_EN)
    await send(env, client, who, msg)
    sent = await env.meta.wait_for(who, 2, settle=0.5)
    assert len(sent) == 2
    assert "couldn't download" in sent[0].body and is_scam_reply(sent[1].body)


# ---- 9. oversize -----------------------------------------------------------------------------------------

async def test_09_declared_oversize_not_downloaded(env, client):
    who = env.number()
    mid = env.meta.add_media(b"x" * 10, "video/mp4")
    msg = media_msg(env, who, "video", mid, "video/mp4", file_size=40 * 1024 * 1024)
    assert (await send(env, client, who, msg)).status_code == 200
    sent = await env.meta.wait_for(who, 1, settle=0.7)
    assert len(sent) == 1, [m.body for m in sent]
    assert "too big" in sent[0].body and "16 MB" in sent[0].body
    assert env.meta.media_requests == []  # neither the metadata nor the bytes were requested


async def test_09b_oversize_only_known_from_graph_metadata(env, client):
    """Real webhooks carry no file_size: Meta's metadata call does. Bytes must still not be fetched."""
    who = env.number()
    mid = env.meta.add_media(b"x" * 10, "image/jpeg", declared_size=9 * 1024 * 1024)
    await send(env, client, who, media_msg(env, who, "image", mid, "image/jpeg"))
    sent = await env.meta.wait_for(who, 1, settle=0.5)
    assert len(sent) == 1 and "too big" in sent[0].body
    assert [k for k, _ in env.meta.media_requests] == ["info"]


# ---- 10. duplicates ------------------------------------------------------------------------------------------

async def test_10_same_message_id_twice_one_reply(env, client):
    who = env.number()
    msg = text_msg(env, who, TEXT_EN, mid="wamid.DUPLICATE-1")
    first = await send(env, client, who, msg)
    second = await send(env, client, who, msg)  # Meta retries when it thinks we were slow
    assert first.status_code == second.status_code == 200
    third_and_fourth = await asyncio.gather(send(env, client, who, msg), send(env, client, who, msg))
    assert all(r.status_code == 200 for r in third_and_fourth)
    sent = await env.meta.wait_for(who, 1, settle=1.0)
    assert len(sent) == 1, [m.body for m in sent]


# ---- 11. burst ----------------------------------------------------------------------------------------------------

async def test_11_burst_of_eleven_gets_one_limit_message(env, client):
    who = env.number()
    texts = [f"{TEXT_EN} ref {i}" for i in range(11)]
    responses = await asyncio.gather(*[send(env, client, who, text_msg(env, who, t)) for t in texts])
    assert all(r.status_code == 200 for r in responses)
    sent = await env.meta.wait_for(who, 11, settle=1.0)
    waits = [m for m in sent if "lot of checks" in m.body]
    verdicts = [m for m in sent if is_scam_reply(m.body)]
    assert len(waits) == 1, [m.body[:40] for m in sent]
    assert len(verdicts) == 10 and len(sent) == 11
    # a 12th message in the blocked window stays silent
    await send(env, client, who, text_msg(env, who, TEXT_EN + " one more"))
    assert len(await env.meta.wait_for(who, 12, timeout=1.0)) == 11


# ---- 12. button taps ---------------------------------------------------------------------------------------------------

def button_msg(env, sender, button_id, title="x"):
    return message(env, sender, "interactive", {"type": "button_reply",
                                                "button_reply": {"id": button_id, "title": title}},
                   context={"from": DISPLAY_NUMBER, "id": "wamid.ORIGINAL"})


async def test_12_button_follow_ups(env, client):
    who = env.number()
    await send(env, client, who, text_msg(env, who, TEXT_EN))
    first = await env.meta.wait_for(who, 1)
    assert first and is_scam_reply(first[0].body)
    await send(env, client, who, button_msg(env, who, "fu:paid", "I clicked or paid"))
    paid = (await env.meta.wait_for(who, 2, settle=0.3))[1].body
    assert re.search(r"bank|1930|freeze|first hour", paid, re.I), paid
    assert not is_scam_reply(paid)
    await send(env, client, who, button_msg(env, who, "fu:what", "What should I do?"))
    what = (await env.meta.wait_for(who, 3, settle=0.3))[2].body
    assert what != paid and re.search(r"bank|OTP|password|call", what, re.I), what
    await send(env, client, who, button_msg(env, who, "fu:report", "How to report"))
    report = (await env.meta.wait_for(who, 4, settle=0.3))[3].body
    assert "1930" in report or "cybercrime" in report, report


async def test_12b_button_taps_do_not_count_towards_the_limit(env, client):
    who = env.number()
    await send(env, client, who, text_msg(env, who, TEXT_EN))
    for _ in range(12):
        await send(env, client, who, button_msg(env, who, "fu:paid"))
    sent = await env.meta.wait_for(who, 13, settle=0.5)
    assert len(sent) == 13 and not any("lot of checks" in m.body for m in sent)


# ---- 13. ignored events ------------------------------------------------------------------------------------------------------

async def test_13_statuses_and_reactions_are_ignored(env, client):
    who = env.number()
    statuses = [{"id": "wamid.HBgMOTE", "status": s, "timestamp": str(int(time.time())), "recipient_id": who,
                 "conversation": {"id": "c1", "origin": {"type": "service"}},
                 "pricing": {"billable": True, "pricing_model": "CBP", "category": "service"}}
                for s in ("sent", "delivered", "read")]
    r = await post(env, client, wrap(env, who, statuses=statuses))
    assert r.status_code == 200
    reaction = message(env, who, "reaction", {"message_id": "wamid.ORIGINAL", "emoji": "\U0001f44d"})
    assert (await send(env, client, who, reaction)).status_code == 200
    sticker = message(env, who, "sticker", {"id": "999", "mime_type": "image/webp", "animated": False})
    assert (await send(env, client, who, sticker)).status_code == 200
    failed = [{"id": "wamid.X", "status": "failed", "timestamp": "1", "recipient_id": who,
               "errors": [{"code": 131047, "title": "Re-engagement message"}]}]
    assert (await post(env, client, wrap(env, who, statuses=failed))).status_code == 200
    assert (await post(env, client, {"object": "whatsapp_business_account", "entry": []})).status_code == 200
    await asyncio.sleep(0.7)
    assert env.meta.sent == [] and env.meta.media_requests == []


# ---- 14. logs -----------------------------------------------------------------------------------------------------------------------

@needs_ffmpeg
async def test_14_logs_hold_no_number_text_or_media_url(env, client, clips, caplog):
    caplog.set_level(logging.DEBUG)
    who = env.number()
    secret_text = "Zq9-private-words-7731 your SBI KYC is blocked, share OTP at http://sbi-kyc-update.top/x"
    ok_media = env.meta.add_media(clips["png"], "image/png")
    gone = env.meta.add_media(clips["png"], "image/png", expire_first=2)
    vid = env.meta.add_media(clips["mp4"], "video/mp4")
    await send(env, client, who, text_msg(env, who, secret_text))
    await send(env, client, who, media_msg(env, who, "image", ok_media, "image/png", caption=secret_text))
    await send(env, client, who, media_msg(env, who, "image", gone, "image/png"))
    await send(env, client, who, media_msg(env, who, "video", vid, "video/mp4", file_size=99 * 1024 * 1024))
    await send(env, client, who, button_msg(env, who, "fu:paid"))
    env.meta.fail_sends = 1  # Meta fails one outgoing send: the error path must not leak either
    await send(env, client, who, text_msg(env, who, secret_text + " again"))
    await env.meta.wait_for(who, 5, settle=1.0)
    logged = "\n".join(
        r.getMessage() + (" " + str(r.exc_info[1]) if r.exc_info else "") + " " + str(r.args)
        for r in caplog.records)
    assert logged, "expected some log output"
    for needle in (who, "Zq9-private", "private-words", "sbi-kyc-update", "lookaside", "hash=", "ext=1700000000",
                   ACCESS_TOKEN, env.meta_server.url, VOICE_SCRIPT, "Refund Desk", "refund.desk"):
        assert needle not in logged, f"log leaks {needle!r}"
    assert who[-4:] in logged or "***" in logged  # masked form is what we expect to see


# ---- 15. speed ------------------------------------------------------------------------------------------------------------------------

@needs_ffmpeg
async def test_15_webhook_answers_fast_while_a_video_is_processed(env, client, clips):
    who, other = env.number(), env.number()
    mid = env.meta.add_media(clips["mp4"], "video/mp4", delay=1.0)  # slow media server
    msg = media_msg(env, who, "video", mid, "video/mp4", caption="Refund Rs 4999 scan to receive money")
    t0 = time.perf_counter()
    r = await send(env, client, who, msg)
    video_ack = time.perf_counter() - t0
    assert r.status_code == 200 and video_ack < 0.5, video_ack
    # while that video is still downloading and being analysed, the app keeps answering quickly
    await asyncio.sleep(1.2)  # now it is inside ffmpeg / frame analysis
    latencies = []
    for _ in range(3):
        t0 = time.perf_counter()
        assert (await send(env, client, other, text_msg(env, other, TEXT_EN))).status_code == 200
        latencies.append(time.perf_counter() - t0)
    assert max(latencies) < 0.5, latencies
    assert len(await env.meta.wait_for(who, 2, settle=0.3)) == 2
    first = await env.meta.wait_for(other, 1)
    assert first


# ---- extras: things real traffic does that the numbered cases above do not -------------------------------------

async def test_x1_benign_text_and_greeting(env, client):
    who = env.number()
    await send(env, client, who, text_msg(env, who, "Hi, are we still meeting at 5 for dinner? Mum"))
    await send(env, client, who, text_msg(env, who, "hi"))
    await send(env, client, who, text_msg(env, who, "\U0001f44d"))
    sent = await env.meta.wait_for(who, 3, settle=0.5)
    assert len(sent) == 3, [m.body for m in sent]
    for m in sent:
        assert not is_scam_reply(m.body)
        assert not re.search(r"\bsafe\b", m.body, re.I) or "not" in m.body.lower() or "never" in m.body.lower()


async def test_x2_one_webhook_with_a_batch_of_mixed_messages(env, client, clips):
    who = env.number()
    mid = env.meta.add_media(clips["png"], "image/png")
    batch = [text_msg(env, who, TEXT_EN),
             media_msg(env, who, "image", mid, "image/png", caption="Scan to receive money, refund Rs 4999"),
             message(env, who, "location", {"latitude": 19.07, "longitude": 72.87}),
             message(env, who, "reaction", {"message_id": "wamid.X", "emoji": "\U0001f44d"})]
    assert (await post(env, client, wrap(env, who, messages=batch))).status_code == 200
    sent = await env.meta.wait_for(who, 3, settle=0.7)
    assert len(sent) == 3, [m.body[:30] for m in sent]  # scam text, QR image, "what I accept" for the location
    assert sum(is_scam_reply(m.body) for m in sent) == 2
    assert any("PDFs" in m.body for m in sent)


async def test_x3_forwarded_flag_and_long_text(env, client):
    who = env.number()
    msg = text_msg(env, who, TEXT_EN * 30, context={"forwarded": True, "frequently_forwarded": True})
    assert len(msg["text"]["body"]) > 1024
    await send(env, client, who, msg)
    sent = await env.meta.wait_for(who, 1, settle=0.5)
    assert len(sent) == 1 and is_scam_reply(sent[0].body)


async def test_x4_unknown_button_id_gets_a_polite_answer(env, client):
    who = env.number()
    await send(env, client, who, button_msg(env, who, "fu:does-not-exist"))
    sent = await env.meta.wait_for(who, 1, settle=0.3)
    assert len(sent) == 1 and sent[0].body.strip()


async def test_x5_unsigned_huge_body_is_refused(env, client):
    r = await client.post(f"{env.url}/webhook", content=b"x" * (8 * 1024 * 1024),
                          headers={"Content-Type": "application/json", "X-Hub-Signature-256": "sha256=" + "0" * 64})
    assert r.status_code == 413  # refused by size before the signature is even checked
    assert (await client.get(f"{env.url}/health")).json() == {"ok": True}


@needs_ffmpeg
async def test_x6_many_videos_at_once_do_not_block_the_webhook(env, client, clips):
    senders = [env.number() for _ in range(5)]
    for who in senders:
        mid = env.meta.add_media(clips["mp4"], "video/mp4", delay=0.2)
        t0 = time.perf_counter()
        r = await send(env, client, who, media_msg(env, who, "video", mid, "video/mp4",
                                                   caption="Refund Rs 4999 scan to receive money"))
        assert r.status_code == 200 and time.perf_counter() - t0 < 0.5
    other = env.number()
    t0 = time.perf_counter()
    await send(env, client, other, text_msg(env, other, TEXT_EN))
    assert await env.meta.wait_for(other, 1, timeout=3)  # answered while videos are still queued
    assert time.perf_counter() - t0 < 3
    for who in senders:
        sent = await env.meta.wait_for(who, 2, timeout=40)
        assert len(sent) == 2 and "Checking" in sent[0].body and is_scam_reply(sent[1].body)


async def test_x7_graph_base_is_configurable_with_real_default():
    from scamguard.channels.whatsapp_app import WhatsAppSettings

    assert WhatsAppSettings("t", "s").graph_base == "https://graph.facebook.com"
