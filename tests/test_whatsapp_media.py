"""WhatsApp media handling: parsing, download, limits, progress message, rate limit.

No network: the sender, the downloader and the service are fakes, and the one
real download path is driven through httpx.MockTransport.
"""

import asyncio
import hashlib
import hmac
import json
import logging

import httpx
import pytest
from fastapi.testclient import TestClient

from scamguard.channels import whatsapp_media as wm
from scamguard.channels.whatsapp_app import (
    WhatsAppSender,
    WhatsAppSettings,
    create_app,
    parse_events,
    parse_webhook,
)
from scamguard.channels.whatsapp_media import MediaGone, MediaTooLarge, SenderRateLimit
from scamguard.models import Reply

SECRET = "s3cret"
SETTINGS = WhatsAppSettings(verify_token="t", app_secret=SECRET, access_token="tok", phone_number_id="123")
PHONE = "919876543210"  # an Indian number; only "...3210" may ever be logged
CA_PHONE = "14165550199"


class Log:
    """One shared list so tests can see the order of 'Checking...', download and result."""

    def __init__(self):
        self.events = []


class FakeSender:
    def __init__(self, log):
        self.log = log
        self.sent = []

    async def send_reply(self, to, reply):
        self.sent.append((to, reply.text))
        self.log.events.append(("sent", reply.text))


class FakeService:
    def __init__(self, log):
        self.log = log
        self.handled = []

    async def handle(self, msg):
        self.handled.append(msg)
        self.log.events.append(("handle", msg.media_kind))
        return Reply("RESULT")


class FakeDownloader:
    def __init__(self, log, data=b"BYTES", error=None, delay=0.0):
        self.log, self.data, self.error, self.delay = log, data, error, delay
        self.calls = []
        self.running = self.peak = 0

    async def fetch(self, media_id, max_bytes):
        self.calls.append((media_id, max_bytes))
        self.log.events.append(("download", media_id))
        self.running += 1
        self.peak = max(self.peak, self.running)
        try:
            await asyncio.sleep(self.delay)
            if self.error:
                raise self.error
            return self.data
        finally:
            self.running -= 1


def envelope(message):
    return {"entry": [{"changes": [{"value": {"messages": [message]}}]}]}


def msg(kind, body=None, sender=PHONE, mid=None, **extra):
    mid = mid or f"wamid.{kind}.{len(str(body))}.{id(body)}"
    body = {"id": "MEDIA1", **(body or {})} if kind not in ("text",) else body
    return {"from": sender, "id": mid, "type": kind, kind: body, **extra}


def post(client, data):
    raw = json.dumps(data).encode()
    sig = "sha256=" + hmac.new(SECRET.encode(), raw, hashlib.sha256).hexdigest()
    return client.post("/webhook", content=raw, headers={"X-Hub-Signature-256": sig})


@pytest.fixture
def rig():
    log = Log()
    sender, service, downloader = FakeSender(log), FakeService(log), FakeDownloader(log)
    client = TestClient(create_app(service, SETTINGS, sender, downloader))
    return client, sender, service, downloader, log


# ---- 1. parsing -------------------------------------------------------------

@pytest.mark.parametrize("message,kind,field", [
    (msg("image", {"mime_type": "image/jpeg"}), "image", "image"),
    (msg("video", {"mime_type": "video/mp4"}), "video", "video"),
    (msg("audio", {"mime_type": "audio/mpeg"}), "audio", "audio"),
    (msg("document", {"mime_type": "application/pdf", "filename": "a.pdf"}), "document", "document"),
    (msg("document", {"mime_type": "image/png"}), "image", "image"),  # photo sent as a file
])
async def test_each_media_type_maps_to_the_right_field(message, kind, field):
    event = parse_events(envelope(message))[0]
    assert event.action == "check" and event.media_kind == kind
    assert event.incoming.media_kind == kind and event.incoming.media_id == "MEDIA1"
    # Before the download, no bytes anywhere; after it, only the matching field is filled.
    log = Log()
    service, downloader = FakeService(log), FakeDownloader(log, data=b"DATA")
    client = TestClient(create_app(service, SETTINGS, FakeSender(log), downloader))
    assert post(client, envelope(message)).status_code == 200
    got = service.handled[0]
    assert getattr(got, field) == b"DATA" and got.media_id == ""
    others = {"image", "video", "audio", "document"} - {field}
    assert all(getattr(got, other) is None for other in others)


def test_voice_note_flag_and_audio_mime():
    voice = parse_events(envelope(msg("audio", {"mime_type": "audio/ogg; codecs=opus", "voice": True})))[0]
    plain = parse_events(envelope(msg("audio", {"mime_type": "audio/mpeg", "voice": False})))[0]
    assert voice.voice and voice.media_kind == "audio"
    assert voice.incoming.audio_mime == "audio/ogg; codecs=opus"
    assert not plain.voice


@pytest.mark.parametrize("kind,mime", [("image", "image/jpeg"), ("video", "video/mp4"), ("document", "application/pdf")])
def test_caption_is_preserved(kind, mime):
    event = parse_events(envelope(msg(kind, {"mime_type": mime, "caption": "is this real?"})))[0]
    assert event.incoming.text == "is this real?"


def test_forward_flag_and_declared_size_are_read():
    event = parse_events(envelope(msg("video", {"mime_type": "video/mp4", "file_size": 1234},
                                      context={"forwarded": True})))[0]
    assert event.incoming.forwarded and event.declared_size == 1234


def test_parse_webhook_keeps_its_simple_shape():
    triple = parse_webhook(envelope(msg("video", {"mime_type": "video/mp4"})))[0]
    assert triple[0].media_kind == "video" and triple[1] == PHONE
    assert parse_webhook(envelope(msg("sticker", {"mime_type": "image/webp"})))[0][0] is None


# ---- 2. unsupported things --------------------------------------------------

def test_non_pdf_document_gets_help_text_in_english(rig):
    client, sender, service, downloader, _ = rig
    post(client, envelope(msg("document", {"mime_type": "application/vnd.ms-excel"}, sender=CA_PHONE)))
    assert "text, photos, screenshots, videos, voice notes and PDFs" in sender.sent[0][1]
    assert downloader.calls == [] and service.handled == []


def test_non_pdf_document_help_follows_the_caption_language(rig):
    client, sender, *_ = rig
    post(client, envelope(msg("document", {"mime_type": "application/zip", "caption": "यह फाइल देखिए"})))
    assert "वीडियो" in sender.sent[0][1] and "videos" not in sender.sent[0][1]


def test_help_for_indian_number_without_caption_is_bilingual(rig):
    client, sender, *_ = rig
    post(client, envelope(msg("document", {"mime_type": "application/zip"}, sender=PHONE)))
    assert "PDFs" in sender.sent[0][1] and "वीडियो" in sender.sent[0][1]


@pytest.mark.parametrize("message", [
    msg("sticker", {"mime_type": "image/webp"}),
    msg("reaction", {"emoji": "x", "message_id": "w"}),
])
def test_stickers_and_reactions_are_ignored_silently(rig, message):
    client, sender, service, downloader, _ = rig
    assert post(client, envelope(message)).status_code == 200
    assert sender.sent == [] and service.handled == [] and downloader.calls == []


def test_location_gets_short_help(rig):
    client, sender, *_ = rig
    post(client, envelope(msg("location", {"latitude": 1, "longitude": 2}, sender=CA_PHONE)))
    assert "PDFs" in sender.sent[0][1]


def test_interactive_button_reply_still_works(rig):
    client, sender, service, *_ = rig
    post(client, envelope({"from": PHONE, "id": "wamid.b", "type": "interactive",
                           "interactive": {"type": "button_reply", "button_reply": {"id": "fu:paid"}}}))
    assert service.handled[0].button == "fu:paid"


# ---- 3. size limits ---------------------------------------------------------

def test_declared_oversize_is_refused_without_downloading(rig):
    client, sender, service, downloader, _ = rig
    post(client, envelope(msg("video", {"mime_type": "video/mp4", "file_size": 17 * wm.MB}, sender=CA_PHONE)))
    assert downloader.calls == [] and service.handled == []
    assert "too big" in sender.sent[0][1] and "16 MB" in sender.sent[0][1]
    assert len(sender.sent) == 1  # no "Checking..." either


def test_limits_per_kind_are_passed_to_the_downloader(rig):
    client, _, _, downloader, _ = rig
    post(client, envelope(msg("image", {"mime_type": "image/png"}, mid="a")))
    post(client, envelope(msg("document", {"mime_type": "application/pdf"}, mid="b")))
    assert [limit for _, limit in downloader.calls] == [5 * wm.MB, 10 * wm.MB]


def test_pdf_over_10mb_declared_is_refused(rig):
    client, sender, _, downloader, _ = rig
    post(client, envelope(msg("document", {"mime_type": "application/pdf", "file_size": 11 * wm.MB}, sender=CA_PHONE)))
    assert downloader.calls == [] and "10 MB" in sender.sent[0][1]


def test_actual_oversize_is_refused_even_when_not_declared():
    log = Log()
    sender, service = FakeSender(log), FakeService(log)
    downloader = FakeDownloader(log, error=MediaTooLarge("x"))
    client = TestClient(create_app(service, SETTINGS, sender, downloader))
    post(client, envelope(msg("image", {"mime_type": "image/png"}, sender=CA_PHONE)))
    assert "too big" in sender.sent[0][1] and service.handled == []


def graph_transport(media_gets, body=b"x" * 100, file_size=100):
    """Graph answers the id query; `media_gets` scripts the CDN statuses in order."""
    state = {"cdn": 0, "id_queries": 0}

    def handler(request):
        if request.url.host == "graph.facebook.com":
            state["id_queries"] += 1
            return httpx.Response(200, json={"url": "https://cdn.example/f", "file_size": file_size})
        assert request.headers["Authorization"] == "Bearer tok"
        status = media_gets[min(state["cdn"], len(media_gets) - 1)]
        state["cdn"] += 1
        return httpx.Response(status, content=body if status == 200 else b"")
    return httpx.MockTransport(handler), state


def real_sender(transport):
    return WhatsAppSender(SETTINGS, client=httpx.AsyncClient(transport=transport))


async def test_real_download_counts_actual_bytes_when_size_not_declared():
    transport, _ = graph_transport([200], body=b"x" * 2000, file_size=0)
    with pytest.raises(MediaTooLarge):
        await real_sender(transport).fetch_media("M", 1000)


async def test_download_404_then_retry_succeeds():
    transport, state = graph_transport([404, 200])
    assert await real_sender(transport).fetch_media("M", 1000) == b"x" * 100
    assert state["id_queries"] == 2  # the id was queried again for a fresh URL


async def test_download_expired_twice_raises_gone():
    transport, state = graph_transport([404, 404, 200])
    with pytest.raises(MediaGone):
        await real_sender(transport).fetch_media("M", 1000)
    assert state["id_queries"] == 2  # exactly one retry


class _Wrap:
    def __init__(self, real):
        self.real = real

    async def fetch(self, media_id, max_bytes):
        return await self.real.fetch_media(media_id, max_bytes)


def test_expired_twice_gives_a_friendly_failure_message():
    log = Log()
    transport, _ = graph_transport([404])
    sender, service = FakeSender(log), FakeService(log)
    client = TestClient(create_app(service, SETTINGS, sender, _Wrap(real_sender(transport))))
    post(client, envelope(msg("image", {"mime_type": "image/png"}, sender=CA_PHONE)))
    assert "couldn't download" in sender.sent[0][1] and service.handled == []


def test_failed_download_with_caption_still_checks_the_caption():
    log = Log()
    sender, service = FakeSender(log), FakeService(log)
    downloader = FakeDownloader(log, error=wm.MediaUnavailable("x"))
    client = TestClient(create_app(service, SETTINGS, sender, downloader))
    post(client, envelope(msg("image", {"mime_type": "image/png", "caption": "send OTP now"}, sender=CA_PHONE)))
    assert "couldn't download" in sender.sent[0][1] and sender.sent[1][1] == "RESULT"
    assert service.handled[0].text == "send OTP now" and service.handled[0].image is None


# ---- 4. the "Checking..." message ------------------------------------------

@pytest.mark.parametrize("kind,mime,word", [("video", "video/mp4", "video"), ("audio", "audio/ogg", "voice note")])
def test_checking_message_comes_before_the_result_for_slow_media(rig, kind, mime, word):
    client, sender, _, _, log = rig
    post(client, envelope(msg(kind, {"mime_type": mime}, sender=CA_PHONE)))
    assert sender.sent[0][1].startswith("Checking your") and word in sender.sent[0][1]
    assert sender.sent[1][1] == "RESULT"
    order = [e[0] for e in log.events]
    assert order == ["sent", "download", "handle", "sent"]  # Checking, download, check, result


def test_no_checking_message_for_text_image_or_pdf(rig):
    client, sender, *_ = rig
    post(client, envelope(msg("text", {"body": "hello there"}, sender=CA_PHONE, mid="t1")))
    post(client, envelope(msg("image", {"mime_type": "image/png"}, sender=CA_PHONE, mid="t2")))
    post(client, envelope(msg("document", {"mime_type": "application/pdf"}, sender=CA_PHONE, mid="t3")))
    assert [t for _, t in sender.sent] == ["RESULT"] * 3


@pytest.mark.parametrize("caption,number,expected", [
    ("", CA_PHONE, "Checking your video"),
    ("यह वीडियो देखो", CA_PHONE, "आपका वीडियो जांच रहा हूं"),
    ("આ વીડિયો જુઓ", CA_PHONE, "તમારો વીડિયો તપાસી રહ્યો છું"),
    ("", PHONE, "आपका वीडियो जांच रहा हूं"),  # Indian number, no caption: English and Hindi together
    ("is this real", PHONE, "Checking your video"),
])
def test_checking_message_language(rig, caption, number, expected):
    client, sender, *_ = rig
    post(client, envelope(msg("video", {"mime_type": "video/mp4", "caption": caption}, sender=number)))
    assert expected in sender.sent[0][1]


def test_indian_number_without_caption_also_gets_english(rig):
    client, sender, *_ = rig
    post(client, envelope(msg("video", {"mime_type": "video/mp4"}, sender=PHONE)))
    assert "Checking your video" in sender.sent[0][1]


def test_a_failing_checking_message_does_not_stop_the_check():
    log = Log()

    class FlakySender(FakeSender):
        async def send_reply(self, to, reply):
            if reply.text.startswith("Checking"):
                raise RuntimeError("boom")
            await super().send_reply(to, reply)
    sender, service = FlakySender(log), FakeService(log)
    client = TestClient(create_app(service, SETTINGS, sender, FakeDownloader(log)))
    post(client, envelope(msg("video", {"mime_type": "video/mp4"}, sender=CA_PHONE)))
    assert sender.sent[-1][1] == "RESULT"


# ---- 5. rate limit and concurrency ------------------------------------------

def test_per_sender_rate_limit_then_one_friendly_notice():
    log = Log()
    sender, service = FakeSender(log), FakeService(log)
    client = TestClient(create_app(service, SETTINGS, sender, FakeDownloader(log)))
    for i in range(10):
        post(client, envelope(msg("text", {"body": f"check {i}"}, sender=CA_PHONE, mid=f"m{i}")))
    assert len(service.handled) == 10
    post(client, envelope(msg("text", {"body": "one more"}, sender=CA_PHONE, mid="m10")))
    post(client, envelope(msg("text", {"body": "and more"}, sender=CA_PHONE, mid="m11")))
    assert len(service.handled) == 10
    waits = [t for _, t in sender.sent if "wait about 10 minutes" in t]
    assert len(waits) == 1  # told once, then quiet
    # Someone else is not affected.
    post(client, envelope(msg("text", {"body": "me too"}, sender="447700900123", mid="other")))
    assert len(service.handled) == 11


def test_rate_limit_window_expires_and_buttons_do_not_count():
    now = [0.0]
    limiter = SenderRateLimit(limit=2, window=600, clock=lambda: now[0])
    assert [limiter.hit("a") for _ in range(4)] == ["ok", "ok", "notice", "silent"]
    now[0] = 601
    assert limiter.hit("a") == "ok"

    log = Log()
    sender, service = FakeSender(log), FakeService(log)
    client = TestClient(create_app(service, SETTINGS, sender, FakeDownloader(log),
                                   rate_limit=SenderRateLimit(limit=1, window=600)))
    post(client, envelope(msg("text", {"body": "first"}, mid="x1")))
    for i in range(3):
        post(client, envelope({"from": PHONE, "id": f"btn{i}", "type": "interactive",
                               "interactive": {"button_reply": {"id": "fu:what"}}}))
    assert len(service.handled) == 4


async def test_media_concurrency_is_limited():
    log = Log()
    sender, service = FakeSender(log), FakeService(log)
    downloader = FakeDownloader(log, delay=0.05)
    app = create_app(service, SETTINGS, sender, downloader, media_concurrency=1)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t") as http:
        async def send(i):
            raw = json.dumps(envelope(msg("image", {"mime_type": "image/png"}, sender=f"1555000{i:04d}", mid=f"c{i}"))).encode()
            sig = "sha256=" + hmac.new(SECRET.encode(), raw, hashlib.sha256).hexdigest()
            return await http.post("/webhook", content=raw, headers={"X-Hub-Signature-256": sig})
        results = await asyncio.gather(*(send(i) for i in range(4)))
    assert all(r.status_code == 200 for r in results)
    assert len(service.handled) == 4 and downloader.peak == 1


def test_concurrency_env_default_and_override(monkeypatch):
    monkeypatch.setenv("FG_WA_MEDIA_CONCURRENCY", "not-a-number")
    create_app(FakeService(Log()), SETTINGS, FakeSender(Log()), FakeDownloader(Log()))  # falls back, no crash
    monkeypatch.setenv("FG_WA_MEDIA_CONCURRENCY", "3")
    create_app(FakeService(Log()), SETTINGS, FakeSender(Log()), FakeDownloader(Log()))


def test_duplicate_media_delivery_is_answered_once(rig):
    client, sender, service, downloader, _ = rig
    message = msg("image", {"mime_type": "image/png"}, mid="dup")
    post(client, envelope(message))
    post(client, envelope(message))
    assert len(service.handled) == 1 and len(downloader.calls) == 1


# ---- 6. logging hygiene -----------------------------------------------------

def test_logs_never_contain_full_numbers_urls_or_content(caplog):
    caplog.set_level(logging.DEBUG)
    log = Log()

    class BrokenService(FakeService):
        async def handle(self, msg):
            raise RuntimeError(f"failed for {msg.user_id} {msg.text}")
    sender = FakeSender(log)
    secret_text = "my secret OTP is 482913"
    for service, downloader in [
        (FakeService(log), FakeDownloader(log, error=wm.MediaUnavailable("https://cdn.example/secret-url"))),
        (BrokenService(log), FakeDownloader(log)),
    ]:
        client = TestClient(create_app(service, SETTINGS, sender, downloader))
        post(client, envelope(msg("image", {"mime_type": "image/png", "caption": secret_text},
                                  sender=PHONE, mid=f"log{id(service)}")))
    text = caplog.text
    assert "whatsapp" in text  # something was logged...
    assert PHONE not in text and "98765" not in text and "919876543210" not in text
    assert "3210" in text  # ...with only the last four digits
    assert "secret-url" not in text and "482913" not in text and "cdn.example" not in text


def test_mask_number():
    assert wm.mask_number("919876543210") == "***3210"
    assert wm.mask_number("") == "***"
