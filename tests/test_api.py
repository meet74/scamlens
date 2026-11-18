"""The public JSON API: contract shape, validation, media jobs, auth, limits, CORS."""

from __future__ import annotations

import asyncio
import json
import time

import pytest
from starlette.testclient import TestClient

from scamguard.ai_judge import BudgetedJudge
from scamguard.api.app import ApiSettings, combine_text, create_app
from scamguard.api.jobs import JobStore
from scamguard.api.sniff import sniff
from scamguard.models import AIJudgement, CheckResult, IncomingMessage, Verdict
from scamguard.pipeline import ScamGuardService

SCAM = ("Dear customer your SBI account will be blocked today. Update KYC now at "
        "http://sbi-kyc-update.xyz/login and share the OTP")
FINE = "Hi, see you at lunch tomorrow?"
PNG = b"\x89PNG\r\n\x1a\n" + b"\x00" * 64
JPEG = b"\xff\xd8\xff\xe0" + b"\x00" * 64
PDF = b"%PDF-1.4\n" + b"\x00" * 64
MP4 = b"\x00\x00\x00\x18ftypisom" + b"\x00" * 64
OGG = b"OggS\x00\x02" + b"\x00" * 64
CONTRACT_KEYS = {"status", "verdict", "headline", "reasons", "advice", "report", "scam_type", "checked", "language"}
VERDICTS = {"likely_scam", "suspicious", "no_red_flags"}


class FakeService:
    """Stands in for ScamGuardService: records what it was given, answers quickly."""

    def __init__(self, verdict=Verdict.SUSPICIOUS, delay=0.0, readable=True, boom=False):
        self.messages, self.pdfs = [], []
        self.verdict, self.delay, self.readable, self.boom = verdict, delay, readable, boom

    async def check(self, msg: IncomingMessage, *, pdf=None, allow_ai=True):
        self.messages.append(msg)
        self.pdfs.append(pdf)
        if self.boom:
            raise RuntimeError("secret text from the message")
        if self.delay:
            await asyncio.sleep(self.delay)
        return CheckResult(self.verdict, checked=("wording",), readable=self.readable)


class FakeJudge:
    async def judge(self, text):
        return AIJudgement(True, 0.9, "bank_or_kyc", ("asks for otp",))

    async def judge_image(self, image, caption=""):
        return None


class Clock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


def make(service=None, clock=None, **settings):
    service = service if service is not None else FakeService()
    return create_app(service, ApiSettings(**settings), **({"clock": clock} if clock else {}))


def real_service(**kwargs):
    return ScamGuardService(ai_channels={"api"}, **kwargs)


def wait_done(client, job_id, headers=None, tries=100):
    for _ in range(tries):
        body = client.get(f"/v1/jobs/{job_id}", headers=headers).json()
        if body["status"] != "pending":
            return body
        time.sleep(0.02)
    raise AssertionError("job never finished")


def check_no_safe(body: dict):
    text = json.dumps(body)
    assert body.get("verdict", "no_red_flags") in VERDICTS
    assert '"safe"' not in text
    assert "safe" not in body.get("headline", "").lower()


# ---- text ------------------------------------------------------------------------------------

def test_text_scam_has_exact_contract_shape():
    with TestClient(make(real_service())) as client:
        r = client.post("/v1/check", data={"text": SCAM})
    assert r.status_code == 200
    body = r.json()
    assert set(body) == CONTRACT_KEYS
    assert body["status"] == "done" and body["verdict"] == "likely_scam"
    assert body["headline"] == "Likely a scam."
    assert isinstance(body["reasons"], list) and body["reasons"] and all(isinstance(x, str) for x in body["reasons"])
    assert body["advice"].startswith("Don't click")
    assert "1930" in body["report"]  # default country is India
    assert body["scam_type"] and body["language"] == "en"
    assert body["checked"] == ["wording"]
    check_no_safe(body)


def test_no_red_flags_never_says_safe():
    with TestClient(make(real_service())) as client:
        body = client.post("/v1/check", data={"text": FINE}).json()
    assert body["verdict"] == "no_red_flags"
    assert body["headline"] == "No red flags found."
    assert body["reasons"] == [] and body["report"] == ""
    check_no_safe(body)


def test_json_body_and_country():
    with TestClient(make(real_service())) as client:
        body = client.post("/v1/check", json={"text": SCAM, "country": "GB", "source": "extension-gmail"}).json()
    assert body["verdict"] == "likely_scam"
    assert "1930" not in body["report"]


def test_url_subject_sender_are_combined_into_the_text():
    fake = FakeService()
    with TestClient(make(fake)) as client:
        r = client.post("/v1/check", json={"text": "Pay now", "url": "https://x.example/p", "subject": "Invoice\nBcc: x",
                                           "sender": "PayPal <help@paypa1.com>"})
    assert r.status_code == 200
    sent = fake.messages[0]
    assert sent.channel == "api"
    assert sent.text == "From: PayPal <help@paypa1.com>\nSubject: Invoice Bcc: x\n\nPay now\nhttps://x.example/p"


def test_url_only_is_enough_and_long_text_is_cut_keeping_the_url():
    text = combine_text("a" * 9000, "https://x.example/p", "", "")
    assert len(text) <= 6000 and text.endswith("\nhttps://x.example/p")
    fake = FakeService()
    with TestClient(make(fake)) as client:
        assert client.post("/v1/check", json={"url": "https://x.example/p"}).status_code == 200
    assert fake.messages[0].text == "https://x.example/p"


def test_empty_requests_are_400():
    with TestClient(make()) as client:
        for kwargs in ({"json": {}}, {"json": {"text": "   "}}, {"data": {"text": ""}}, {"json": [1]},
                       {"content": b"not json", "headers": {"content-type": "application/json"}}):
            r = client.post("/v1/check", **kwargs)
            assert r.status_code == 400, kwargs
            assert r.json()["status"] == "error"
        assert client.post("/v1/check").status_code == 400


def test_internal_error_does_not_echo_content():
    with TestClient(make(FakeService(boom=True))) as client:
        r = client.post("/v1/check", json={"text": "hello"})
    assert r.status_code == 500 and "secret" not in r.text


# ---- files -----------------------------------------------------------------------------------

def test_image_goes_into_the_image_field():
    fake = FakeService(Verdict.LIKELY_SCAM)
    with TestClient(make(fake)) as client:
        r = client.post("/v1/check", files={"file": ("shot.png", PNG, "image/png")}, data={"text": "look"})
    assert r.status_code == 200 and r.json()["verdict"] == "likely_scam"
    msg = fake.messages[0]
    assert msg.image == PNG and msg.media_kind == "image" and msg.video is None and msg.text == "look"


def test_pdf_goes_into_document_and_pdf():
    fake = FakeService()
    with TestClient(make(fake)) as client:
        r = client.post("/v1/check", files={"file": ("a.pdf", PDF, "application/pdf")})
    assert r.status_code == 200
    assert fake.messages[0].document == PDF and fake.messages[0].media_kind == "document"
    assert fake.pdfs[0] == PDF


def test_declared_type_is_ignored_wrong_magic_bytes_400():
    with TestClient(make()) as client:
        for name, data, mime in [("a.png", b"MZ\x90\x00 not an image at all", "image/png"),
                                 ("a.pdf", b"<html>hi</html>", "application/pdf"),
                                 ("a.mp4", b"x" * 100, "video/mp4"),
                                 ("a.gif", b"GIF89a" + b"\x00" * 20, "image/gif")]:
            r = client.post("/v1/check", files={"file": (name, data, mime)})
            assert r.status_code == 400, name
        # a real PNG sent as "application/pdf" is judged by its bytes and accepted
        assert client.post("/v1/check", files={"file": ("a.pdf", PNG, "application/pdf")}).status_code == 200


def test_oversize_files_413():
    with TestClient(make()) as client:
        cases = [(PNG + b"\x00" * (5 * 1024 * 1024), "image/png"),
                 (PDF + b"\x00" * (10 * 1024 * 1024), "application/pdf"),
                 (MP4 + b"\x00" * (16 * 1024 * 1024), "video/mp4")]
        for data, mime in cases:
            assert client.post("/v1/check", files={"file": ("f", data, mime)}).status_code == 413


def test_body_over_17mb_is_rejected_early():
    with TestClient(make()) as client:
        r = client.post("/v1/check", files={"file": ("f", b"\x00" * (18 * 1024 * 1024), "video/mp4")})
    assert r.status_code == 413 and r.json()["status"] == "error"
    assert r.headers["x-content-type-options"] == "nosniff"


def test_unreadable_file_is_an_error_not_a_verdict():
    with TestClient(make(FakeService(readable=False))) as client:
        r = client.post("/v1/check", files={"file": ("a.png", PNG, "image/png")})
    assert r.status_code == 400 and r.json()["status"] == "error"


def test_sniff_table():
    assert sniff(JPEG)[0] == "image" and sniff(PDF) == ("document", "application/pdf")
    assert sniff(b"\x00\x00\x00\x18ftyp3gp4" + b"\x00" * 8) == ("video", "video/3gpp")
    assert sniff(b"\x00\x00\x00\x18ftypM4A " + b"\x00" * 8) == ("audio", "audio/mp4")
    assert sniff(b"\x00\x00\x00\x18ftypheic" + b"\x00" * 8) is None
    assert sniff(b"ID3\x04" + b"\x00" * 8) == ("audio", "audio/mpeg")
    assert sniff(b"\xff\xf1\x50\x80" + b"\x00" * 8) == ("audio", "audio/aac")
    assert sniff(b"#!AMR\n" + b"\x00" * 8) == ("audio", "audio/amr")


# ---- video and audio jobs --------------------------------------------------------------------

def test_video_returns_202_then_job_done():
    fake = FakeService(Verdict.LIKELY_SCAM, delay=0.05)
    with TestClient(make(fake)) as client:
        r = client.post("/v1/check", files={"file": ("v.mp4", MP4, "video/mp4")})
        assert r.status_code == 202
        pending = r.json()
        assert pending["status"] == "pending" and pending["poll_after_ms"] > 0 and len(pending["job_id"]) >= 32
        assert client.get(f"/v1/jobs/{pending['job_id']}").json() == {"status": "pending"}
        done = wait_done(client, pending["job_id"])
    assert set(done) == CONTRACT_KEYS and done["verdict"] == "likely_scam"
    check_no_safe(done)
    msg = fake.messages[0]
    assert msg.video == MP4 and msg.media_kind == "video"
    assert "bytes" not in json.dumps(done)


def test_audio_fields_and_job_error_is_generic():
    fake = FakeService()
    with TestClient(make(fake)) as client:
        job = client.post("/v1/check", files={"file": ("a.ogg", OGG, "audio/ogg")}).json()["job_id"]
        wait_done(client, job)
        msg = fake.messages[0]
        assert msg.audio == OGG and msg.audio_mime == "audio/ogg" and msg.media_kind == "audio"
    with TestClient(make(FakeService(boom=True))) as client:
        job = client.post("/v1/check", files={"file": ("a.ogg", OGG, "audio/ogg")}).json()["job_id"]
        done = wait_done(client, job)
    assert done["status"] == "error" and "secret" not in json.dumps(done)


def test_media_concurrency_is_limited():
    running = peak = 0

    class Slow(FakeService):
        async def check(self, msg, *, pdf=None, allow_ai=True):
            nonlocal running, peak
            running += 1
            peak = max(peak, running)
            await asyncio.sleep(0.05)
            running -= 1
            return CheckResult(Verdict.NO_RED_FLAGS, checked=("wording",))

    with TestClient(make(Slow(), media_concurrency=2, media_queue=6, rate_per_min=100)) as client:
        ids = [client.post("/v1/check", files={"file": ("v.mp4", MP4, "video/mp4")}).json()["job_id"] for _ in range(5)]
        for i in ids:
            wait_done(client, i)
    assert peak == 2


def test_media_queue_is_bounded_503():
    with TestClient(make(FakeService(delay=0.5), media_queue=1, rate_per_min=100)) as client:
        assert client.post("/v1/check", files={"file": ("v.mp4", MP4, "video/mp4")}).status_code == 202
        r = client.post("/v1/check", files={"file": ("v.mp4", MP4, "video/mp4")})
    assert r.status_code == 503 and "retry-after" in r.headers


def test_unknown_job_404():
    with TestClient(make()) as client:
        assert client.get("/v1/jobs/nope").status_code == 404


def test_job_expires_ten_minutes_after_finishing():
    clock = Clock()
    app = make(FakeService(), clock=clock)
    with TestClient(app) as client:
        job = client.post("/v1/check", files={"file": ("v.mp4", MP4, "video/mp4")}).json()["job_id"]
        wait_done(client, job)
        clock.now += 599
        assert client.get(f"/v1/jobs/{job}").json()["status"] == "done"
        clock.now += 2
        assert client.get(f"/v1/jobs/{job}").status_code == 404


def test_job_store_is_bounded_and_keeps_only_json():
    clock = Clock()
    store = JobStore(ttl=600, max_jobs=3, max_pending=2, clock=clock)
    a, b = store.create(), store.create()
    assert store.create() is None  # two pending: the queue is full
    store.finish(a, {"status": "done", "verdict": "suspicious"})
    c = store.create()
    assert c is not None and len(store) == 3
    store.finish(b, {"status": "done"})
    store.finish(c, {"status": "done"})
    assert store.create() is not None and len(store) == 3  # oldest finished job made room
    assert store.get(a) is None


# ---- auth ------------------------------------------------------------------------------------

def test_api_key_required_only_when_configured():
    with TestClient(make(FakeService())) as client:
        assert client.post("/v1/check", json={"text": "x"}).status_code == 200
    with TestClient(make(FakeService(), api_keys=("k1", "k2"))) as client:
        assert client.post("/v1/check", json={"text": "x"}).status_code == 401
        assert client.post("/v1/check", json={"text": "x"}, headers={"X-API-Key": "nope"}).status_code == 401
        assert client.post("/v1/check", json={"text": "x"}, headers={"X-API-Key": "k2"}).status_code == 200
        assert client.get("/v1/jobs/abc").status_code == 401
        assert client.get("/v1/jobs/abc", headers={"X-API-Key": "k1"}).status_code == 404
        assert client.get("/v1/health").status_code == 200  # health needs no key


# ---- rate limit ------------------------------------------------------------------------------

def test_rate_limit_429_with_retry_after_and_window_slides():
    clock = Clock()
    with TestClient(make(FakeService(), clock=clock, rate_per_min=3)) as client:
        for _ in range(3):
            assert client.post("/v1/check", json={"text": "x"}).status_code == 200
            clock.now += 1
        r = client.post("/v1/check", json={"text": "x"})
        assert r.status_code == 429
        assert 1 <= int(r.headers["retry-after"]) <= 60
        clock.now += 61
        assert client.post("/v1/check", json={"text": "x"}).status_code == 200


def test_rate_limit_is_per_api_key():
    with TestClient(make(FakeService(), api_keys=("a", "b"), rate_per_min=1)) as client:
        assert client.post("/v1/check", json={"text": "x"}, headers={"X-API-Key": "a"}).status_code == 200
        assert client.post("/v1/check", json={"text": "x"}, headers={"X-API-Key": "a"}).status_code == 429
        assert client.post("/v1/check", json={"text": "x"}, headers={"X-API-Key": "b"}).status_code == 200


def test_wrong_key_guessing_is_rate_limited():
    with TestClient(make(FakeService(), api_keys=("a",), rate_per_min=2)) as client:
        codes = [client.post("/v1/check", json={"text": "x"}, headers={"X-API-Key": "bad"}).status_code for _ in range(4)]
    assert codes == [401, 401, 429, 429]


# ---- CORS, headers, health -------------------------------------------------------------------

def test_cors_allowed_and_disallowed_origin():
    ext = "chrome-extension://abcdefghijklmnop"
    app = make(FakeService(), cors_origins=(ext,))
    with TestClient(app) as client:
        ok = client.post("/v1/check", json={"text": "x"}, headers={"Origin": ext})
        assert ok.headers["access-control-allow-origin"] == ext
        bad = client.post("/v1/check", json={"text": "x"}, headers={"Origin": "https://evil.example"})
        assert "access-control-allow-origin" not in bad.headers
        pre = client.options("/v1/check", headers={"Origin": ext, "Access-Control-Request-Method": "POST",
                                                   "Access-Control-Request-Headers": "x-api-key,content-type"})
        assert pre.status_code == 200 and pre.headers["access-control-allow-origin"] == ext
        pre_bad = client.options("/v1/check", headers={"Origin": "https://evil.example",
                                                       "Access-Control-Request-Method": "POST"})
        assert "access-control-allow-origin" not in pre_bad.headers


def test_cors_default_is_none_and_wildcard_is_ignored():
    for origins in ((), ("*",)):
        with TestClient(make(FakeService(), cors_origins=origins)) as client:
            r = client.post("/v1/check", json={"text": "x"}, headers={"Origin": "https://any.example"})
            assert "access-control-allow-origin" not in r.headers


def test_cors_headers_are_on_errors_too():
    ext = "chrome-extension://abc"
    with TestClient(make(FakeService(), cors_origins=(ext,), api_keys=("k",))) as client:
        r = client.post("/v1/check", json={"text": "x"}, headers={"Origin": ext})
        assert r.status_code == 401 and r.headers["access-control-allow-origin"] == ext
        big = client.post("/v1/check", files={"file": ("f", b"\x00" * (18 * 1024 * 1024), "video/mp4")},
                          headers={"Origin": ext, "X-API-Key": "k"})
        assert big.status_code == 413 and big.headers["access-control-allow-origin"] == ext


def test_health_and_security_headers():
    with TestClient(make()) as client:
        r = client.get("/v1/health")
        assert r.status_code == 200 and r.json()["status"] == "ok" and r.json()["version"]
        assert r.headers["x-content-type-options"] == "nosniff"
        assert r.headers["cache-control"] == "no-store"
        assert "default-src 'none'" in r.headers["content-security-policy"]
        assert client.get("/nothing").headers["x-content-type-options"] == "nosniff"


# ---- AI budget -------------------------------------------------------------------------------

def test_budget_exhausted_still_answers_rules_only():
    service = real_service(ai=BudgetedJudge(FakeJudge(), 1))
    with TestClient(make(service, rate_per_min=100)) as client:
        first = client.post("/v1/check", json={"text": SCAM})
        second = client.post("/v1/check", json={"text": SCAM})
    assert first.status_code == second.status_code == 200
    assert "AI review" in first.json()["checked"]
    assert "AI review" not in second.json()["checked"]
    assert second.json()["verdict"] == "likely_scam"
    assert "couldn't complete every check" in second.json()["advice"]


# ---- privacy ---------------------------------------------------------------------------------

def test_logs_never_contain_content(caplog):
    caplog.set_level("DEBUG")
    secret = "zebra-secret-phrase"
    with TestClient(make(real_service())) as client:
        client.post("/v1/check", json={"text": f"{SCAM} {secret}", "url": "https://private.example/path?token=abc123"})
        client.post("/v1/check", files={"file": ("f.mp4", MP4, "video/mp4")})
    logged = "\n".join(r.getMessage() for r in caplog.records)
    assert logged
    for needle in (secret, "private.example", "token=abc123", "sbi-kyc-update"):
        assert needle not in logged


def test_redundant_reasons_are_shown_once():
    from scamguard.reply import display_codes
    assert display_codes(["family_emergency", "family_impersonation", "urgency"]) == ["family_impersonation", "urgency"]
    assert display_codes(["family_emergency", "urgency"]) == ["family_emergency", "urgency"]
