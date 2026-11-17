"""The web app: security helpers, pages, uploads, limits, privacy."""

import hashlib

import pytest
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import PlainTextResponse
from starlette.routing import Route
from starlette.testclient import TestClient

from scamguard.web.security import (
    SECURITY_HEADERS, BodyLimit, SecurityHeaders, client_key, same_origin, sniff_upload,
)


def make_request(headers=None, client=("203.0.113.9", 5000), scheme="http", host="example.org"):
    raw = [(k.lower().encode(), v.encode()) for k, v in {"host": host, **(headers or {})}.items()]
    return Request({"type": "http", "method": "POST", "path": "/check", "headers": raw, "scheme": scheme,
                    "client": client, "server": ("example.org", 80), "query_string": b""})


# ---- step 11: security helpers -------------------------------------------------------------

def test_body_limit_rejects_declared_and_streamed_oversize():
    async def echo(request):
        body = await request.body()
        return PlainTextResponse(str(len(body)))

    app = SecurityHeaders(BodyLimit(Starlette(routes=[Route("/", echo, methods=["POST"])]), 1000))
    client = TestClient(app)
    assert client.post("/", content=b"x" * 900).text == "900"
    declared = client.post("/", content=b"x" * 5000)
    assert declared.status_code == 413 and declared.headers["x-content-type-options"] == "nosniff"

    def chunks():  # no Content-Length: the size is only discovered while streaming
        for _ in range(10):
            yield b"y" * 400

    streamed = client.post("/", content=chunks())
    assert streamed.status_code == 413
    assert client.post("/", content=b"x" * 10).status_code == 200  # still healthy afterwards


def test_client_key_ignores_spoofed_xff_without_trusted_proxy():
    salt = b"s" * 16
    plain = client_key(make_request(), 0, salt)
    spoofed = client_key(make_request({"X-Forwarded-For": "1.2.3.4"}), 0, salt)
    assert plain == spoofed and len(plain) == 16
    assert plain == hashlib.sha256(salt + b"203.0.113.9").hexdigest()[:16]
    assert "203.0.113.9" not in plain
    assert client_key(make_request(), 0, b"t" * 16) != plain  # salted per process


def test_client_key_uses_rightmost_trusted_hop():
    salt = b"s" * 16
    one = client_key(make_request({"X-Forwarded-For": "6.6.6.6, 198.51.100.7"}), 1, salt)
    assert one == hashlib.sha256(salt + b"198.51.100.7").hexdigest()[:16]  # not the spoofable leftmost
    two = client_key(make_request({"X-Forwarded-For": "6.6.6.6, 198.51.100.7, 10.0.0.1"}), 2, salt)
    assert two == one
    # header shorter than the number of hops: fall back to the socket address
    assert client_key(make_request({"X-Forwarded-For": "1.1.1.1"}), 3, salt) == client_key(make_request(), 0, salt)
    assert client_key(make_request(client=None), 0, salt)


def test_same_origin_matrix():
    ok = lambda headers, **kw: same_origin(make_request(headers), **kw)  # noqa: E731
    assert ok({"Sec-Fetch-Site": "same-origin"}) and ok({"Sec-Fetch-Site": "none"})
    assert not ok({"Sec-Fetch-Site": "cross-site"}) and not ok({"Sec-Fetch-Site": "same-site"})
    assert not ok({"Sec-Fetch-Site": "cross-site", "Origin": "http://example.org"})  # Fetch-Metadata wins
    assert ok({"Origin": "http://example.org"}) and not ok({"Origin": "http://evil.example"})
    assert not ok({"Origin": "null"})
    assert ok({"Origin": "https://guard.example.org"}, allowed_origin="https://guard.example.org")
    assert not ok({"Origin": "http://example.org"}, allowed_origin="https://guard.example.org")
    assert ok({})  # curl and other non-browser clients


def test_sniff_upload_by_magic_bytes():
    assert sniff_upload(b"\x89PNG\r\n\x1a\n....") == "image" and sniff_upload(b"\xff\xd8\xff\xe0x") == "image"
    assert sniff_upload(b"GIF89a....") == "image" and sniff_upload(b"RIFF\x00\x00\x00\x00WEBPxx") == "image"
    assert sniff_upload(b"%PDF-1.7 ...") == "pdf"
    assert sniff_upload(b"MZ\x90\x00 an exe named .png") is None
    assert sniff_upload(b'<svg xmlns="http://www.w3.org/2000/svg"></svg>') is None
    assert sniff_upload(b"") is None


# ---- step 12: the app ------------------------------------------------------------------------

import html as htmllib
import logging

import httpx

from scamguard.ai_judge import BudgetedJudge
from scamguard.countries import COUNTRIES
from scamguard.models import AIJudgement, IncomingMessage
from scamguard.pipeline import ScamGuardService, check_message
from scamguard.reply import _ACTION, compose_reply
from scamguard.unmask import LinkUnmasker
from scamguard.web.app import MAX_BODY, WebSettings, create_app
from tests.test_inbox import qr_pdf
from tests.test_v02 import PLAIN_PNG, FakeAI, qr_png

BANK = "This is your bank. Share the OTP now"


def web(service=None, settings=None):
    return TestClient(create_app(service or ScamGuardService(), settings or WebSettings()))


def text_of(response):
    return htmllib.unescape(response.text)


def test_index_renders_form_and_security_headers():
    client = web()
    response = client.get("/")
    assert response.status_code == 200
    for name, value in SECURITY_HEADERS.items():
        assert response.headers[name] == value, name
    assert response.headers["cache-control"] == "no-store"
    assert "strict-transport-security" not in response.headers
    body = response.text
    assert "<script" not in body.lower() and "style=" not in body.lower() and "onclick" not in body.lower()
    assert 'action="/check"' in body and 'enctype="multipart/form-data"' in body
    assert 'name="text"' in body and 'name="file"' in body and 'name="country"' in body
    assert body.count("<main") == 1 and '<html lang="en">' in body and 'rel="manifest"' in body
    assert "never says" in body and "AI review is off" in body
    assert client.head("/").status_code == 200
    assert web(settings=WebSettings(hsts=True)).get("/").headers["strict-transport-security"] == "max-age=31536000"


def test_static_and_health_and_other_pages_have_headers():
    client = web()
    css = client.get("/static/style.css")
    assert css.status_code == 200 and "content-security-policy" in css.headers
    assert css.headers["cache-control"] != "no-store" and "<script" not in css.text
    assert client.get("/health").json() == {"ok": True}
    for path in ("/privacy", "/health", "/nope"):
        response = client.get(path)
        assert all(name in response.headers for name in SECURITY_HEADERS), path
        assert response.headers["cache-control"] == "no-store"
    assert "Nothing you send is saved" in client.get("/privacy").text


async def test_text_check_shows_same_wording_as_bot():
    result = await check_message(IncomingMessage("telegram", "u", BANK))
    reply = compose_reply(result, "")
    page = text_of(web().post("/check", data={"text": BANK}))
    assert reply.split("\n")[0] in page
    assert _ACTION[result.verdict]["en"] in page
    assert 'class="verdict likely_scam"' in page


def test_result_includes_all_three_advice_sections_and_country_line():
    response = web().post("/check", data={"text": BANK, "country": "GB"})
    page = text_of(response)
    assert page.count("<details") == 3 and page.count("<summary>") == 3
    for title in ("What should I do?", "I clicked or paid", "How to report"):
        assert f"<summary>{title}</summary>" in page
    assert "0300 123 2040" in page and "/country" not in page
    assert "<details open>" in page and page.index("<details open>") > page.index("What should I do?")
    assert page.index("<details open>") < page.index("How to report")
    assert 'lang="en"' in page


async def test_no_red_flags_never_says_safe():
    page = text_of(web().post("/check", data={"text": "Lunch on Friday? I'll bring the cake."}))
    assert "No red flags found" in page and "<details" not in page
    import re
    assert not re.search(r"\bsafe\b", page.lower())


def test_submitted_html_is_escaped():
    attack = '<script>alert(1)</script> share OTP <img src=x onerror=alert(2)>'
    response = web().post("/check", data={"text": attack})
    assert "<script" not in response.text.lower() and "<img" not in response.text.lower()
    assert response.status_code == 200


def test_qr_image_upload_is_checked():
    files = {"file": ("shot.png", qr_png("https://sbi-kyc-update.top/login"), "image/png")}
    page = text_of(web().post("/check", files=files))
    assert "Likely a scam" in page and "QR code opens: sbi-kyc-update[.]top" in page
    assert "https://sbi" not in page


def test_pdf_upload_qr_is_checked():
    files = {"file": ("doc.pdf", qr_pdf("https://sbi-kyc-update.top/login"), "application/pdf")}
    page = text_of(web().post("/check", files=files))
    assert "Likely a scam" in page and "PDF" in page


def test_plain_image_with_no_ai_asks_for_text():
    response = web().post("/check", files={"file": ("a.png", PLAIN_PNG, "image/png")})
    assert response.status_code == 200 and "copy the message text" in text_of(response)


def test_wrong_file_type_is_415():
    client = web()
    for name, data in (("evil.png", b"MZ\x90\x00 pretending"), ("logo.svg", b"<svg xmlns='http://www.w3.org/2000/svg'/>"),
                       ("x.pdf", b"PK\x03\x04zip")):
        response = client.post("/check", files={"file": (name, data, "image/png")})
        assert response.status_code == 415, name
        assert name not in response.text


def test_oversize_upload_is_413():
    client = web()
    big_image = b"\x89PNG\r\n\x1a\n" + b"\0" * (5 * 1024 * 1024 + 10)
    assert client.post("/check", files={"file": ("a.png", big_image, "image/png")}).status_code == 413
    big_pdf = b"%PDF-1.4\n" + b"\0" * (10 * 1024 * 1024 + 10)  # also over the body cap
    assert client.post("/check", files={"file": ("a.pdf", big_pdf, "application/pdf")}).status_code == 413
    just_over_pdf_limit = b"%PDF-1.4\n" + b"\0" * (10 * 1024 * 1024 - 5 + 200_000)  # inside the body cap, over the PDF cap
    assert len(just_over_pdf_limit) < MAX_BODY
    assert client.post("/check", files={"file": ("a.pdf", just_over_pdf_limit, "application/pdf")}).status_code == 413


def test_too_many_files_or_fields_is_400():
    client = web()
    two_files = [("file", ("a.png", PLAIN_PNG, "image/png")), ("file", ("b.png", PLAIN_PNG, "image/png"))]
    assert client.post("/check", files=two_files).status_code == 400
    many = {f"f{i}": "x" for i in range(12)}
    assert client.post("/check", data=many, files={"file": ("a.png", PLAIN_PNG, "image/png")}).status_code == 400
    assert client.post("/check", data={"text": "x" * (70 * 1024)}, files={"file": ("a.png", PLAIN_PNG, "image/png")}).status_code == 400


def test_per_ip_rate_limit_429():
    client = web(settings=WebSettings(checks_per_hour=2))
    assert [client.post("/check", data={"text": "hello"}).status_code for _ in range(2)] == [200, 200]
    limited = client.post("/check", data={"text": "hello"})
    assert limited.status_code == 429 and limited.headers["retry-after"] == "3600"
    assert "content-security-policy" in limited.headers


def test_cross_site_post_is_403():
    client = web()
    assert client.post("/check", data={"text": "x"}, headers={"Sec-Fetch-Site": "cross-site"}).status_code == 403
    assert client.post("/check", data={"text": "x"}, headers={"Origin": "https://evil.example"}).status_code == 403
    assert client.post("/share", data={"text": "x"}, headers={"Sec-Fetch-Site": "same-site"}).status_code == 403
    assert client.post("/check", data={"text": "x"}, headers={"Sec-Fetch-Site": "same-origin"}).status_code == 200
    assert client.post("/check", data={"text": "x"}, headers={"Origin": "http://testserver"}).status_code == 200


def test_ai_off_for_web_by_default():
    ai = FakeAI(AIJudgement(True, 0.9, "other"))
    client = web(ScamGuardService(ai=ai))  # default AI channels: telegram only
    page = client.post("/check", data={"text": "hello there"}).text
    assert ai.text_calls == [] and "AI review is off" in client.get("/").text and "AI review" not in page


def test_ai_per_ip_cap_falls_back_to_rules():
    ai = FakeAI(AIJudgement(False, 0.2, "none"))
    client = web(ScamGuardService(ai=ai, ai_channels={"web"}), WebSettings(ai_per_ip_per_day=1))
    assert "AI review is on" in client.get("/").text
    first = text_of(client.post("/check", data={"text": "Lunch on Friday?"}))
    second = text_of(client.post("/check", data={"text": "Lunch on Saturday?"}))
    assert len(ai.text_calls) == 1
    assert "AI review" in first and "AI review" not in second and "No red flags found" in second


def test_global_ai_cap_shows_partial_note():
    ai = FakeAI(AIJudgement(False, 0.2, "none"))
    service = ScamGuardService(ai=BudgetedJudge(ai, 0), ai_channels={"web"})
    page = text_of(web(service).post("/check", data={"text": "Lunch on Friday?"}))
    assert "couldn't complete every check" in page and ai.text_calls == []


def test_web_logs_no_content_or_ip(caplog):
    caplog.set_level(logging.DEBUG)
    client = web()
    client.post("/check", data={"text": "ZEBRA-SENTINEL-9731 share the OTP now", "country": "GB"},
                files={"file": ("secret-holiday-photo.png", PLAIN_PNG, "image/png")})
    client.post("/check", files={"file": ("secret-holiday-photo.png", b"MZ", "image/png")})
    logged = " ".join(r.getMessage() for r in caplog.records)
    assert "channel=web" in logged and "verdict=" in logged
    for secret in ("ZEBRA", "secret-holiday", "testclient", "127.0.0.1", "share the OTP"):
        assert secret not in logged, secret


async def test_no_outbound_requests_for_submitted_urls():
    seen = []

    def handler(request):
        seen.append(str(request.url))
        return httpx.Response(200)

    unmasker = LinkUnmasker(client=httpx.AsyncClient(transport=httpx.MockTransport(handler)))
    client = web(ScamGuardService(unmasker=unmasker))
    text = "http://169.254.169.254/latest http://localhost:8000/ https://evil.top/x"
    assert client.post("/check", data={"text": text}).status_code == 200
    assert client.post("/check", data={"url": "http://10.0.0.1/admin"}).status_code == 200
    assert seen == []


def test_share_endpoint_accepts_text_url_and_file():
    client = web()
    response = client.post("/share", data={"title": "Look", "text": "Is this a scam? share OTP", "url": "https://evil.top/x"},
                           files={"file": ("s.png", qr_png("https://sbi-kyc-update.top/x"), "image/png")})
    assert response.status_code == 200 and "Likely a scam" in text_of(response)
    redirect = client.get("/share", follow_redirects=False)
    assert redirect.status_code == 303 and redirect.headers["location"] == "/"
    assert "Look" not in response.text  # the title is ignored


def test_country_cookie_remembered_and_validated():
    client = web()
    first = client.post("/check", data={"text": BANK, "country": "gb"})
    cookie = first.headers["set-cookie"]
    assert "fg_country=GB" in cookie and "HttpOnly" in cookie and "SameSite=lax" in cookie
    assert "Secure" not in cookie  # plain http in the test
    assert "0300 123 2040" in client.post("/check", data={"text": BANK}).text  # remembered
    assert 'value="GB" selected' in client.get("/").text
    client.cookies.clear()
    client.cookies.set("fg_country", "<script>")
    page = client.post("/check", data={"text": BANK}).text
    assert "<script" not in page and "0300 123 2040" not in page
    junk = client.post("/check", data={"text": BANK, "country": "<script>"})
    assert "set-cookie" not in junk.headers and "<script" not in junk.text
    client.cookies.set("fg_country", "GB")
    cleared = client.post("/check", data={"text": BANK, "country": ""})  # "prefer not to say"
    assert "0300 123 2040" not in cleared.text and "fg_country" in cleared.headers["set-cookie"]
    secure = TestClient(create_app(ScamGuardService()), base_url="https://testserver")
    assert "Secure" in secure.post("/check", data={"text": BANK, "country": "IN"}).headers["set-cookie"]


def test_empty_submission_shows_prompt():
    response = web().post("/check", data={"text": "   "})
    assert response.status_code == 200 and "Send me the message you want checked." in text_of(response)
    assert 'name="text"' in response.text


def test_errors_do_not_echo_input():
    secret = "ZEBRA-SENTINEL-9731"
    client = web()
    responses = [
        client.post("/check", data={"text": secret}, headers={"Sec-Fetch-Site": "cross-site"}),
        client.post("/check", data={"text": secret}, files={"file": (secret + ".png", b"MZ", "image/png")}),
        client.post("/check", content=secret.encode(), headers={"Content-Type": "multipart/form-data; boundary=zz"}),
        client.post("/check", data={secret: secret, **{f"k{i}": secret for i in range(12)}}),
    ]
    assert {r.status_code for r in responses} >= {403, 415, 400}
    broken = ScamGuardService()

    async def boom(*args, **kwargs):
        raise RuntimeError(secret)

    broken.check = boom
    crashed = web(broken).post("/check", data={"text": secret})
    responses.append(crashed)
    assert crashed.status_code == 500 and "content-security-policy" in crashed.headers
    for response in responses:
        assert secret not in response.text


def test_unexpected_error_is_generic_and_has_headers():
    from scamguard.web import app as webapp

    service = ScamGuardService()
    app = create_app(service)

    @app.get("/boom")
    async def boom():
        raise ValueError("ZEBRA-SENTINEL-9731")

    response = TestClient(app, raise_server_exceptions=False).get("/boom")
    assert response.status_code == 500 and "ZEBRA" not in response.text
    assert all(name in response.headers for name in SECURITY_HEADERS)


def test_docs_and_openapi_disabled():
    client = web()
    for path in ("/docs", "/redoc", "/openapi.json"):
        assert client.get(path).status_code == 404, path


def test_nothing_written_to_disk(monkeypatch):
    import tempfile

    def refuse(self):
        raise AssertionError("an upload was about to be written to disk")

    monkeypatch.setattr(tempfile.SpooledTemporaryFile, "rollover", refuse)
    data = b"\x89PNG\r\n\x1a\n" + b"\0" * (2 * 1024 * 1024)
    response = web().post("/check", files={"file": ("big.png", data, "image/png")}, data={"text": "hello"})
    assert response.status_code == 200


# ---- step 13: manifest and icons -------------------------------------------------------------

import json
import re
from pathlib import Path

STATIC = Path(__file__).parent.parent / "scamguard" / "web" / "static"


def test_manifest_share_target_matches_form_fields():
    client = web()
    response = client.get("/manifest.webmanifest")
    assert response.status_code == 200 and response.headers["content-type"].startswith("application/manifest+json")
    manifest = response.json()
    target = manifest["share_target"]
    assert (target["action"], target["method"], target["enctype"]) == ("/share", "POST", "multipart/form-data")
    assert target["params"]["files"][0]["name"] == "file"
    page = client.get("/").text
    accept = re.search(r'<input[^>]*name="file"[^>]*accept="([^"]+)"', page).group(1)
    assert target["params"]["files"][0]["accept"] == accept.split(",")
    assert set(target["params"]) == {"title", "text", "url", "files"}
    assert manifest["display"] == "standalone" and manifest["start_url"] == "/"
    assert any("maskable" in icon.get("purpose", "") for icon in manifest["icons"])
    assert 'action="/share"' not in page  # the form posts to /check; /share is for the OS


def test_icons_exist_and_are_png():
    from PIL import Image

    manifest = json.loads((STATIC / "manifest.webmanifest").read_text())
    for icon in manifest["icons"]:
        path = STATIC / Path(icon["src"]).name
        assert path.read_bytes()[:8] == b"\x89PNG\r\n\x1a\n"
        assert Image.open(path).size == tuple(int(n) for n in icon["sizes"].split("x"))
        assert web().get(icon["src"]).status_code == 200


# ---- step 14: entry point ----------------------------------------------------------------------

def test_web_main_disables_access_log(monkeypatch):
    import uvicorn

    from scamguard.web import __main__ as entry

    calls = []
    monkeypatch.setattr(uvicorn, "run", lambda app, **kw: calls.append((app, kw)))
    monkeypatch.setenv("WEB_PORT", "9191")
    monkeypatch.delenv("WEB_HOST", raising=False)
    entry.main()
    app, kwargs = calls[0]
    assert kwargs["access_log"] is False and kwargs["server_header"] is False and kwargs["proxy_headers"] is False
    assert kwargs["host"] == "127.0.0.1" and kwargs["port"] == 9191
    assert TestClient(app).get("/health").status_code == 200


def test_container_files_are_hardened():
    root = Path(__file__).parent.parent
    compose = (root / "docker-compose.yml").read_text()
    for needle in ("127.0.0.1:8080:8080", "read_only: true", "cap_drop: [ALL]", "no-new-privileges:true", "mem_limit: 1g"):
        assert needle in compose
    assert "profiles" in compose and "inbox-state" in compose and "emailin-state" in compose
    dockerfile = (root / "Dockerfile").read_text()
    assert "USER guard" in dockerfile and '.[web]' in dockerfile and "python:3.12-slim" in dockerfile
    assert ".env" in (root / ".dockerignore").read_text().splitlines()
