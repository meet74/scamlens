"""The production entrypoint: routing, health, fail-fast config and per-IP limits on every surface."""

import hashlib
import hmac
import json
from pathlib import Path

import pytest
from starlette.testclient import TestClient

from scamguard import serve

WA = {"WHATSAPP_VERIFY_TOKEN": "verify-me", "WHATSAPP_APP_SECRET": "app-secret",
      "WHATSAPP_ACCESS_TOKEN": "tok", "WHATSAPP_PHONE_NUMBER_ID": "123"}
OWN = ("PORT", "TRUSTED_PROXY_HOPS", "WEB_TRUSTED_PROXY_HOPS", "FG_TRUSTED_PROXY_HOPS", "SCAMGUARD_AI_DAILY_CAP",
       "WEB_CHECKS_PER_HOUR", "FG_RATE_PER_MIN", "WEBHOOK_RATE_PER_MIN", "WEB_ORIGIN", "ANTHROPIC_API_KEY",
       "FG_WHATSAPP", "WEB_HSTS", "FG_HSTS", "FG_API_KEYS", "SCAMGUARD_AI_ON_WEB", "SCAMGUARD_REPUTATION",
       "WEB_HOST", *WA)


def clean(monkeypatch):
    """Unset everything the entrypoint reads, and make sure its defaults are undone after the test."""
    for name in OWN:
        monkeypatch.setenv(name, "placeholder")  # records the original state for undo
        monkeypatch.delenv(name)


def prod(monkeypatch, wa=True, **extra):
    clean(monkeypatch)
    values = {**(WA if wa else {"FG_WHATSAPP": "false"}), **extra}
    for name, value in values.items():
        monkeypatch.setenv(name, value)
    return TestClient(serve.create_app())


def signed(body: bytes, secret="app-secret"):
    return {"X-Hub-Signature-256": "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest(),
            "Content-Type": "application/json"}


def test_healthz_is_cheap_and_never_calls_ai(monkeypatch):
    client = prod(monkeypatch, ANTHROPIC_API_KEY="sk-test-not-used")
    response = client.get("/healthz")
    assert response.status_code == 200 and response.json() == {"ok": True}
    assert response.headers["cache-control"] == "no-store"
    assert client.head("/healthz").status_code in (200, 405)


def test_routes_go_to_the_right_app(monkeypatch):
    client = prod(monkeypatch)
    assert 'action="/check"' in client.get("/").text
    for path, needle in (("/privacy", "Privacy"), ("/terms", "Terms of use"), ("/about", "About Family Guard")):
        page = client.get(path)
        assert page.status_code == 200 and needle in page.text, path
    assert client.get("/v1/health").json()["status"] == "ok"
    assert client.get("/v1/nope").json() == {"status": "error", "message": "Not found."}  # API-shaped 404
    assert client.get("/nope").status_code == 404 and "status" not in client.get("/nope").text[:20]
    handshake = client.get("/webhook", params={"hub.mode": "subscribe", "hub.verify_token": "verify-me",
                                               "hub.challenge": "1234"})
    assert handshake.status_code == 200 and handshake.text == "1234"
    assert client.get("/webhook", params={"hub.mode": "subscribe", "hub.verify_token": "bad"}).status_code == 403


def test_webhook_rejects_unsigned_and_accepts_signed(monkeypatch):
    client = prod(monkeypatch)
    body = json.dumps({"entry": []}).encode()
    assert client.post("/webhook", content=body).status_code == 401
    assert client.post("/webhook", content=body, headers=signed(body, "wrong")).status_code == 401
    assert client.post("/webhook", content=body, headers=signed(body)).json() == {"received": True}


def test_web_check_and_api_check_work_through_gateway(monkeypatch):
    client = prod(monkeypatch)
    page = client.post("/check", data={"text": "Your bank: share the OTP now to avoid KYC block"})
    assert page.status_code == 200 and "scam" in page.text.lower()
    api = client.post("/v1/check", json={"text": "Your bank: share the OTP now to avoid KYC block"})
    assert api.status_code == 200 and api.json()["verdict"] in ("likely_scam", "suspicious")


def test_production_headers_hsts_on(monkeypatch):
    client = prod(monkeypatch)
    assert client.get("/").headers["strict-transport-security"].startswith("max-age=")
    assert client.get("/v1/health").headers["strict-transport-security"].startswith("max-age=")


# ---- config: fail fast, safe defaults ---------------------------------------------------------

def test_missing_whatsapp_settings_stop_startup_with_names(monkeypatch):
    clean(monkeypatch)
    monkeypatch.setenv("WHATSAPP_VERIFY_TOKEN", "x")
    with pytest.raises(SystemExit) as stop:
        serve.create_app()
    message = str(stop.value)
    assert "WHATSAPP_APP_SECRET" in message and "WHATSAPP_ACCESS_TOKEN" in message
    assert "WHATSAPP_VERIFY_TOKEN" not in message.split("Missing required setting(s):")[1].split(".")[0]
    assert "deploy/ENV.md" in message


def test_whatsapp_can_be_switched_off(monkeypatch):
    client = prod(monkeypatch, wa=False)
    assert client.get("/healthz").status_code == 200
    assert client.get("/webhook").status_code == 404


@pytest.mark.parametrize("name,value", [("PORT", "eighty"), ("SCAMGUARD_AI_DAILY_CAP", "0"),
                                        ("WEB_ORIGIN", "http://insecure.example"), ("WEB_CHECKS_PER_HOUR", "x")])
def test_bad_values_are_rejected(name, value):
    problems = serve.check_environment({**WA, name: value})
    assert any(name in p for p in problems)


def test_good_environment_has_no_problems():
    assert serve.check_environment(WA) == []
    assert serve.check_environment({"FG_WHATSAPP": "false"}) == []


def test_production_defaults_cap_ai_and_trust_one_proxy():
    env: dict = {}
    serve.apply_production_defaults(env)
    assert env["SCAMGUARD_AI_DAILY_CAP"] == "100"
    assert env["WEB_TRUSTED_PROXY_HOPS"] == env["FG_TRUSTED_PROXY_HOPS"] == "1"
    explicit = {"SCAMGUARD_AI_DAILY_CAP": "7", "TRUSTED_PROXY_HOPS": "2"}
    serve.apply_production_defaults(explicit)
    assert explicit["SCAMGUARD_AI_DAILY_CAP"] == "7" and explicit["WEB_TRUSTED_PROXY_HOPS"] == "2"


def test_ai_cap_is_applied_to_the_service(monkeypatch):
    from scamguard.ai_judge import BudgetedJudge

    prod(monkeypatch, ANTHROPIC_API_KEY="sk-test-not-used")
    from scamguard.config import build_service
    assert isinstance(build_service()._ai, BudgetedJudge)  # the daily cap wraps the judge
    import os
    assert os.environ["SCAMGUARD_AI_DAILY_CAP"] == "100"


# ---- abuse controls: per-IP limits on all three surfaces ---------------------------------------

def xff(ip, spoof="6.6.6.6"):
    return {"X-Forwarded-For": f"{spoof}, {ip}"}  # Cloud Run appends the real client address on the right


def test_web_check_limit_is_per_ip_and_ignores_spoofed_left_entry(monkeypatch):
    client = prod(monkeypatch, WEB_CHECKS_PER_HOUR="2")
    data = {"text": "hello there"}
    for spoof in ("1.1.1.1", "2.2.2.2"):  # changing the leftmost entry must not reset the limit
        assert client.post("/check", data=data, headers=xff("198.51.100.7", spoof)).status_code == 200
    assert client.post("/check", data=data, headers=xff("198.51.100.7", "3.3.3.3")).status_code == 429
    assert client.post("/check", data=data, headers=xff("198.51.100.8")).status_code == 200  # another visitor


def test_api_limit_is_per_ip(monkeypatch):
    client = prod(monkeypatch, FG_RATE_PER_MIN="2")
    body = {"text": "hello there"}
    for spoof in ("1.1.1.1", "2.2.2.2"):
        assert client.post("/v1/check", json=body, headers=xff("198.51.100.7", spoof)).status_code == 200
    blocked = client.post("/v1/check", json=body, headers=xff("198.51.100.7", "3.3.3.3"))
    assert blocked.status_code == 429 and "Retry-After" in blocked.headers
    assert client.post("/v1/check", json=body, headers=xff("198.51.100.8")).status_code == 200


def test_webhook_limit_is_per_ip(monkeypatch):
    client = prod(monkeypatch, WEBHOOK_RATE_PER_MIN="3")
    body = b"{}"
    codes = [client.post("/webhook", content=body, headers=xff("198.51.100.7", f"9.9.9.{i}")).status_code
             for i in range(4)]
    assert codes == [401, 401, 401, 429]  # unsigned traffic is refused, then cut off
    assert client.post("/webhook", content=body, headers=xff("198.51.100.9")).status_code == 401


def test_healthz_is_not_rate_limited(monkeypatch):
    client = prod(monkeypatch, WEB_CHECKS_PER_HOUR="1", FG_RATE_PER_MIN="1", WEBHOOK_RATE_PER_MIN="1")
    assert all(client.get("/healthz").status_code == 200 for _ in range(30))


# ---- launcher ------------------------------------------------------------------------------------

def test_main_listens_on_port_without_access_log(monkeypatch):
    import uvicorn

    calls = []
    monkeypatch.setattr(uvicorn, "run", lambda app, **kw: calls.append((app, kw)))
    clean(monkeypatch)
    for name, value in {**WA, "PORT": "9292"}.items():
        monkeypatch.setenv(name, value)
    monkeypatch.setenv("FG_ENV_FILE", "/nonexistent")
    serve.main()
    app, kw = calls[0]
    assert kw["port"] == 9292 and kw["host"] == "0.0.0.0"
    assert kw["access_log"] is False and kw["proxy_headers"] is False
    assert TestClient(app).get("/healthz").status_code == 200


def test_dockerfile_uses_the_new_entrypoint():
    text = (Path(__file__).parent.parent / "Dockerfile").read_text()
    assert "scamguard.serve" in text and "USER guard" in text


def test_env_doc_covers_every_setting_the_entrypoint_reads():
    text = (Path(__file__).parent.parent / "deploy" / "ENV.md").read_text()
    for name in (*WA, "PORT", "FG_WHATSAPP", "TRUSTED_PROXY_HOPS", "WEB_ORIGIN", "SCAMGUARD_AI_DAILY_CAP",
                 "WEBHOOK_RATE_PER_MIN", "ANTHROPIC_API_KEY", "FG_API_KEYS", "FG_CONTACT_EMAIL"):
        assert f"`{name}`" in text, name
