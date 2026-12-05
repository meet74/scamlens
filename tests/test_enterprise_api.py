"""Tenant keys over HTTP: auth, quotas, headers, usage, request ids, and that no content is stored."""

from __future__ import annotations

import logging
import re
from datetime import UTC, datetime

import pytest
from starlette.testclient import TestClient

from scamguard.api.app import ApiSettings, create_app, settings_from_env
from scamguard.api.tenancy import TenantStore
from scamguard.models import Verdict
from tests.test_api import JPEG, MP4, PDF, FakeService, wait_done


class Wall:
    def __init__(self):
        self.t = datetime(2026, 3, 15, 10, tzinfo=UTC)

    def __call__(self):
        return self.t


class Tick:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


@pytest.fixture
def env(tmp_path):
    wall = Wall()
    store = TenantStore(str(tmp_path / "t.db"), now=wall, secret="s")
    yield store, wall
    store.close()


def app_for(store, service=None, clock=None, **kw):
    kw.setdefault("rate_per_min", 20)
    return create_app(service or FakeService(), ApiSettings(tenants=store, **kw), **({"clock": clock} if clock else {}))


def new_key(store, name="Acme", **quota):
    store.create_tenant(name, "test", **quota)
    return store.create_key(name, "test")[0]


def test_tenant_key_works_and_others_do_not(env):
    store, _ = env
    key = new_key(store)
    with TestClient(app_for(store)) as c:
        assert c.post("/v1/check", json={"text": "hi"}, headers={"X-API-Key": key}).status_code == 200
        for bad in ({}, {"X-API-Key": "fg_live_wrong"}, {"X-API-Key": key + "x"}):
            r = c.post("/v1/check", json={"text": "hi"}, headers=bad)
            assert r.status_code == 401 and r.json() == {"status": "error", "message": "A valid X-API-Key header is required."}


def test_revoked_key_is_refused_at_once(env):
    store, _ = env
    key = new_key(store)
    h = {"X-API-Key": key}
    with TestClient(app_for(store)) as c:
        assert c.post("/v1/check", json={"text": "hi"}, headers=h).status_code == 200
        store.revoke_key(key[:12], "admin")
        assert c.post("/v1/check", json={"text": "hi"}, headers=h).status_code == 401


def test_legacy_env_keys_still_work_next_to_tenant_keys(env):
    store, _ = env
    key = new_key(store)
    with TestClient(app_for(store, api_keys=("old-key",))) as c:
        assert c.post("/v1/check", json={"text": "hi"}, headers={"X-API-Key": "old-key"}).status_code == 200
        assert c.post("/v1/check", json={"text": "hi"}, headers={"X-API-Key": key}).status_code == 200
        assert c.post("/v1/check", json={"text": "hi"}).status_code == 401
        # a legacy key has no tenant, so no usage report
        assert c.get("/v1/usage", headers={"X-API-Key": "old-key"}).status_code == 403


def test_no_keys_and_no_store_stays_open():
    with TestClient(create_app(FakeService(), ApiSettings())) as c:
        assert c.post("/v1/check", json={"text": "hi"}).status_code == 200
        assert c.get("/v1/usage").status_code == 404


def test_per_minute_quota_headers_and_429(env):
    store, _ = env
    key = new_key(store, per_minute=3)
    clock = Tick()
    h = {"X-API-Key": key}
    with TestClient(app_for(store, clock=clock)) as c:
        seen = []
        for _ in range(3):
            r = c.post("/v1/check", json={"text": "hi"}, headers=h)
            seen.append((r.status_code, r.headers["X-RateLimit-Limit"], r.headers["X-RateLimit-Remaining"]))
        assert seen == [(200, "3", "2"), (200, "3", "1"), (200, "3", "0")]
        r = c.post("/v1/check", json={"text": "hi"}, headers=h)
        assert r.status_code == 429
        assert r.json() == {"status": "error", "message": "Too many requests. Please slow down."}
        assert r.headers["Retry-After"] == "60" and r.headers["X-RateLimit-Remaining"] == "0"
        assert r.headers["X-RateLimit-Reset"] == "60"
        clock.now += 61
        assert c.post("/v1/check", json={"text": "hi"}, headers=h).status_code == 200


def test_quota_is_per_tenant_across_its_keys_and_changes_apply_live(env):
    store, _ = env
    store.create_tenant("A", "t", per_minute=2)
    k1, _ = store.create_key("A", "t")
    k2, _ = store.create_key("A", "t")
    other = new_key(store, "B", per_minute=2)
    with TestClient(app_for(store)) as c:
        assert c.post("/v1/check", json={"text": "x"}, headers={"X-API-Key": k1}).status_code == 200
        assert c.post("/v1/check", json={"text": "x"}, headers={"X-API-Key": k2}).status_code == 200
        assert c.post("/v1/check", json={"text": "x"}, headers={"X-API-Key": k1}).status_code == 429
        assert c.post("/v1/check", json={"text": "x"}, headers={"X-API-Key": other}).status_code == 200
        store.set_quota("A", "t", per_minute=5)
        assert c.post("/v1/check", json={"text": "x"}, headers={"X-API-Key": k1}).status_code == 200


def test_unlimited_per_minute_has_no_limit_headers(env):
    store, _ = env
    key = new_key(store, per_minute=0)
    with TestClient(app_for(store)) as c:
        for _ in range(30):
            r = c.post("/v1/check", json={"text": "x"}, headers={"X-API-Key": key})
            assert r.status_code == 200
        assert "X-RateLimit-Limit" not in r.headers


def test_monthly_quota_429_retry_after_and_rollover(env):
    store, wall = env
    key = new_key(store, per_minute=100, per_month=2)
    h = {"X-API-Key": key}
    with TestClient(app_for(store)) as c:
        assert c.post("/v1/check", json={"text": "x"}, headers=h).status_code == 200
        assert c.post("/v1/check", json={"text": "x"}, headers=h).status_code == 200
        r = c.post("/v1/check", json={"text": "x"}, headers=h)
        assert r.status_code == 429
        assert set(r.json()) == {"status", "message"} and "monthly" in r.json()["message"]
        assert int(r.headers["Retry-After"]) == 16 * 86400 + 14 * 3600  # to 2026-04-01 00:00 UTC
        wall.t = datetime(2026, 4, 1, tzinfo=UTC)
        assert c.post("/v1/check", json={"text": "x"}, headers=h).status_code == 200


def test_invalid_requests_do_not_use_monthly_quota(env):
    store, _ = env
    key = new_key(store, per_minute=100, per_month=1)
    h = {"X-API-Key": key}
    with TestClient(app_for(store)) as c:
        assert c.post("/v1/check", json={}, headers=h).status_code == 400
        assert c.post("/v1/check", json={"text": "x"}, headers=h).status_code == 200


def test_busy_server_gives_the_check_back(env):
    store, _ = env
    key = new_key(store, per_month=1)
    h = {"X-API-Key": key}
    with TestClient(app_for(store, media_queue=0)) as c:
        assert c.post("/v1/check", files={"file": ("a.mp4", MP4, "video/mp4")}, headers=h).status_code == 503
        assert c.post("/v1/check", json={"text": "x"}, headers=h).status_code == 200


def test_usage_counts_by_verdict_and_input_type(env):
    store, _ = env
    key = new_key(store, per_minute=100)
    h = {"X-API-Key": key}
    with TestClient(app_for(store, FakeService(verdict=Verdict.SUSPICIOUS))) as c:
        c.post("/v1/check", json={"text": "a"}, headers=h)
        c.post("/v1/check", json={"text": "b", "url": "https://x.example"}, headers=h)
        c.post("/v1/check", json={"url": "https://x.example/p"}, headers=h)
        c.post("/v1/check", files={"file": ("a.jpg", JPEG, "image/jpeg")}, headers=h)
        c.post("/v1/check", files={"file": ("a.pdf", PDF, "application/pdf")}, headers=h)
        job = c.post("/v1/check", files={"file": ("a.mp4", MP4, "video/mp4")}, headers=h).json()["job_id"]
        wait_done(c, job, h)
        r = c.get("/v1/usage", headers=h)
        body = r.json()
        assert r.status_code == 200 and body["tenant"] == "Acme" and body["total"] == 6
        assert body["from"] == "2026-03-01" and body["to"] == "2026-03-31"
        kinds = {}
        for d in body["days"]:
            assert d["date"] == "2026-03-15"
            kinds[d["input_type"]] = kinds.get(d["input_type"], 0) + d["count"]
        assert kinds == {"text": 2, "url": 1, "image": 1, "pdf": 1, "video": 1}
        assert body["quota"] == {"per_minute": 100, "per_month": 10000, "used_this_month": 6}
        assert r.headers["X-RateLimit-Limit"]
        assert c.get("/v1/usage?from=2026-02-01&to=2026-02-28", headers=h).json()["days"] == []
        assert c.get("/v1/usage?from=bad", headers=h).status_code == 400
        assert c.get("/v1/usage?from=2026-03-05&to=2026-03-01", headers=h).status_code == 400
        assert c.get("/v1/usage").status_code == 401


def test_usage_only_shows_own_tenant(env):
    store, _ = env
    a, b = new_key(store, "A"), new_key(store, "B")
    with TestClient(app_for(store)) as c:
        c.post("/v1/check", json={"text": "x"}, headers={"X-API-Key": a})
        assert c.get("/v1/usage", headers={"X-API-Key": b}).json()["total"] == 0
        assert c.get("/v1/usage", headers={"X-API-Key": a}).json()["total"] == 1


def test_failed_check_counts_as_error(env):
    store, _ = env
    key = new_key(store)
    with TestClient(app_for(store, FakeService(boom=True))) as c:
        assert c.post("/v1/check", json={"text": "x"}, headers={"X-API-Key": key}).status_code == 500
        days = c.get("/v1/usage", headers={"X-API-Key": key}).json()["days"]
    assert [(d["verdict"], d["count"]) for d in days] == [("error", 1)]


def test_no_content_reaches_the_database(env, tmp_path):
    store, _ = env
    key = new_key(store)
    h = {"X-API-Key": key}
    secret_text, secret_url = "ZXQ-SECRET-BODY-91", "https://zxq-secret-link.example/p?t=91"
    blob = b"\x89PNG\r\n\x1a\n" + b"ZXQ-SECRET-BYTES-91" * 4
    with TestClient(app_for(store)) as c:
        c.post("/v1/check", json={"text": secret_text, "url": secret_url, "subject": "ZXQ-SUBJECT-91",
                                  "sender": "ZXQ-SENDER-91@x.example"}, headers=h)
        c.post("/v1/check", files={"file": ("ZXQ-FILENAME-91.png", blob, "image/png")}, headers=h)
        c.post("/v1/check", json={"url": secret_url}, headers=h)
        c.get("/v1/usage", headers=h)
    store.revoke_key(key[:12], "admin")
    store.close()
    dump = b""
    for suffix in ("", "-wal", "-shm"):
        try:
            dump += open(str(tmp_path / "t.db") + suffix, "rb").read()
        except FileNotFoundError:
            pass
    assert b"ZXQ" not in dump and b"zxq" not in dump
    assert key.encode() not in dump


def test_request_id_is_returned_and_logged_without_content(env, caplog):
    store, _ = env
    key = new_key(store)
    caplog.set_level(logging.INFO, logger="scamguard.api")
    with TestClient(app_for(store)) as c:
        r1 = c.post("/v1/check", json={"text": "ZXQ-LOGGED-TEXT", "url": "https://zxq-log.example"}, headers={"X-API-Key": key})
        r2 = c.get("/v1/health")
        r3 = c.get("/nope/ZXQ-PATH")
        r4 = c.post("/v1/check", json={"text": "x"})
    ids = [r.headers["X-Request-Id"] for r in (r1, r2, r3, r4)]
    assert all(re.fullmatch(r"[0-9a-f]{32}", i) for i in ids) and len(set(ids)) == 4
    logged = caplog.text
    assert all(i in logged for i in ids)
    assert "ZXQ" not in logged and "zxq" not in logged and key not in logged
    assert "status=401" in logged


def test_settings_from_env_opens_the_store(tmp_path):
    s = settings_from_env({"FG_TENANTS_DB": str(tmp_path / "e.db"), "FG_API_KEYS": "a,b"})
    assert s.tenants is not None and s.api_keys == ("a", "b")
    assert settings_from_env({}).tenants is None
    s.tenants.close()
