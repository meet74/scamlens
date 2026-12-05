"""Tenant store: keys, quotas, usage counts, audit log."""

from __future__ import annotations

import sqlite3
from datetime import UTC, datetime

import pytest

from scamguard.api.tenancy import TenancyError, TenantStore


class Wall:
    def __init__(self, when="2026-03-15T10:00:00"):
        self.t = datetime.fromisoformat(when).replace(tzinfo=UTC)

    def __call__(self):
        return self.t


@pytest.fixture
def store(tmp_path):
    s = TenantStore(str(tmp_path / "t.db"), now=Wall(), secret="test-secret")
    yield s
    s.close()


def test_key_is_shown_once_and_stored_only_as_hash(store, tmp_path):
    store.create_tenant("Acme Bank", "alice")
    key, prefix = store.create_key("Acme Bank", "alice", "prod")
    assert key.startswith("fg_live_") and key.startswith(prefix) and len(prefix) == 12
    store.close()
    raw = open(tmp_path / "t.db", "rb").read()
    assert key.encode() not in raw
    assert key[12:].encode() not in raw
    s2 = TenantStore(str(tmp_path / "t.db"), secret="test-secret")
    assert s2.lookup_key(key).name == "Acme Bank"
    assert TenantStore(str(tmp_path / "t.db"), secret="other").lookup_key(key) is None
    s2.close()


def test_lookup_rejects_unknown_and_malformed(store):
    store.create_tenant("A", "x")
    store.create_key("A", "x")
    assert store.lookup_key("") is None
    assert store.lookup_key("fg_live_nope") is None
    assert store.lookup_key("x" * 500) is None


def test_generated_secret_persists(tmp_path):
    p = str(tmp_path / "g.db")
    s = TenantStore(p)
    s.create_tenant("A", "x")
    key, _ = s.create_key("A", "x")
    s.close()
    s2 = TenantStore(p)
    assert s2.lookup_key(key) is not None
    s2.close()


def test_revoke(store):
    store.create_tenant("A", "x")
    key, prefix = store.create_key("A", "x")
    assert store.revoke_key(prefix, "bob") == 1
    assert store.lookup_key(key) is None
    with pytest.raises(TenancyError):
        store.revoke_key(prefix, "bob")
    assert store.list_keys("A")[0]["revoked_at"]


def test_tenant_validation(store):
    store.create_tenant("A", "x")
    for bad in ("", "  ", "x" * 81):
        with pytest.raises(TenancyError):
            store.create_tenant(bad, "x")
    with pytest.raises(TenancyError):
        store.create_tenant("A", "x")
    with pytest.raises(TenancyError):
        store.create_tenant("B", "x", per_minute=-1)
    with pytest.raises(TenancyError):
        store.create_key("nobody", "x")
    with pytest.raises(TenancyError):
        store.set_quota("A", "x")


def test_monthly_quota_and_rollover(tmp_path):
    wall = Wall()
    s = TenantStore(str(tmp_path / "m.db"), now=wall, secret="s")
    t = s.create_tenant("A", "x", per_month=2)
    assert s.consume_month(t) and s.consume_month(t) and not s.consume_month(t)
    assert s.month_used(t.id) == 2
    wall.t = datetime(2026, 4, 1, tzinfo=UTC)
    assert s.consume_month(t)
    s.set_quota("A", "x", per_month=0)  # unlimited
    assert all(s.consume_month(t) for _ in range(5))
    s.close()


def test_seconds_to_next_month(tmp_path):
    s = TenantStore(str(tmp_path / "m.db"), now=Wall("2026-12-31T23:59:00"), secret="s")
    assert s.seconds_to_next_month() == 60
    s.close()


def test_usage_counts_by_day_type_verdict(store):
    t = store.create_tenant("A", "x")
    store.record(t.id, "text", "likely_scam")
    store.record(t.id, "text", "likely_scam")
    store.record(t.id, "pdf", "no_red_flags")
    store.record(t.id, "weird", "weird")
    rows = {(r["input_type"], r["verdict"]): r["n"] for r in store.usage_rows("2026-03-01", "2026-03-31")}
    assert rows == {("text", "likely_scam"): 2, ("pdf", "no_red_flags"): 1, ("text", "error"): 1}
    assert store.usage_rows("2026-04-01", "2026-04-30") == []
    with pytest.raises(TenancyError):
        store.usage_rows("March", "2026-04-30")


def test_audit_log_records_who_what_when(store):
    store.create_tenant("A", "alice", per_minute=5)
    _, prefix = store.create_key("A", "alice", "k1")
    store.set_quota("A", "bob", per_month=7)
    store.revoke_key(prefix, "carol")
    rows = store.audit_entries()[::-1]
    assert [(r["actor"], r["action"]) for r in rows] == [
        ("alice", "tenant.create"), ("alice", "key.create"), ("bob", "quota.set"), ("carol", "key.revoke")]
    assert rows[0]["ts"] == "2026-03-15T10:00:00Z"
    assert '"old_per_month": 10000' in rows[2]["detail"] and '"per_month": 7' in rows[2]["detail"]
    assert rows[1]["key_prefix"] == prefix


def test_schema_has_no_place_for_content(store, tmp_path):
    db = sqlite3.connect(str(tmp_path / "t.db"))
    cols = {r[1] for (name,) in db.execute("select name from sqlite_master where type='table'")
            for r in db.execute(f"pragma table_info({name})")}
    assert not cols & {"text", "url", "body", "content", "message", "file", "ip", "address"}
