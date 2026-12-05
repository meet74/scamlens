"""Tenants, API keys, quotas, usage counts and the audit log, in one SQLite file.

What is stored: tenant names, quota numbers, key hashes and key prefixes, daily
counts per verdict and input type, and who did what to the configuration.
What is never stored: message text, links, file bytes, file names, client addresses.

Keys are random (256 bits), shown once, and kept only as HMAC-SHA256(server secret, key).
The secret comes from FG_KEY_SECRET. Without it a random secret is created and kept in
the same database file, which still hides the keys from anyone who only sees a backup
of a table dump, but a file copy then holds both. Set FG_KEY_SECRET in production.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import threading
from calendar import monthrange
from dataclasses import dataclass
from datetime import UTC, date, datetime

KEY_PREFIX = "fg_live_"
PREFIX_LEN = len(KEY_PREFIX) + 4  # fg_live_ab12
INPUT_TYPES = ("text", "url", "image", "pdf", "audio", "video")
VERDICTS = ("likely_scam", "suspicious", "no_red_flags", "error")
DEFAULT_PER_MINUTE = 60
DEFAULT_PER_MONTH = 10_000

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS tenants (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL UNIQUE,
  per_minute INTEGER NOT NULL,
  per_month INTEGER NOT NULL,
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS api_keys (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  tenant_id INTEGER NOT NULL REFERENCES tenants(id),
  prefix TEXT NOT NULL,
  key_hash TEXT NOT NULL UNIQUE,
  label TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  revoked_at TEXT
);
CREATE INDEX IF NOT EXISTS api_keys_prefix ON api_keys(prefix);
CREATE TABLE IF NOT EXISTS quota_months (
  tenant_id INTEGER NOT NULL, month TEXT NOT NULL, n INTEGER NOT NULL,
  PRIMARY KEY (tenant_id, month)
);
CREATE TABLE IF NOT EXISTS usage_daily (
  tenant_id INTEGER NOT NULL, day TEXT NOT NULL, input_type TEXT NOT NULL, verdict TEXT NOT NULL,
  n INTEGER NOT NULL,
  PRIMARY KEY (tenant_id, day, input_type, verdict)
);
CREATE TABLE IF NOT EXISTS audit_log (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL,
  tenant TEXT NOT NULL DEFAULT '', key_prefix TEXT NOT NULL DEFAULT '',
  detail TEXT NOT NULL DEFAULT '{}'
);
"""


class TenancyError(ValueError):
    """A request the admin tools refuse (unknown tenant, bad number...)."""


@dataclass(frozen=True)
class Tenant:
    id: int
    name: str
    per_minute: int
    per_month: int
    key_prefix: str = ""


def _utcnow() -> datetime:
    return datetime.now(UTC)


class TenantStore:
    def __init__(self, path: str = "fg_tenants.db", now=_utcnow, secret: str | None = None):
        self.path, self._now = path, now
        self._lock = threading.Lock()
        self._db = sqlite3.connect(path, check_same_thread=False, timeout=10, isolation_level=None)
        self._db.row_factory = sqlite3.Row
        try:
            self._db.execute("PRAGMA journal_mode=WAL")
        except sqlite3.DatabaseError:  # e.g. an in-memory database
            pass
        self._db.executescript(SCHEMA)
        self._secret = self._load_secret(secret or os.getenv("FG_KEY_SECRET") or "")

    def close(self) -> None:
        self._db.close()

    # ---- helpers ------------------------------------------------------------------------

    def _load_secret(self, given: str) -> bytes:
        if given:
            return given.encode()
        with self._lock:
            row = self._db.execute("SELECT v FROM meta WHERE k='key_secret'").fetchone()
            if row:
                return row["v"].encode()
            fresh = secrets.token_hex(32)
            self._db.execute("INSERT OR IGNORE INTO meta VALUES ('key_secret', ?)", (fresh,))
            return self._db.execute("SELECT v FROM meta WHERE k='key_secret'").fetchone()["v"].encode()

    def _hash(self, key: str) -> str:
        return hmac.new(self._secret, key.encode(), hashlib.sha256).hexdigest()

    def _ts(self) -> str:
        return self._now().astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")

    def today(self) -> str:
        return self._now().astimezone(UTC).strftime("%Y-%m-%d")

    def month(self) -> str:
        return self._now().astimezone(UTC).strftime("%Y-%m")

    def seconds_to_next_month(self) -> int:
        n = self._now().astimezone(UTC)
        end = datetime(n.year + (n.month == 12), n.month % 12 + 1, 1, tzinfo=UTC)
        return max(1, int((end - n).total_seconds()))

    def _audit(self, actor: str, action: str, tenant: str = "", key_prefix: str = "", **detail) -> None:
        self._db.execute(
            "INSERT INTO audit_log (ts, actor, action, tenant, key_prefix, detail) VALUES (?,?,?,?,?,?)",
            (self._ts(), actor, action, tenant, key_prefix, json.dumps(detail, sort_keys=True)))

    def _tenant_row(self, name: str) -> sqlite3.Row:
        row = self._db.execute("SELECT * FROM tenants WHERE name=?", (name,)).fetchone()
        if row is None:
            raise TenancyError(f"No tenant named {name!r}.")
        return row

    @staticmethod
    def _quota(value, label: str) -> int:
        if not isinstance(value, int) or isinstance(value, bool) or value < 0:
            raise TenancyError(f"{label} must be a whole number, 0 or more (0 means unlimited).")
        return value

    # ---- admin --------------------------------------------------------------------------

    def create_tenant(self, name: str, actor: str, per_minute: int = DEFAULT_PER_MINUTE,
                      per_month: int = DEFAULT_PER_MONTH) -> Tenant:
        name = " ".join((name or "").split())
        if not name or len(name) > 80:
            raise TenancyError("A tenant needs a name of 1 to 80 characters.")
        pm, mo = self._quota(per_minute, "per-minute quota"), self._quota(per_month, "per-month quota")
        with self._lock:
            try:
                cur = self._db.execute("INSERT INTO tenants (name, per_minute, per_month, created_at) VALUES (?,?,?,?)",
                                       (name, pm, mo, self._ts()))
            except sqlite3.IntegrityError:
                raise TenancyError(f"A tenant named {name!r} already exists.") from None
            self._audit(actor, "tenant.create", name, per_minute=pm, per_month=mo)
            return Tenant(cur.lastrowid, name, pm, mo)

    def list_tenants(self) -> list[dict]:
        with self._lock:
            rows = self._db.execute(
                "SELECT t.*, (SELECT COUNT(*) FROM api_keys k WHERE k.tenant_id=t.id AND k.revoked_at IS NULL) AS active_keys,"
                " COALESCE((SELECT n FROM quota_months q WHERE q.tenant_id=t.id AND q.month=?),0) AS month_used"
                " FROM tenants t ORDER BY t.name", (self.month(),)).fetchall()
        return [dict(r) for r in rows]

    def set_quota(self, name: str, actor: str, per_minute: int | None = None, per_month: int | None = None) -> Tenant:
        if per_minute is None and per_month is None:
            raise TenancyError("Give --per-minute, --per-month or both.")
        with self._lock:
            row = self._tenant_row(name)
            pm = row["per_minute"] if per_minute is None else self._quota(per_minute, "per-minute quota")
            mo = row["per_month"] if per_month is None else self._quota(per_month, "per-month quota")
            self._db.execute("UPDATE tenants SET per_minute=?, per_month=? WHERE id=?", (pm, mo, row["id"]))
            self._audit(actor, "quota.set", name, old_per_minute=row["per_minute"], old_per_month=row["per_month"],
                        per_minute=pm, per_month=mo)
            return Tenant(row["id"], name, pm, mo)

    def create_key(self, tenant: str, actor: str, label: str = "") -> tuple[str, str]:
        """Returns (full key, prefix). The full key is not recoverable afterwards."""
        label = " ".join((label or "").split())[:80]
        key = KEY_PREFIX + secrets.token_urlsafe(32)
        with self._lock:
            row = self._tenant_row(tenant)
            self._db.execute("INSERT INTO api_keys (tenant_id, prefix, key_hash, label, created_at) VALUES (?,?,?,?,?)",
                             (row["id"], key[:PREFIX_LEN], self._hash(key), label, self._ts()))
            self._audit(actor, "key.create", tenant, key[:PREFIX_LEN], label=label)
        return key, key[:PREFIX_LEN]

    def revoke_key(self, prefix: str, actor: str) -> int:
        """Revoke every active key with this prefix. Returns how many."""
        with self._lock:
            rows = self._db.execute(
                "SELECT k.id, t.name FROM api_keys k JOIN tenants t ON t.id=k.tenant_id "
                "WHERE k.prefix=? AND k.revoked_at IS NULL", (prefix,)).fetchall()
            if not rows:
                raise TenancyError(f"No active key with prefix {prefix!r}.")
            for r in rows:
                self._db.execute("UPDATE api_keys SET revoked_at=? WHERE id=?", (self._ts(), r["id"]))
                self._audit(actor, "key.revoke", r["name"], prefix)
            return len(rows)

    def list_keys(self, tenant: str | None = None) -> list[dict]:
        sql = ("SELECT t.name AS tenant, k.prefix, k.label, k.created_at, k.revoked_at FROM api_keys k "
               "JOIN tenants t ON t.id=k.tenant_id")
        args: tuple = ()
        if tenant:
            sql, args = sql + " WHERE t.name=?", (tenant,)
        with self._lock:
            if tenant:
                self._tenant_row(tenant)
            return [dict(r) for r in self._db.execute(sql + " ORDER BY k.id", args).fetchall()]

    def audit_entries(self, limit: int = 100) -> list[dict]:
        with self._lock:
            rows = self._db.execute("SELECT * FROM audit_log ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        return [dict(r) for r in rows]

    def usage_rows(self, start: str, end: str, tenant: str | None = None) -> list[dict]:
        """Daily counts, start and end inclusive (YYYY-MM-DD)."""
        for d in (start, end):
            try:
                date.fromisoformat(d)
            except ValueError:
                raise TenancyError("Dates must look like 2026-01-31.") from None
        sql = ("SELECT u.day, t.name AS tenant, u.input_type, u.verdict, u.n FROM usage_daily u "
               "JOIN tenants t ON t.id=u.tenant_id WHERE u.day>=? AND u.day<=?")
        args: list = [start, end]
        if tenant:
            sql += " AND t.name=?"
            args.append(tenant)
        with self._lock:
            if tenant:
                self._tenant_row(tenant)
            return [dict(r) for r in self._db.execute(sql + " ORDER BY u.day, t.name, u.input_type, u.verdict", args)]

    def log_admin(self, actor: str, action: str, **detail) -> None:
        with self._lock:
            self._audit(actor, action, **detail)

    # ---- request path -------------------------------------------------------------------

    def lookup_key(self, key: str) -> Tenant | None:
        """The tenant for an active key, or None for unknown or revoked keys."""
        if not key.startswith(KEY_PREFIX) or len(key) > 200:
            return None
        with self._lock:
            row = self._db.execute(
                "SELECT t.id, t.name, t.per_minute, t.per_month, k.prefix FROM api_keys k "
                "JOIN tenants t ON t.id=k.tenant_id WHERE k.key_hash=? AND k.revoked_at IS NULL",
                (self._hash(key),)).fetchone()
        return Tenant(row["id"], row["name"], row["per_minute"], row["per_month"], row["prefix"]) if row else None

    def consume_month(self, tenant: Tenant) -> bool:
        """Count one check against this month's quota. False (and nothing counted) when it is used up."""
        month = self.month()
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                row = self._db.execute("SELECT per_month FROM tenants WHERE id=?", (tenant.id,)).fetchone()
                limit = row["per_month"] if row else tenant.per_month
                used = self._db.execute("SELECT n FROM quota_months WHERE tenant_id=? AND month=?",
                                        (tenant.id, month)).fetchone()
                if limit and used and used["n"] >= limit:
                    self._db.execute("COMMIT")
                    return False
                self._db.execute(
                    "INSERT INTO quota_months VALUES (?,?,1) ON CONFLICT(tenant_id, month) DO UPDATE SET n=n+1",
                    (tenant.id, month))
                self._db.execute("COMMIT")
                return True
            except BaseException:
                self._db.execute("ROLLBACK")
                raise

    def refund_month(self, tenant: Tenant) -> None:
        """Give back one check that was counted but never run (the server was busy)."""
        with self._lock:
            self._db.execute("UPDATE quota_months SET n=n-1 WHERE tenant_id=? AND month=? AND n>0",
                             (tenant.id, self.month()))

    def month_used(self, tenant_id: int) -> int:
        with self._lock:
            row = self._db.execute("SELECT n FROM quota_months WHERE tenant_id=? AND month=?",
                                   (tenant_id, self.month())).fetchone()
        return row["n"] if row else 0

    def current_quota(self, tenant_id: int) -> tuple[int, int]:
        with self._lock:
            row = self._db.execute("SELECT per_minute, per_month FROM tenants WHERE id=?", (tenant_id,)).fetchone()
        return (row["per_minute"], row["per_month"]) if row else (0, 0)

    def record(self, tenant_id: int, input_type: str, verdict: str) -> None:
        """One finished check. Only two short labels from fixed lists are ever written."""
        if input_type not in INPUT_TYPES:
            input_type = "text"
        if verdict not in VERDICTS:
            verdict = "error"
        with self._lock:
            self._db.execute(
                "INSERT INTO usage_daily VALUES (?,?,?,?,1) ON CONFLICT(tenant_id, day, input_type, verdict) "
                "DO UPDATE SET n=n+1", (tenant_id, self.today(), input_type, verdict))


def month_bounds(today: str) -> tuple[str, str]:
    d = date.fromisoformat(today)
    return d.replace(day=1).isoformat(), d.replace(day=monthrange(d.year, d.month)[1]).isoformat()
