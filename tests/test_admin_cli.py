"""The admin command line: tenants, keys, quotas, usage CSV, audit."""

from __future__ import annotations

import csv
import io

from scamguard.admin import run
from scamguard.api.tenancy import TenantStore


def cli(db, *argv, actor="ops"):
    out, err = io.StringIO(), io.StringIO()
    code = run(["--db", str(db), "--actor", actor, *argv], out, err)
    return code, out.getvalue(), err.getvalue()


def test_full_flow(tmp_path):
    db = tmp_path / "a.db"
    assert cli(db, "tenant", "create", "Acme Bank", "--per-minute", "5", "--per-month", "9")[0] == 0
    code, out, err = cli(db, "key", "create", "Acme Bank", "--label", "prod")
    key = out.strip()
    assert code == 0 and key.startswith("fg_live_") and key not in err
    rows = list(csv.DictReader(io.StringIO(cli(db, "key", "list")[1])))
    assert rows[0]["prefix"] == key[:12] and rows[0]["label"] == "prod" and key not in cli(db, "key", "list")[1]
    assert cli(db, "quota", "set", "Acme Bank", "--per-month", "50")[0] == 0
    t = list(csv.DictReader(io.StringIO(cli(db, "tenant", "list")[1])))[0]
    assert (t["name"], t["per_minute"], t["per_month"], t["active_keys"]) == ("Acme Bank", "5", "50", "1")
    assert cli(db, "key", "revoke", key[:12])[1].startswith("Revoked 1")
    assert list(csv.DictReader(io.StringIO(cli(db, "key", "list", "Acme Bank")[1])))[0]["revoked_at"]
    audit = list(csv.DictReader(io.StringIO(cli(db, "audit", "list")[1])))
    assert {r["action"] for r in audit} >= {"tenant.create", "key.create", "quota.set", "key.revoke"}
    assert all(r["actor"] == "ops" for r in audit)


def test_usage_report_csv_with_range_and_tenant_filter(tmp_path):
    db = tmp_path / "u.db"
    cli(db, "tenant", "create", "A")
    cli(db, "tenant", "create", "B")
    store = TenantStore(str(db))
    ids = {t["name"]: t["id"] for t in store.list_tenants()}
    store.record(ids["A"], "text", "suspicious")
    store.record(ids["B"], "pdf", "likely_scam")
    store.close()
    today = TenantStore(str(db)).today()
    code, out, _ = cli(db, "usage", "report", "--from", today, "--to", today)
    rows = list(csv.DictReader(io.StringIO(out)))
    assert code == 0 and [(r["tenant"], r["input_type"], r["verdict"], r["n"]) for r in rows] == [
        ("A", "text", "suspicious", "1"), ("B", "pdf", "likely_scam", "1")]
    only_b = list(csv.DictReader(io.StringIO(cli(db, "usage", "report", "--tenant", "B")[1])))
    assert [r["tenant"] for r in only_b] == ["B"]
    assert cli(db, "usage", "report", "--from", "2001-01-01", "--to", "2001-01-02")[1].strip() == "day,tenant,input_type,verdict,n"
    assert any(r["action"] == "usage.report" for r in csv.DictReader(io.StringIO(cli(db, "audit", "list")[1])))


def test_errors_exit_non_zero_without_traceback(tmp_path):
    db = tmp_path / "e.db"
    for argv in (("key", "create", "nobody"), ("key", "revoke", "fg_live_zzzz"), ("quota", "set", "nobody", "--per-month", "1"),
                 ("tenant", "create", "A", "--per-month", "-1"), ("usage", "report", "--from", "bad")):
        code, out, err = cli(db, *argv)
        assert code == 1 and err.startswith("Error:") and out == ""
    cli(db, "tenant", "create", "A")
    assert cli(db, "tenant", "create", "A")[0] == 1
    assert cli(db, "quota", "set", "A")[0] == 1


def test_db_from_environment(tmp_path, monkeypatch):
    monkeypatch.setenv("FG_TENANTS_DB", str(tmp_path / "env.db"))
    monkeypatch.setenv("FG_ADMIN_ACTOR", "from-env")
    out = io.StringIO()
    assert run(["tenant", "create", "Z"], out, io.StringIO()) == 0
    assert TenantStore(str(tmp_path / "env.db")).audit_entries()[0]["actor"] == "from-env"
