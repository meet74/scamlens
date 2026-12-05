"""Admin tool for tenants and API keys.

    python -m scamguard.admin tenant create "Acme Bank" --per-minute 120 --per-month 50000
    python -m scamguard.admin tenant list
    python -m scamguard.admin key create "Acme Bank" --label production
    python -m scamguard.admin key list ["Acme Bank"]
    python -m scamguard.admin key revoke fg_live_ab12
    python -m scamguard.admin quota set "Acme Bank" --per-month 100000
    python -m scamguard.admin usage report --from 2026-01-01 --to 2026-01-31 [--tenant "Acme Bank"]
    python -m scamguard.admin audit list

The database is --db, else FG_TENANTS_DB, else ./fg_tenants.db. Every change is written to
the audit log with who made it (--actor, else FG_ADMIN_ACTOR, else the login name).
Quota 0 means unlimited. Reports and lists go to stdout; a new key is printed once.
"""

from __future__ import annotations

import argparse
import csv
import getpass
import os
import sys

from .api.tenancy import TenancyError, TenantStore, month_bounds


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="python -m scamguard.admin", description=__doc__.split("\n")[0])
    p.add_argument("--db", help="database file (default: FG_TENANTS_DB or ./fg_tenants.db)")
    p.add_argument("--actor", help="who is making this change, for the audit log")
    sub = p.add_subparsers(dest="group", required=True)

    t = sub.add_parser("tenant").add_subparsers(dest="cmd", required=True)
    c = t.add_parser("create")
    c.add_argument("name")
    c.add_argument("--per-minute", type=int, default=60)
    c.add_argument("--per-month", type=int, default=10_000)
    t.add_parser("list")

    k = sub.add_parser("key").add_subparsers(dest="cmd", required=True)
    c = k.add_parser("create")
    c.add_argument("tenant")
    c.add_argument("--label", default="")
    c = k.add_parser("revoke")
    c.add_argument("prefix", help="the key prefix, like fg_live_ab12")
    c = k.add_parser("list")
    c.add_argument("tenant", nargs="?")

    q = sub.add_parser("quota").add_subparsers(dest="cmd", required=True)
    c = q.add_parser("set")
    c.add_argument("tenant")
    c.add_argument("--per-minute", type=int)
    c.add_argument("--per-month", type=int)

    u = sub.add_parser("usage").add_subparsers(dest="cmd", required=True)
    c = u.add_parser("report")
    c.add_argument("--from", dest="start", help="first day, YYYY-MM-DD (default: first of this month)")
    c.add_argument("--to", dest="end", help="last day, YYYY-MM-DD (default: end of this month)")
    c.add_argument("--tenant")

    a = sub.add_parser("audit").add_subparsers(dest="cmd", required=True)
    c = a.add_parser("list")
    c.add_argument("--limit", type=int, default=100)
    return p


def _table(rows: list[dict], columns: list[str], out) -> None:
    w = csv.writer(out, lineterminator="\n")
    w.writerow(columns)
    for r in rows:
        w.writerow([r.get(c) if r.get(c) is not None else "" for c in columns])


def run(argv: list[str], out=None, err=None) -> int:
    out, err = out or sys.stdout, err or sys.stderr
    args = _parser().parse_args(argv)
    actor = args.actor or os.getenv("FG_ADMIN_ACTOR") or getpass.getuser()
    store = TenantStore(args.db or os.getenv("FG_TENANTS_DB") or "fg_tenants.db")
    try:
        if (args.group, args.cmd) == ("tenant", "create"):
            t = store.create_tenant(args.name, actor, args.per_minute, args.per_month)
            print(f"Created tenant {t.name!r}: {t.per_minute}/minute, {t.per_month}/month (0 = unlimited).", file=out)
        elif (args.group, args.cmd) == ("tenant", "list"):
            _table(store.list_tenants(), ["name", "per_minute", "per_month", "month_used", "active_keys", "created_at"], out)
        elif (args.group, args.cmd) == ("key", "create"):
            key, prefix = store.create_key(args.tenant, actor, args.label)
            print(f"New key for {args.tenant!r} (prefix {prefix}). It is shown only now; store it safely:", file=err)
            print(key, file=out)
        elif (args.group, args.cmd) == ("key", "revoke"):
            n = store.revoke_key(args.prefix, actor)
            print(f"Revoked {n} key(s) with prefix {args.prefix}.", file=out)
        elif (args.group, args.cmd) == ("key", "list"):
            _table(store.list_keys(args.tenant), ["tenant", "prefix", "label", "created_at", "revoked_at"], out)
        elif (args.group, args.cmd) == ("quota", "set"):
            t = store.set_quota(args.tenant, actor, args.per_minute, args.per_month)
            print(f"{t.name!r} now has {t.per_minute}/minute, {t.per_month}/month (0 = unlimited).", file=out)
        elif (args.group, args.cmd) == ("usage", "report"):
            first, last = month_bounds(store.today())
            start, end = args.start or first, args.end or last
            rows = store.usage_rows(start, end, args.tenant)
            store.log_admin(actor, "usage.report", tenant=args.tenant or "", start=start, end=end)
            _table(rows, ["day", "tenant", "input_type", "verdict", "n"], out)
        elif (args.group, args.cmd) == ("audit", "list"):
            _table(store.audit_entries(args.limit), ["ts", "actor", "action", "tenant", "key_prefix", "detail"], out)
    except TenancyError as exc:
        print(f"Error: {exc}", file=err)
        return 1
    finally:
        store.close()
    return 0


def main() -> None:
    sys.exit(run(sys.argv[1:]))


if __name__ == "__main__":
    main()
