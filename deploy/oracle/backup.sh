#!/usr/bin/env bash
# Nightly copy of the small databases. Run as root (cron does, see setup.sh).
#
# tenants.db holds only usage counts and hashed API keys. feedback.db holds only the
# "Was this right?" answers (verdict, kind of scam, language, channel, country, warning-sign
# names, yes/no, day). Neither holds message content, so these copies are small and carry
# nothing a customer or a visitor wrote.
#
# Uses sqlite3 .backup, which is safe while the app is running. Never plain cp.
set -euo pipefail

VOLUME="${FG_DATA_VOLUME:-familyguard_data}"
DEST="${FG_BACKUP_DIR:-/var/backups/familyguard}"
KEEP_DAYS="${FG_BACKUP_DAYS:-7}"

src_dir="$(docker volume inspect "$VOLUME" --format '{{.Mountpoint}}')"

umask 077
mkdir -p "$DEST"
stamp="$(date -u +%Y%m%d-%H%M%S)"
status=0

for name in tenants feedback; do
  src="$src_dir/$name.db"
  if [ ! -f "$src" ]; then
    echo "backup: $src not found yet, nothing to do" >&2
    continue
  fi
  tmp="$DEST/$name-$stamp.db"
  sqlite3 "$src" ".backup '$tmp'"
  if [ "$(sqlite3 "$tmp" 'PRAGMA integrity_check;')" != "ok" ]; then
    echo "backup: integrity check failed, removing $tmp" >&2
    rm -f "$tmp"
    status=1
    continue
  fi
  gzip -f "$tmp"
  # Keep the last KEEP_DAYS days.
  find "$DEST" -maxdepth 1 -name "$name-*.db.gz" -mtime +"$((KEEP_DAYS - 1))" -delete
  echo "backup: wrote $tmp.gz"
done
exit "$status"
