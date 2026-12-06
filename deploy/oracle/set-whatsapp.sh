#!/usr/bin/env bash
# Turn on the WhatsApp bot on an Oracle VM set up with setup.sh.
# Asks for the four WhatsApp values (secrets are not shown while you type),
# writes them to ~/familyguard.env and restarts the app.
#
#   cd ~/familyguard && git pull && bash deploy/oracle/set-whatsapp.sh
set -euo pipefail

ENV_FILE="${ENV_FILE:-$HOME/familyguard.env}"
[ -f "$ENV_FILE" ] || { echo "$ENV_FILE not found. Run setup.sh first." >&2; exit 1; }

read -r -p "Phone number ID: " PHONE_ID
read -r -s -p "Access token (hidden): " ACCESS; echo
read -r -s -p "App secret (hidden): " SECRET; echo
read -r -p "Verify token (any word you choose; you will paste it in Meta too): " VERIFY

for v in PHONE_ID ACCESS SECRET VERIFY; do
  [ -n "${!v}" ] || { echo "$v is empty, nothing changed." >&2; exit 1; }
done

tmp="$(mktemp)"
grep -Ev '^[[:space:]]*(FG_WHATSAPP|WHATSAPP_PHONE_NUMBER_ID|WHATSAPP_ACCESS_TOKEN|WHATSAPP_APP_SECRET|WHATSAPP_VERIFY_TOKEN)=' "$ENV_FILE" > "$tmp" || true
{
  echo "WHATSAPP_PHONE_NUMBER_ID=$PHONE_ID"
  echo "WHATSAPP_ACCESS_TOKEN=$ACCESS"
  echo "WHATSAPP_APP_SECRET=$SECRET"
  echo "WHATSAPP_VERIFY_TOKEN=$VERIFY"
} >> "$tmp"
install -m 600 "$tmp" "$ENV_FILE"
rm -f "$tmp"

echo "Saved. Restarting Family Guard..."
cd "$(dirname "${BASH_SOURCE[0]}")/../.."
bash deploy/oracle/setup.sh
