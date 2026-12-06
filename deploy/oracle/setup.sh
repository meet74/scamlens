#!/usr/bin/env bash
# One-time (and safe to repeat) setup of a fresh Ubuntu 22.04 / 24.04 VM.
# Run as your normal sudo user, not as root:
#
#   bash deploy/oracle/setup.sh
#
# It reads your settings from ~/familyguard.env (override with ENV_FILE=...).
# The file must exist before you run this; see deploy/oracle.md. No secret is
# written in this script, and none is printed.
set -euo pipefail

if [ "$(id -u)" -eq 0 ]; then
  echo "Run this as your normal user (it uses sudo itself), not as root." >&2
  exit 1
fi

ENV_FILE="${ENV_FILE:-$HOME/familyguard.env}"
REPO_URL="${REPO_URL:-https://github.com/meet74/scamlens.git}"
BRANCH="${BRANCH:-main}"
REBOOT_TIME="${REBOOT_TIME:-21:00}"   # server clock is UTC; 21:00 UTC is 02:30 in India, 16:00 in Toronto (winter)
SWAP_GB="${SWAP_GB:-2}"

say() { printf '\n== %s\n' "$*"; }

# ---- 0. Settings file -------------------------------------------------------
[ -f "$ENV_FILE" ] || { echo "Settings file $ENV_FILE not found. Create it first (deploy/oracle.md, step 6)." >&2; exit 1; }
has_var() { grep -Eq "^[[:space:]]*$1=.+" "$ENV_FILE"; }
need=(DOMAIN)
if ! grep -Eqi '^[[:space:]]*FG_WHATSAPP=(false|0|no|off)' "$ENV_FILE"; then
  need+=(WHATSAPP_VERIFY_TOKEN WHATSAPP_APP_SECRET WHATSAPP_ACCESS_TOKEN WHATSAPP_PHONE_NUMBER_ID)
fi
for v in "${need[@]}"; do
  has_var "$v" || { echo "$ENV_FILE is missing $v" >&2; exit 1; }
done

# ---- 1. Packages ------------------------------------------------------------
say "Base packages"
sudo apt-get update -y
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y \
  ca-certificates curl gnupg git sqlite3 fail2ban unattended-upgrades cron

# ---- 2. Docker from the official repository ---------------------------------
if ! command -v docker >/dev/null 2>&1 || ! docker compose version >/dev/null 2>&1; then
  say "Docker"
  sudo install -m 0755 -d /etc/apt/keyrings
  sudo curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc
  sudo chmod a+r /etc/apt/keyrings/docker.asc
  . /etc/os-release
  echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/ubuntu ${UBUNTU_CODENAME:-$VERSION_CODENAME} stable" \
    | sudo tee /etc/apt/sources.list.d/docker.list >/dev/null
  sudo apt-get update -y
  sudo DEBIAN_FRONTEND=noninteractive apt-get install -y \
    docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
fi
sudo systemctl enable --now docker

# ---- 3. Security updates, automatic reboot at a quiet hour -------------------
say "Unattended security updates (reboot at $REBOOT_TIME UTC when needed)"
sudo tee /etc/apt/apt.conf.d/20auto-upgrades >/dev/null <<'CONF'
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
CONF
# Ubuntu's default origins are the security pockets only; we do not add -updates or Docker.
sudo tee /etc/apt/apt.conf.d/52familyguard-unattended >/dev/null <<CONF
Unattended-Upgrade::Automatic-Reboot "true";
Unattended-Upgrade::Automatic-Reboot-WithUsers "true";
Unattended-Upgrade::Automatic-Reboot-Time "$REBOOT_TIME";
CONF
sudo systemctl enable --now unattended-upgrades

# ---- 4. OS firewall ----------------------------------------------------------
# Oracle's Ubuntu images ship iptables rules that end with a REJECT for everything
# except SSH. Insert ACCEPT rules for 80 and 443 BEFORE that REJECT, then save them
# so they survive a reboot. Re-running adds nothing twice.
say "Firewall: open 80 and 443"
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y iptables-persistent netfilter-persistent
open_port() {  # $1 = iptables or ip6tables, $2 = port, $3 = proto
  local ipt="$1" port="$2" proto="${3:-tcp}"
  command -v "$ipt" >/dev/null 2>&1 || return 0
  sudo "$ipt" -C INPUT -p "$proto" --dport "$port" -m conntrack --ctstate NEW -j ACCEPT 2>/dev/null && return 0
  local n
  n="$(sudo "$ipt" -L INPUT --line-numbers -n | awk '$2=="REJECT"{print $1; exit}')"
  if [ -n "$n" ]; then
    sudo "$ipt" -I INPUT "$n" -p "$proto" --dport "$port" -m conntrack --ctstate NEW -j ACCEPT
  else
    sudo "$ipt" -A INPUT -p "$proto" --dport "$port" -m conntrack --ctstate NEW -j ACCEPT
  fi
}
for ipt in iptables ip6tables; do
  open_port "$ipt" 80 tcp
  open_port "$ipt" 443 tcp
  open_port "$ipt" 443 udp   # HTTP/3
done
sudo netfilter-persistent save

# ---- 5. SSH: keys only, and fail2ban ----------------------------------------
say "SSH hardening and fail2ban"
if grep -qs '^ssh-' "$HOME/.ssh/authorized_keys" 2>/dev/null; then
  # 00- so it is read before other drop-in files (the first value wins).
  sudo tee /etc/ssh/sshd_config.d/00-familyguard.conf >/dev/null <<'CONF'
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin no
CONF
  if sudo sshd -t; then
    sudo systemctl reload ssh 2>/dev/null || sudo systemctl reload sshd
  else
    echo "sshd config check failed; removing the hardening file" >&2
    sudo rm -f /etc/ssh/sshd_config.d/00-familyguard.conf
  fi
else
  echo "No SSH key found in ~/.ssh/authorized_keys, so password login was left alone." >&2
fi
sudo tee /etc/fail2ban/jail.d/familyguard.local >/dev/null <<'CONF'
[sshd]
enabled = true
maxretry = 5
bantime = 1h
CONF
sudo systemctl enable --now fail2ban
sudo systemctl restart fail2ban

# ---- 6. Swap file -----------------------------------------------------------
if ! swapon --show=NAME --noheadings | grep -q '^/swapfile$'; then
  say "Swap file (${SWAP_GB} GB)"
  if [ ! -f /swapfile ]; then
    sudo fallocate -l "${SWAP_GB}G" /swapfile
    sudo chmod 600 /swapfile
    sudo mkswap /swapfile
  fi
  sudo swapon /swapfile
fi
grep -q '^/swapfile ' /etc/fstab || echo '/swapfile none swap sw 0 0' | sudo tee -a /etc/fstab >/dev/null

# ---- 7. Code ----------------------------------------------------------------
say "Code"
SCRIPT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
if [ -d "$SCRIPT_ROOT/.git" ]; then
  APP_DIR="$SCRIPT_ROOT"
else
  APP_DIR="${APP_DIR:-/opt/familyguard}"
  if [ ! -d "$APP_DIR/.git" ]; then
    sudo mkdir -p "$APP_DIR"
    sudo chown "$USER":"$USER" "$APP_DIR"
    git clone --branch "$BRANCH" "$REPO_URL" "$APP_DIR"
  fi
fi
git -C "$APP_DIR" pull --ff-only || echo "git pull skipped (local changes or no network); using what is there." >&2
install -m 600 "$ENV_FILE" "$APP_DIR/.env"

# ---- 8. Start ---------------------------------------------------------------
say "Starting the containers (the first build takes several minutes)"
cd "$APP_DIR"
sudo docker compose --env-file .env -f deploy/oracle/docker-compose.yml up -d --build

# ---- 9. Nightly database backup ---------------------------------------------
say "Nightly backup at 03:15"
chmod +x "$APP_DIR/deploy/oracle/backup.sh"
echo "15 3 * * * root $APP_DIR/deploy/oracle/backup.sh >> /var/log/familyguard-backup.log 2>&1" \
  | sudo tee /etc/cron.d/familyguard-backup >/dev/null
sudo chmod 644 /etc/cron.d/familyguard-backup

DOMAIN_VALUE="$(grep -E '^[[:space:]]*DOMAIN=' "$ENV_FILE" | tail -1 | cut -d= -f2- | tr -d "\"' ")"
say "Done. Check https://${DOMAIN_VALUE}/healthz in a minute or two (DNS must already point here)."
sudo docker compose --env-file .env -f deploy/oracle/docker-compose.yml ps
