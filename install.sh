#!/usr/bin/env bash
# Install/upgrade the root daemon. This is a deliberate HUMAN sudo action:
# run it yourself in a terminal. The agent must never run this.
set -euo pipefail
DIR="$(cd "$(dirname "$0")" && pwd)"
test -f "$DIR/mcp_server.py" || { echo "run from the project dir"; exit 1; }

echo "→ deploying daemon code (root-owned, so the agent cannot tamper with it)"
sudo install -d -m 0755 /usr/local/lib/safeapproval
sudo install -m 0755 "$DIR/mcp_server.py" /usr/local/lib/safeapproval/mcp_server.py
sudo install -m 0755 "$DIR/approve_client.py" /usr/local/lib/safeapproval/approve_client.py
sudo install -m 0644 "$DIR/safeapproval_client.py" /usr/local/lib/safeapproval/safeapproval_client.py
echo "  (safeapproval_client.py: other MCP servers import this to integrate"
echo "   approvals + the secret relay — add its dir to their sys.path)"

echo "→ migration from the pre-rename install (InteractiveSudo)"
if [ -e /etc/systemd/system/interactivesudo.service ]; then
  sudo systemctl stop interactivesudo >/dev/null 2>&1 || true
  sudo systemctl disable interactivesudo >/dev/null 2>&1 || true
  sudo rm -f /etc/systemd/system/interactivesudo.service
  sudo systemctl daemon-reload
  echo "  stopped + removed the old interactivesudo unit"
fi
if sudo test -d /etc/interactivesudo; then
  sudo install -d -m 0750 /etc/safeapproval
  for f in config.json api_key approve_psk; do
    old="/etc/interactivesudo/$f"
    new="/etc/safeapproval/$f"
    sudo test -f "$old" || continue   # /etc dirs are 0750 root → sudo test
    take=0
    if ! sudo test -s "$new"; then
      take=1   # missing or empty at the new location
    elif [ "$f" = "config.json" ] \
         && sudo cmp -s "$new" "$DIR/daemon_config.example.json"; then
      take=1   # untouched example auto-created by an earlier run → replace
    fi
    if [ "$take" = "1" ]; then
      sudo cp -p "$old" "$new"
      if [ "$f" = "config.json" ]; then
        sudo sed -i 's/interactivesudo/safeapproval/g' "$new"
      fi
      echo "  migrated $old → $new"
    else
      echo "  keeping existing $new"
    fi
  done
fi
if sudo test -f /var/lib/interactivesudo/history.jsonl \
   && ! sudo test -f /var/lib/safeapproval/history.jsonl; then
  sudo install -d -m 0700 /var/lib/safeapproval
  sudo cp -p /var/lib/interactivesudo/history.jsonl \
    /var/lib/safeapproval/history.jsonl
  echo "  migrated history (state dir)"
fi
echo "  (old dirs /etc/interactivesudo + /var/lib/interactivesudo are kept"
echo "   untouched — remove manually once the new daemon works)"

echo "→ password verifier (small PAM helper, compiled from pam_check.c)"
if command -v gcc >/dev/null 2>&1 && [ -f /usr/include/security/pam_appl.h ]; then
  sudo gcc -O2 -Wall -o /usr/local/lib/safeapproval/pam_check "$DIR/pam_check.c" -lpam
  sudo chmod 0755 /usr/local/lib/safeapproval/pam_check
  echo "  built pam_check"
else
  echo "  !! need gcc + libpam-dev to build pam_check — install then re-run:"
  echo "     sudo apt-get install -y gcc libpam-dev"
  exit 1
fi

echo "→ config + api key in /etc/safeapproval (created once, then preserved)"
sudo install -d -m 0750 /etc/safeapproval
# NB: /etc/safeapproval is 0750 root → plain [ -f ] as the user cannot see
# into it and would wrongly treat everything as missing. Always sudo test.
if ! sudo test -f /etc/safeapproval/config.json; then
  sudo install -m 0640 "$DIR/daemon_config.example.json" /etc/safeapproval/config.json
  echo "  created /etc/safeapproval/config.json — review it (sudoedit)"
fi
if ! sudo test -s /etc/safeapproval/api_key; then
  if [ -f "$DIR/secrets/api_key" ]; then
    sudo install -m 0600 "$DIR/secrets/api_key" /etc/safeapproval/api_key
    echo "  imported secrets/api_key → /etc/safeapproval/api_key"
    echo "  now DELETE the project copy (it may be in backups/sync): rm secrets/api_key"
    echo "  and rotate the key in MatrixWebhooker, then update the /etc copy."
  else
    echo "  !! no secrets/api_key found — put the webhooker bot key there:"
    echo "     sudo install -m 0600 /dev/null /etc/safeapproval/api_key && sudoedit /etc/safeapproval/api_key"
  fi
fi

echo "→ systemd unit"
if [ -f "$DIR/secrets/approve_psk" ]; then
  sudo install -m 0600 "$DIR/secrets/approve_psk" /etc/safeapproval/approve_psk
  echo "  imported secrets/approve_psk → /etc/safeapproval/approve_psk"
  echo "  now DELETE the project copy: rm secrets/approve_psk"
fi
sudo install -m 0644 "$DIR/safeapproval.service" /etc/systemd/system/safeapproval.service
sudo systemctl daemon-reload
sudo systemctl enable safeapproval
sudo systemctl restart safeapproval
sleep 1
systemctl is-active safeapproval && echo "✓ daemon running" || {
  echo "✗ daemon failed to start:"; sudo journalctl -u safeapproval -n 20 --no-pager; exit 1; }
