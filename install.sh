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
if [ -d /etc/interactivesudo ]; then
  sudo install -d -m 0750 /etc/safeapproval
  for f in config.json api_key approve_psk; do
    if [ -f "/etc/interactivesudo/$f" ] && [ ! -f "/etc/safeapproval/$f" ]; then
      sudo cp -p "/etc/interactivesudo/$f" "/etc/safeapproval/$f"
      case "$f" in config.json)
        sudo sed -i 's/interactivesudo/safeapproval/g' \
          /etc/safeapproval/config.json ;;
      esac
      echo "  migrated /etc/interactivesudo/$f"
    fi
  done
fi
if [ -f /var/lib/interactivesudo/history.jsonl ] \
   && [ ! -f /var/lib/safeapproval/history.jsonl ]; then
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
if [ ! -f /etc/safeapproval/config.json ]; then
  sudo install -m 0640 "$DIR/daemon_config.example.json" /etc/safeapproval/config.json
  echo "  created /etc/safeapproval/config.json — review it (sudoedit)"
fi
if [ ! -f /etc/safeapproval/api_key ]; then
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
