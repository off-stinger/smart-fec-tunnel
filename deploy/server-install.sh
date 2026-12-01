#!/bin/sh
set -eu

usage() {
    echo "Usage: SMART_FEC_KEY_ID=1 SMART_FEC_KEY=... $0 <binary> [rate-mbps] [upstream]" >&2
    exit 2
}

[ "$(id -u)" = 0 ] || { echo "Run as root" >&2; exit 1; }
[ "$#" -ge 1 ] || usage
[ -n "${SMART_FEC_KEY:-}" ] || { echo "SMART_FEC_KEY is required" >&2; exit 1; }
case "$SMART_FEC_KEY" in *[[:space:]]*) echo "SMART_FEC_KEY must not contain whitespace" >&2; exit 1;; esac
SMART_FEC_KEY_ID=${SMART_FEC_KEY_ID:-1}
case "$SMART_FEC_KEY_ID" in 0|*[!0-9]*) echo "SMART_FEC_KEY_ID must be a non-zero integer" >&2; exit 1;; esac

binary=$1
rate=${2:-30}
upstream=${3:-127.0.0.1:4443}
listen=${SMART_FEC_LISTEN:-0.0.0.0:443}

[ -f "$binary" ] || { echo "Binary not found: $binary" >&2; exit 1; }
case "$rate" in *[!0-9.]*|'') echo "Invalid rate: $rate" >&2; exit 1;; esac

backup=/root/smart-fec-backup-$(date +%Y%m%d-%H%M%S)
mkdir -p "$backup"
[ ! -e /usr/local/bin/smart-fec-tunnel ] || cp -a /usr/local/bin/smart-fec-tunnel "$backup/"
[ ! -e /etc/smart-fec/server.toml ] || cp -a /etc/smart-fec/server.toml "$backup/"
[ ! -e /etc/smart-fec/server.keys ] || cp -a /etc/smart-fec/server.keys "$backup/"
[ ! -e /etc/systemd/system/smart-fec-server.service ] || cp -a /etc/systemd/system/smart-fec-server.service "$backup/"

install -m 0755 "$binary" /usr/local/bin/smart-fec-tunnel
mkdir -p /etc/smart-fec
umask 077

keyring_tmp=/etc/smart-fec/server.keys.new
if [ -f /etc/smart-fec/server.keys ]; then
    awk -v id="$SMART_FEC_KEY_ID" '$1 != id' /etc/smart-fec/server.keys > "$keyring_tmp"
else
    : > "$keyring_tmp"
fi
printf '%s %s\n' "$SMART_FEC_KEY_ID" "$SMART_FEC_KEY" >> "$keyring_tmp"
chmod 0600 "$keyring_tmp"
mv "$keyring_tmp" /etc/smart-fec/server.keys

cat > /etc/smart-fec/server.toml <<EOF
listen = "$listen"
upstream = "$upstream"
keyring = "/etc/smart-fec/server.keys"
max_sessions = 1024
session_idle_secs = 120
rate_mbps = $rate
flush_ms = 5
EOF
chmod 0600 /etc/smart-fec/server.toml

/usr/local/bin/smart-fec-tunnel server --config /etc/smart-fec/server.toml --check

cat > /etc/systemd/system/smart-fec-server.service <<'EOF'
[Unit]
Description=Smart FEC Tunnel Server (UDP V3)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/local/bin/smart-fec-tunnel server --config /etc/smart-fec/server.toml
ExecReload=/bin/kill -HUP $MAINPID
Restart=always
RestartSec=2
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true

[Install]
WantedBy=multi-user.target
EOF

systemd-analyze verify /etc/systemd/system/smart-fec-server.service
systemctl daemon-reload
systemctl enable --now smart-fec-server
systemctl restart smart-fec-server
sleep 1
systemctl is-active --quiet smart-fec-server
echo "Installed successfully. Reload keyring anytime with: systemctl reload smart-fec-server"
echo "Backup: $backup"
