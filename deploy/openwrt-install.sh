#!/bin/sh
set -eu

usage() {
    echo "Usage: SMART_FEC_KEY_ID=1 SMART_FEC_KEY=... $0 <binary> <server-ip:port> [rate-mbps]" >&2
    exit 2
}

[ "$(id -u)" = 0 ] || { echo "Run as root" >&2; exit 1; }
[ "$#" -ge 2 ] || usage
[ -n "${SMART_FEC_KEY:-}" ] || { echo "SMART_FEC_KEY is required" >&2; exit 1; }
case "$SMART_FEC_KEY" in *[[:space:]]*) echo "SMART_FEC_KEY must not contain whitespace" >&2; exit 1;; esac
SMART_FEC_KEY_ID=${SMART_FEC_KEY_ID:-1}
case "$SMART_FEC_KEY_ID" in 0|*[!0-9]*) echo "SMART_FEC_KEY_ID must be a non-zero integer" >&2; exit 1;; esac

binary=$1
server=$2
rate=${3:-30}
listen=${SMART_FEC_LISTEN:-127.0.0.1:3333}

[ -f "$binary" ] || { echo "Binary not found: $binary" >&2; exit 1; }
case "$rate" in *[!0-9.]*|'') echo "Invalid rate: $rate" >&2; exit 1;; esac

backup=/root/smart-fec-backup-$(date +%Y%m%d-%H%M%S)
mkdir -p "$backup"
[ ! -e /usr/bin/smart-fec-tunnel ] || cp -a /usr/bin/smart-fec-tunnel "$backup/"
[ ! -e /etc/smart-fec/client.toml ] || cp -a /etc/smart-fec/client.toml "$backup/"
[ ! -e /etc/init.d/smart-fec-client ] || cp -a /etc/init.d/smart-fec-client "$backup/"

cp "$binary" /usr/bin/smart-fec-tunnel
chmod 0755 /usr/bin/smart-fec-tunnel
mkdir -p /etc/smart-fec
umask 077

cat > /etc/smart-fec/client.toml <<EOF
listen = "$listen"
server = "$server"
key_id = $SMART_FEC_KEY_ID
key = "$SMART_FEC_KEY"
rate_mbps = $rate
flush_ms = 5
EOF
chmod 0600 /etc/smart-fec/client.toml

/usr/bin/smart-fec-tunnel client --config /etc/smart-fec/client.toml --check

cat > /etc/init.d/smart-fec-client <<'EOF'
#!/bin/sh /etc/rc.common
USE_PROCD=1
START=96
STOP=10

start_service() {
    procd_open_instance
    procd_set_param command /usr/bin/smart-fec-tunnel client --config /etc/smart-fec/client.toml
    procd_set_param env RUST_LOG=info
    procd_set_param respawn 3600 5 5
    procd_set_param stdout 1
    procd_set_param stderr 1
    procd_close_instance
}
EOF
chmod 0755 /etc/init.d/smart-fec-client
/bin/sh -n /etc/init.d/smart-fec-client
/etc/init.d/smart-fec-client enable
/etc/init.d/smart-fec-client restart
sleep 2
/etc/init.d/smart-fec-client status | grep -q running
echo "Installed successfully. Backup: $backup"
