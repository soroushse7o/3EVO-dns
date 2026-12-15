#!/usr/bin/env bash
set -euo pipefail

APP_NAME="devdns"
INSTALL_DIR="/usr/local/${APP_NAME}"
DATA_DIR="/var/lib/${APP_NAME}"
CONFIG_DIR="/etc/${APP_NAME}"
ENV_FILE="/etc/${APP_NAME}/env"
SERVICE_NAME="${APP_NAME}.service"
MODE="install"
PURGE=0

if [ -z "${LISTEN:-}" ] && [ -f "$ENV_FILE" ]; then
  # shellcheck disable=SC1090
  . "$ENV_FILE"
fi
if [ -z "${LISTEN:-}" ]; then
  if [ -n "${ACME_DOMAIN:-}" ]; then LISTEN=0.0.0.0:8080; else LISTEN=127.0.0.1:8080; fi
fi
UPSTREAM="${UPSTREAM:-1.1.1.1:53,8.8.8.8:53}"
DOT_LISTEN="${DOT_LISTEN:-}"
DOQ_LISTEN="${DOQ_LISTEN:-}"
EXIT_LISTEN="${EXIT_LISTEN:-}"
EXIT_DEST_PORT="${EXIT_DEST_PORT:-443}"
PLAIN_DNS_LISTEN="${PLAIN_DNS_LISTEN:-}"
PLAIN_ALLOW_CIDRS="${PLAIN_ALLOW_CIDRS:-127.0.0.0/8,::1/128,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16}"
ACME_DOMAIN="${ACME_DOMAIN:-}"
ACME_EMAIL="${ACME_EMAIL:-}"
ACME_HTTP_LISTEN="${ACME_HTTP_LISTEN:-:80}"
ACME_TLS_LISTEN="${ACME_TLS_LISTEN:-:443}"
CF_API_TOKEN="${CF_API_TOKEN:-}"

usage() {
  cat <<EOF
Usage: sudo ./install.sh [options]

Install/restart device-dns as a systemd service.

Options:
  --rollback      Restore the previous binary and restart
  --uninstall      Stop/disable the service and remove unit/binary
  --purge          With --uninstall, also remove /var/lib/devdns and /etc/devdns
  -h, --help       Show this help

Environment:
  LISTEN           Listen address (default: 127.0.0.1:8080)
  UPSTREAM         Comma-separated upstreams (default: 1.1.1.1:53,8.8.8.8:53)
  DOT_LISTEN       Optional DoT TCP address, e.g. :853
  DOQ_LISTEN       Optional DoQ UDP address, e.g. :853
  ACME_DOMAIN      Optional ACME domain (requires ACME_EMAIL and ports 80/443)
  ACME_EMAIL       ACME account email
  ACME_HTTP_LISTEN ACME HTTP-01 listen address (default: :80)
  ACME_TLS_LISTEN  ACME HTTPS listen address (default: :443)
  CF_API_TOKEN     Cloudflare API token for DNS-01 ACME (scoped to Zone.DNS/Zone:Read)
EOF
}

for arg in "$@"; do
  case "$arg" in
    --rollback) MODE="rollback" ;;
    --uninstall) MODE="uninstall" ;;
    --purge) PURGE=1 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $arg" >&2; usage; exit 2 ;;
  esac
done

if [ "$(id -u)" -ne 0 ]; then
  echo "Run as root: sudo $0 $*" >&2
  exit 1
fi

if [ "$MODE" = "rollback" ]; then
  systemctl stop "$SERVICE_NAME" 2>/dev/null || true
  if [ ! -x "$INSTALL_DIR/devdns.prev" ]; then
    echo "No $INSTALL_DIR/devdns.prev found; nothing to roll back." >&2
    exit 1
  fi
  install -m 0755 "$INSTALL_DIR/devdns.prev" "$INSTALL_DIR/devdns"
  systemctl start "$SERVICE_NAME"
  echo "Rolled back to $INSTALL_DIR/devdns.prev"
  exit 0
fi

if [ "$MODE" = "uninstall" ]; then
  systemctl disable --now "$SERVICE_NAME" 2>/dev/null || true
  rm -f "/etc/systemd/system/${SERVICE_NAME}"
  systemctl daemon-reload
  rm -rf "$INSTALL_DIR"
  if [ "$PURGE" = "1" ]; then
    rm -rf "$DATA_DIR" "$CONFIG_DIR"
  fi
  echo "device-dns uninstalled."
  exit 0
fi

if ! command -v systemctl >/dev/null 2>&1; then
  echo "systemd is required." >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
mkdir -p "$INSTALL_DIR" "$DATA_DIR" "$CONFIG_DIR"

if ! getent group devdns >/dev/null 2>&1; then
  groupadd --system devdns
fi
if ! id -u devdns >/dev/null 2>&1; then
  useradd --system --gid devdns --home-dir "$DATA_DIR" --shell /usr/sbin/nologin devdns
fi

chown -R root:devdns "$CONFIG_DIR"
chmod 750 "$CONFIG_DIR"
chown -R devdns:devdns "$DATA_DIR"
chmod 750 "$DATA_DIR"

BINARY="$INSTALL_DIR/devdns"
ARCH="$(uname -m)"
case "$ARCH" in
  amd64|x86_64) DIST_BIN="$SCRIPT_DIR/dist/devdns-linux-amd64" ;;
  arm64|aarch64) DIST_BIN="$SCRIPT_DIR/dist/devdns-linux-arm64" ;;
  *) echo "Unsupported architecture: $ARCH (use amd64/arm64 builds)" >&2; exit 1 ;;
esac
if [ -x "$BINARY" ]; then
  cp -p "$BINARY" "$BINARY.prev"
fi
if command -v go >/dev/null 2>&1 && [ -f "$SCRIPT_DIR/go.mod" ]; then
  echo "Building device-dns..."
  (cd "$SCRIPT_DIR" && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o "$INSTALL_DIR/.devdns.new" .)
  mv -f "$INSTALL_DIR/.devdns.new" "$BINARY"
elif [ -f "$DIST_BIN" ]; then
  echo "Using prebuilt Linux binary for $ARCH: $DIST_BIN"
  install -m 0755 "$DIST_BIN" "$BINARY"
else
  echo "No Go toolchain and no $DIST_BIN found. Install Go or build the binary first." >&2
  exit 1
fi
chmod 0755 "$BINARY"

# Persist effective listen/upstream settings so a reinstall without env does
# not silently fall back to defaults.
umask 077
{
  printf 'LISTEN=%q\n' "$LISTEN"
  printf 'UPSTREAM=%q\n' "$UPSTREAM"
} > "$ENV_FILE"
chown root:devdns "$ENV_FILE" 2>/dev/null || true
chmod 640 "$ENV_FILE" 2>/dev/null || true

if [ ! -f "$CONFIG_DIR/admin-password" ]; then
  umask 077
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -base64 32 | tr -d '\n/+=' | cut -c1-24 > "$CONFIG_DIR/admin-password"
  else
    head -c 32 /dev/urandom | base64 | tr -d '\n/+=' | cut -c1-24 > "$CONFIG_DIR/admin-password"
  fi
  chown root:devdns "$CONFIG_DIR/admin-password"
  chmod 640 "$CONFIG_DIR/admin-password"
  if [ -f "$DATA_DIR/data.json" ]; then
    echo "Generated admin password file: $CONFIG_DIR/admin-password"
    echo "(not printed; existing data may already contain an admin, in which case this first-run password is ignored)"
  else
    echo "Generated admin password: $CONFIG_DIR/admin-password"
  fi
else
  echo "Using existing admin password file: $CONFIG_DIR/admin-password"
  echo "(If this is an existing data file with an admin, the new password file is not applied.)"
  chown root:devdns "$CONFIG_DIR/admin-password" 2>/dev/null || true
  chmod 640 "$CONFIG_DIR/admin-password" 2>/dev/null || true
fi

EXTRA_ARGS=""
if [ -n "$DOT_LISTEN" ]; then EXTRA_ARGS="$EXTRA_ARGS -dot-listen $DOT_LISTEN"; fi
if [ -n "$DOQ_LISTEN" ]; then EXTRA_ARGS="$EXTRA_ARGS -doq-listen $DOQ_LISTEN"; fi
if [ -n "$EXIT_LISTEN" ]; then EXTRA_ARGS="$EXTRA_ARGS -exit-listen $EXIT_LISTEN -exit-dest-port $EXIT_DEST_PORT"; fi
if [ -n "$PLAIN_DNS_LISTEN" ]; then EXTRA_ARGS="$EXTRA_ARGS -plain-dns-listen $PLAIN_DNS_LISTEN -plain-allow-cidrs $PLAIN_ALLOW_CIDRS"; fi
if [ -n "$ACME_DOMAIN" ]; then
  if [ -z "$ACME_EMAIL" ]; then echo "ACME_DOMAIN requires ACME_EMAIL" >&2; exit 1; fi
  EXTRA_ARGS="$EXTRA_ARGS -acme-domain $ACME_DOMAIN -acme-email $ACME_EMAIL -acme-http-listen $ACME_HTTP_LISTEN -acme-tls-listen $ACME_TLS_LISTEN"
fi
EXTRA_CAPABILITIES=""
if [ -n "$DOT_LISTEN$DOQ_LISTEN$ACME_DOMAIN$PLAIN_DNS_LISTEN" ]; then
  EXTRA_CAPABILITIES="AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
"
fi

if [ -n "$CF_API_TOKEN" ]; then
  umask 077
  printf 'CF_API_TOKEN=%q
' "$CF_API_TOKEN" > /etc/devdns/cloudflare
  chown root:devdns /etc/devdns/cloudflare
  chmod 640 /etc/devdns/cloudflare
fi

cat > "/etc/systemd/system/${SERVICE_NAME}" <<EOF
[Unit]
Description=device-dns DoH panel
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=devdns
Group=devdns
EnvironmentFile=-/etc/devdns/cloudflare
WorkingDirectory=${DATA_DIR}
ExecStart=${BINARY} -listen ${LISTEN} -data ${DATA_DIR}/data.json -upstream ${UPSTREAM} -admin-password-file ${CONFIG_DIR}/admin-password${EXTRA_ARGS}
Restart=on-failure
RestartSec=2
NoNewPrivileges=true
${EXTRA_CAPABILITIES}PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=${DATA_DIR}
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now "$SERVICE_NAME"
systemctl restart "$SERVICE_NAME"
sleep 1

if ! systemctl is-active --quiet "$SERVICE_NAME"; then
  echo "Service failed to start. Logs:" >&2
  systemctl status --no-pager -l "$SERVICE_NAME" >&2 || true
  journalctl -u "$SERVICE_NAME" -n 50 --no-pager >&2 || true
  exit 1
fi

IP="$(hostname -i 2>/dev/null | awk '{print $1}' || true)"
PORT="${LISTEN##*:}"
if [[ "$LISTEN" == 127.0.0.1:* || "$LISTEN" == "[::1]:*" ]]; then
  HOST="127.0.0.1"
else
  HOST="${IP:-<server-ip>}"
fi
echo
echo "device-dns is running."
echo "Panel: http://${HOST}:${PORT}/"
if [ -f "$CONFIG_DIR/admin-password" ]; then
  echo "Admin password: $(cat "$CONFIG_DIR/admin-password")"
fi

if command -v curl >/dev/null 2>&1; then
  if ! curl -fsS "http://${HOST}:${PORT}/api/health" >/dev/null 2>&1; then
    echo "WARNING: service is active but /api/health did not respond on ${HOST}:${PORT}; check journalctl -u ${SERVICE_NAME}." >&2
  fi
fi

echo
echo "For HTTPS/Cloudflare, put a reverse proxy or Cloudflare Tunnel in front of port 8080."
echo "Keep the panel/DoH endpoint on a dedicated hostname and use POST for DoH."