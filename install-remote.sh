#!/usr/bin/env bash
set -euo pipefail

# One-line installer for device-dns on Linux.
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/soroushse7o/3EVO-dns/main/install-remote.sh | sudo bash
#
# Environment:
#   GITHUB_REPO   owner/repo (default: soroushse7o/3EVO-dns)
#   GITHUB_VERSION tag or "latest" (default: latest)
#   GITHUB_TOKEN  optional; required for private repos/releases
#   LISTEN        passed to install.sh (default: 127.0.0.1:8080)
#   UPSTREAM      passed to install.sh

REPO="${GITHUB_REPO:-soroushse7o/3EVO-dns}"
VERSION="${GITHUB_VERSION:-latest}"
ARCH="$(uname -m)"
case "$ARCH" in
  amd64|x86_64) GOARCH=amd64 ;;
  arm64|aarch64) GOARCH=arm64 ;;
  *) echo "Unsupported architecture: $ARCH" >&2; exit 1 ;;
esac

if ! command -v curl >/dev/null 2>&1; then
  echo "curl is required." >&2
  exit 1
fi
if ! command -v tar >/dev/null 2>&1; then
  echo "tar is required." >&2
  exit 1
fi
if [ "$(id -u)" -ne 0 ]; then
  echo "Run as root: sudo $0" >&2
  exit 1
fi

TMP="$(mktemp -d "${TMPDIR:-/var/tmp}/devdns-install.XXXXXX" 2>/dev/null || mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

AUTH=()
if [ -n "${GITHUB_TOKEN:-}" ]; then
  AUTH=(-H "Authorization: Bearer $GITHUB_TOKEN")
fi

URL="https://github.com/${REPO}/releases/download/${VERSION}/devdns-linux-${GOARCH}.tar.gz"
echo "Downloading ${URL}..."
if ! curl -fL --connect-timeout 15 --retry 3 --retry-delay 2 "${AUTH[@]}" "$URL" -o "$TMP/pkg.tar.gz"; then
  cat >&2 <<EOF
Download failed. Possible causes:
- the repository/release is private and GITHUB_TOKEN is not set/valid;
- the release/version does not exist yet;
- the asset name does not match this architecture.
If the repo is private, make the release public, use a token with repo scope, or install from a checkout with ./install.sh.
EOF
  exit 1
fi

tar -xzf "$TMP/pkg.tar.gz" -C "$TMP"
chmod 0755 "$TMP/install.sh"
if [ ! -x "$TMP/install.sh" ]; then
  echo "Package does not contain an executable install.sh." >&2
  exit 1
fi

exec "$TMP/install.sh" "$@"