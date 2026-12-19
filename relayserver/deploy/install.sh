#!/usr/bin/env bash
# deploy/install.sh
# Installs relayserver binary, hardened systemd unit, and initial environment config on Ubuntu.
set -euo pipefail

if [[ "$(id -u)" -ne 0 ]]; then
  echo "Please run as root (sudo bash deploy/install.sh)." >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
BINARY_PATH="${1:-${PROJECT_DIR}/bin/relayserver}"

if [[ ! -f "$BINARY_PATH" ]]; then
  echo "Binary not found at ${BINARY_PATH}." >&2
  echo "Build it first with: CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags \"-s -w\" -o bin/relayserver ./cmd/server" >&2
  exit 1
fi

if ! id -u relayserver >/dev/null 2>&1; then
  useradd --system --no-create-home --shell /usr/sbin/nologin relayserver
fi

mkdir -p /etc/relayserver /var/lib/relayserver/blobs
chown -R relayserver:relayserver /var/lib/relayserver
chmod 700 /var/lib/relayserver /var/lib/relayserver/blobs

install -m 0755 "$BINARY_PATH" /usr/local/bin/relayserver
install -m 0644 "${SCRIPT_DIR}/relayserver.service" /etc/systemd/system/relayserver.service

if [[ ! -f /etc/relayserver/relayserver.env ]]; then
  TURN_SECRET="$(openssl rand -hex 32)"
  STATUS_PASS="$(openssl rand -base64 18 | tr -d '/+=')"
  sed \
    -e "s|CHANGE_ME_GENERATE_WITH_OPENSSL_RAND_HEX_32|${TURN_SECRET}|g" \
    -e "s|CHANGE_ME_STRONG_PASSWORD|${STATUS_PASS}|g" \
    "${SCRIPT_DIR}/relayserver.env.example" > /etc/relayserver/relayserver.env
  chown root:relayserver /etc/relayserver/relayserver.env
  chmod 640 /etc/relayserver/relayserver.env
  echo "Created /etc/relayserver/relayserver.env with freshly generated secrets."
  echo "IMPORTANT: Copy TURN_SECRET into /etc/turnserver.conf and update TURN_URLS!"
  echo "Status dashboard user: admin"
  echo "Status dashboard pass: ${STATUS_PASS}"
else
  echo "Keeping existing /etc/relayserver/relayserver.env"
fi

systemctl daemon-reload
systemctl enable relayserver
systemctl restart relayserver
systemctl status relayserver --no-pager || true
