#!/usr/bin/env bash
# deploy/gen-self-signed.sh
# Generates an ECDSA self-signed certificate for an IP or hostname (no domain required)
# and prints the SHA-256 SPKI pin for Android OkHttp CertificatePinner.
set -euo pipefail

if [[ $# -lt 1 ]]; then
  echo "Usage: sudo $0 <PUBLIC_IP_OR_DOMAIN> [OUTPUT_DIR]" >&2
  exit 1
fi

HOST="$1"
OUT_DIR="${2:-/etc/relayserver/tls}"
mkdir -p "$OUT_DIR"
chmod 700 "$OUT_DIR"

if [[ "$HOST" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  SAN="IP:${HOST}"
else
  SAN="DNS:${HOST}"
fi

KEY_FILE="${OUT_DIR}/server.key"
CRT_FILE="${OUT_DIR}/server.crt"

openssl ecparam -name prime256v1 -genkey -noout -out "$KEY_FILE"
openssl req -new -x509 -sha256 -key "$KEY_FILE" -out "$CRT_FILE" -days 825 \
  -subj "/CN=${HOST}" \
  -addext "subjectAltName=${SAN}" \
  -addext "basicConstraints=critical,CA:FALSE" \
  -addext "keyUsage=critical,digitalSignature,keyEncipherment" \
  -addext "extendedKeyUsage=serverAuth"

chmod 600 "$KEY_FILE"
chmod 644 "$CRT_FILE"

SPKI_PIN="$(openssl x509 -in "$CRT_FILE" -pubkey -noout \
  | openssl pkey -pubin -outform der \
  | openssl dgst -sha256 -binary \
  | openssl base64)"

echo "Certificate generated:"
echo "  CRT: ${CRT_FILE}"
echo "  KEY: ${KEY_FILE}"
echo "  SAN: ${SAN}"
echo ""
echo "Android OkHttp CertificatePinner pin:"
echo "  sha256/${SPKI_PIN}"
