#!/bin/bash
# Caddy Panel entry point: generate the panel's own TLS certificate
# if missing (never overwrite an existing one), then exec gunicorn.
# This script is the single source of gunicorn flags.
set -euo pipefail
cd "$(dirname "$0")"

CERT_FILE="${TLS_CERT:-../data/certs/cert.pem}"
KEY_FILE="${TLS_KEY:-../data/certs/key.pem}"

if [[ ! -f "$CERT_FILE" || ! -f "$KEY_FILE" ]]; then
    echo "Generating self-signed certificate for Caddy Panel..."
    mkdir -p "$(dirname "$CERT_FILE")" "$(dirname "$KEY_FILE")"
    SAN="DNS:localhost"
    if [[ -n "${HOST_IP:-}" ]]; then
        SAN="IP:${HOST_IP},DNS:localhost"
    fi
    openssl req -x509 -newkey rsa:4096 \
        -keyout "$KEY_FILE" \
        -out "$CERT_FILE" \
        -days 365 \
        -nodes \
        -subj "/CN=${HOST_IP:-localhost}" \
        -addext "subjectAltName=${SAN}"
    chmod 600 "$KEY_FILE"
    echo "Certificate generated."
else
    echo "Using existing certificate: $CERT_FILE"
fi
echo "Caddy Panel certificate fingerprint (verify on your devices):"
openssl x509 -in "$CERT_FILE" -noout -fingerprint -sha256 || true

echo "Starting Caddy Panel..."
exec gunicorn \
    --bind "0.0.0.0:${CONTAINER_PORT:-8443}" \
    --workers "${GUNICORN_WORKERS:-2}" \
    --threads "${GUNICORN_THREADS:-4}" \
    --timeout 120 \
    --certfile "$CERT_FILE" \
    --keyfile "$KEY_FILE" \
    --ciphers 'ECDHE+AESGCM:ECDHE+CHACHA20' \
    app:app
