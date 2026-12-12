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
    # SANs: localhost, panel hostname, panel FQDN
    # (<PANEL_HOSTNAME>.<HOMELAB_DOMAIN>, e.g. caddy-panel.home.arpa)
    # and the container IP.
    PANEL_HOST="${PANEL_HOSTNAME:-$(hostname -s 2>/dev/null || echo caddy-panel)}"
    DOMAIN="${HOMELAB_DOMAIN:-}"
    DOMAIN="${DOMAIN#.}"
    DOMAIN="${DOMAIN%.}"
    SAN="DNS:localhost"
    CN="${HOST_IP:-localhost}"
    if [[ -n "$PANEL_HOST" && "$PANEL_HOST" != "localhost" ]]; then
        SAN="${SAN},DNS:${PANEL_HOST}"
        CN="$PANEL_HOST"
    fi
    if [[ -n "$DOMAIN" && -n "$PANEL_HOST" ]]; then
        SAN="${SAN},DNS:${PANEL_HOST}.${DOMAIN}"
        CN="${PANEL_HOST}.${DOMAIN}"
    fi
    if [[ -n "${HOST_IP:-}" ]]; then
        SAN="${SAN},IP:${HOST_IP}"
    fi
    openssl req -x509 -newkey rsa:4096 \
        -keyout "$KEY_FILE" \
        -out "$CERT_FILE" \
        -days 365 \
        -nodes \
        -subj "/CN=${CN}" \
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
