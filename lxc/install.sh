#!/bin/bash
# Install Caddy Panel into a Debian/Ubuntu LXC container with systemd.
# Run as root inside the container:
#   sudo bash lxc/install.sh [--with-caddy] [--no-systemd]
#
# Idempotent: re-running upgrades the app code and keeps the existing
# env file (secrets), state, backups, and Caddyfile.
#
# By default this does NOT install Caddy itself; it expects Caddy to
# already run in the container (Caddyfile /etc/caddy/Caddyfile, admin
# API http://127.0.0.1:2019).  Pass --with-caddy to install Caddy
# from its official apt repository first.
set -euo pipefail

WITH_CADDY=0
NO_SYSTEMD=0
for arg in "$@"; do
    case "$arg" in
        --with-caddy) WITH_CADDY=1 ;;
        --no-systemd) NO_SYSTEMD=1 ;;
        *) echo "unknown option: $arg" >&2; exit 2 ;;
    esac
done

if [[ $EUID -ne 0 ]]; then
    echo "Run as root inside the container." >&2
    exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
SOURCE_DIR="$(dirname "$SCRIPT_DIR")"
APP_HOME=/opt/caddy-panel
STATE_DIR=/var/lib/caddy-panel
ENV_DIR=/etc/caddy-panel
ENV_FILE="$ENV_DIR/caddy-panel.env"
CADDYFILE="${CADDYFILE_PATH:-/etc/caddy/Caddyfile}"
PORT="${CONTAINER_PORT:-8443}"

echo "==> Installing system packages"
export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y --no-install-recommends \
    python3 python3-venv openssl ca-certificates curl

if [[ $WITH_CADDY -eq 1 ]]; then
    echo "==> Installing Caddy from the official apt repository"
    apt-get install -y --no-install-recommends \
        debian-keyring debian-archive-keyring apt-transport-https gnupg
    curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/gpg.key' \
        | gpg --dearmor -o /usr/share/keyrings/caddy-stable-archive-keyring.gpg
    curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/debian.deb.txt' \
        | tee /etc/apt/sources.list.d/caddy-stable.list >/dev/null
    apt-get update
    apt-get install -y caddy
fi

echo "==> Creating service user and directories"
if ! id caddypanel >/dev/null 2>&1; then
    useradd --system --home-dir "$STATE_DIR" \
        --shell /usr/sbin/nologin caddypanel
fi
mkdir -p "$APP_HOME/app" "$STATE_DIR/backups" "$STATE_DIR/certs" \
    "$ENV_DIR" "$(dirname "$CADDYFILE")"

echo "==> Copying application"
cp -a "$SOURCE_DIR/app/." "$APP_HOME/app/"
cp -a "$SOURCE_DIR/requirements.txt" "$APP_HOME/requirements.txt"
find "$APP_HOME/app" -name '__pycache__' -type d -prune -exec rm -rf {} +

echo "==> Python virtualenv"
if [[ ! -x "$APP_HOME/venv/bin/python" ]]; then
    python3 -m venv "$APP_HOME/venv"
fi
"$APP_HOME/venv/bin/pip" install --quiet --upgrade pip
"$APP_HOME/venv/bin/pip" install --quiet -r "$APP_HOME/requirements.txt"

# --- Caddyfile permission model -------------------------------------------
# The panel replaces the Caddyfile atomically (temp file + rename in
# the same directory), so the caddypanel user needs write access to
# the Caddyfile's directory, and Caddy needs to read the result.
# We make the directory group-writable by caddypanel and the file
# owned by caddypanel (group caddy when that group exists).
if [[ ! -f "$CADDYFILE" ]]; then
    echo "==> No Caddyfile at $CADDYFILE; creating a minimal one"
    cat > "$CADDYFILE" <<'EOF'
# Managed by Caddy Panel. Add sites from the panel UI.
:80 {
	respond "Caddy is running. Add sites in Caddy Panel."
}
EOF
fi
chgrp caddypanel "$(dirname "$CADDYFILE")" || true
chmod 2775 "$(dirname "$CADDYFILE")" || true
chown caddypanel "$CADDYFILE" || true
if getent group caddy >/dev/null; then
    chgrp caddy "$CADDYFILE" || true
    # Let the panel user read Caddy's data dir for the optional
    # certificate-inclusive backup (read-only; see SECURITY.md).
    usermod -aG caddy caddypanel || true
fi
chmod 664 "$CADDYFILE" || true

echo "==> Environment file"
HOST_IP_DETECTED="$(hostname -I 2>/dev/null | awk '{print $1}')"
if [[ ! -f "$ENV_FILE" ]]; then
    ADMIN_PASSWORD="$(openssl rand -base64 24 | tr -d '/+=' | head -c 24)"
    SECRET_KEY="$(openssl rand -hex 32)"
    umask 077
    cat > "$ENV_FILE" <<EOF
ADMIN_PASSWORD=$ADMIN_PASSWORD
SECRET_KEY=$SECRET_KEY
HOST_IP=$HOST_IP_DETECTED
CONTAINER_PORT=$PORT
CADDYFILE_PATH=$CADDYFILE
CADDY_ADMIN_URL=http://127.0.0.1:2019
CADDY_BIN=caddy
BACKUP_DIR=$STATE_DIR/backups
BACKUP_KEEP=20
STATE_DB=$STATE_DIR/state.sqlite3
TLS_CERT=$STATE_DIR/certs/cert.pem
TLS_KEY=$STATE_DIR/certs/key.pem
AUDIT_LOG=$STATE_DIR/audit.log
CADDY_DATA_DIR=/var/lib/caddy/.local/share/caddy
PIHOLE_URL=
PIHOLE_PASSWORD=
PIHOLE_RECORD_IP=$HOST_IP_DETECTED
# Optional homelab domain suffix (e.g. home.arpa): new single-label
# sites get it appended and the panel certificate covers
# <PANEL_HOSTNAME>.<HOMELAB_DOMAIN>. Also editable in Settings.
HOMELAB_DOMAIN=
PANEL_HOSTNAME=$(hostname -s 2>/dev/null || echo caddy-panel)
EOF
    echo "$ADMIN_PASSWORD" > /root/INITIAL_ADMIN_PASSWORD
    chmod 600 /root/INITIAL_ADMIN_PASSWORD
    echo "    Generated initial admin password (also in" \
        "/root/INITIAL_ADMIN_PASSWORD): $ADMIN_PASSWORD"
else
    echo "    Keeping existing $ENV_FILE"
fi
chmod 600 "$ENV_FILE"
chown root:caddypanel "$ENV_FILE" || true
chmod 640 "$ENV_FILE"

chown -R caddypanel:caddypanel "$STATE_DIR" "$APP_HOME"

if [[ $NO_SYSTEMD -eq 0 ]]; then
    echo "==> Installing systemd unit"
    cp "$SCRIPT_DIR/caddy-panel.service" \
        /etc/systemd/system/caddy-panel.service
    systemctl daemon-reload
    systemctl enable caddy-panel.service
    systemctl restart caddy-panel.service
    echo "==> Waiting for the panel to come up"
    for _ in $(seq 1 30); do
        if curl -k -s -o /dev/null "https://127.0.0.1:$PORT/login"; then
            break
        fi
        sleep 1
    done
    if ! curl -k -s -o /dev/null "https://127.0.0.1:$PORT/login"; then
        echo "Panel did not answer on port $PORT; check:" >&2
        echo "  journalctl -u caddy-panel -n 50" >&2
        exit 1
    fi
fi

echo
echo "Caddy Panel installed."
echo "  URL:      https://${HOST_IP_DETECTED:-<container-ip>}:$PORT"
echo "  Caddyfile: $CADDYFILE"
if command -v caddy >/dev/null; then
    echo "  Caddy:    $(caddy version 2>/dev/null | head -1)"
else
    echo "  Caddy:    NOT FOUND - install Caddy or re-run with" \
        "--with-caddy. The panel still edits the Caddyfile, but" \
        "validation falls back to its own parser and reloads will" \
        "fail until Caddy runs with the admin API on" \
        "127.0.0.1:2019."
fi
echo "  Log in with the initial admin password above (or the" \
    "existing ADMIN_PASSWORD in $ENV_FILE)."
echo "  The browser will warn about the self-signed certificate;" \
    "verify the SHA-256 fingerprint shown on the dashboard."
