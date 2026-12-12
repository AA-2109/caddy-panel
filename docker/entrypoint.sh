#!/bin/bash
# Caddy Panel Docker entrypoint (panel only - Caddy itself runs
# in your existing container/host and is managed through its
# admin API + the shared Caddyfile directory).
#
# First start: seeds a minimal Caddyfile if the shared config
# directory has none, and generates ADMIN_PASSWORD/SECRET_KEY if
# they were not provided, persisting them in the state volume so
# restarts keep sessions and the initial password. Provided env
# values always win.
set -euo pipefail

STATE_DIR="${PANEL_STATE_DIR:-/var/lib/caddy-panel}"
CADDY_DIR="${CADDY_CONFIG_DIR:-/etc/caddy}"
APP_DIR="${PANEL_APP_DIR:-/opt/caddy-panel/app}"
SECRETS_FILE="$STATE_DIR/docker-secrets.env"
INITIAL_PASSWORD_FILE="$STATE_DIR/INITIAL_ADMIN_PASSWORD"

mkdir -p "$STATE_DIR" "$CADDY_DIR"

# The state volume is the panel's own: hand it to the panel user.
# The Caddyfile directory is shared with your Caddy container, so
# touch as little as possible there: the panel only needs write
# access to the directory (atomic replace) and the Caddyfile.
# When the container itself runs as a non-root user (--user),
# skip ownership fixing and privilege dropping entirely.
RUN_AS=()
if [[ "$(id -u)" -eq 0 ]]; then
    chown -R caddypanel:caddypanel "$STATE_DIR" 2>/dev/null || true
    chown caddypanel:caddypanel "$CADDY_DIR" 2>/dev/null || true
    if [[ -f "$CADDY_DIR/Caddyfile" ]]; then
        chown caddypanel:caddypanel "$CADDY_DIR/Caddyfile" \
            2>/dev/null || true
    fi
    RUN_AS=(gosu caddypanel)
fi

# Seed a minimal Caddyfile only if the shared directory has none
# (e.g. a fresh volume). Never overwrite an existing one.
if [[ ! -f "$CADDY_DIR/Caddyfile" ]]; then
    if cat > "$CADDY_DIR/Caddyfile" <<'EOF'
# Managed by Caddy Panel. Add sites from the panel UI, or edit
# this file directly - the panel preserves unknown directives
# and comments.
EOF
    then
        if [[ "$(id -u)" -eq 0 ]]; then
            chown caddypanel:caddypanel "$CADDY_DIR/Caddyfile" \
                2>/dev/null || true
        fi
        echo "Seeded a minimal $CADDY_DIR/Caddyfile"
    else
        echo "WARNING: cannot write $CADDY_DIR/Caddyfile - check" \
            "the volume mount and its permissions." >&2
    fi
fi

# Secrets: values persisted from a previous generated run fill in
# only what the environment did not provide.
if [[ -f "$SECRETS_FILE" ]]; then
    while IFS='=' read -r key value; do
        case "$key" in
            ADMIN_PASSWORD|SECRET_KEY)
                if [[ -z "${!key:-}" ]]; then
                    export "$key=$value"
                fi
                ;;
        esac
    done < "$SECRETS_FILE"
fi

GENERATED=0
GENERATED_PASSWORD=0
if [[ -z "${SECRET_KEY:-}" ]]; then
    SECRET_KEY="$(openssl rand -hex 32)"
    export SECRET_KEY
    GENERATED=1
fi
if [[ -z "${ADMIN_PASSWORD:-}" ]]; then
    ADMIN_PASSWORD="$(openssl rand -hex 12)"
    export ADMIN_PASSWORD
    GENERATED=1
    GENERATED_PASSWORD=1
fi
if [[ "$GENERATED" -eq 1 ]]; then
    umask 077
    printf 'ADMIN_PASSWORD=%s\nSECRET_KEY=%s\n' \
        "$ADMIN_PASSWORD" "$SECRET_KEY" > "$SECRETS_FILE"
    chmod 600 "$SECRETS_FILE"
    if [[ "$(id -u)" -eq 0 ]]; then
        chown caddypanel:caddypanel "$SECRETS_FILE" || true
    fi
fi
if [[ "$GENERATED_PASSWORD" -eq 1 ]]; then
    umask 077
    printf '%s\n' "$ADMIN_PASSWORD" > "$INITIAL_PASSWORD_FILE"
    chmod 600 "$INITIAL_PASSWORD_FILE"
    if [[ "$(id -u)" -eq 0 ]]; then
        chown caddypanel:caddypanel "$INITIAL_PASSWORD_FILE" || true
    fi
    echo "Generated initial admin password: $ADMIN_PASSWORD"
    echo "Log in at https://<host>:${CONTAINER_PORT:-8443} and change"
    echo "it in Settings - the initial-password file is then deleted"
    echo "automatically."
fi

echo "Caddy admin API: ${CADDY_ADMIN_URL:-http://127.0.0.1:2019}"
echo "Starting Caddy Panel..."
exec "${RUN_AS[@]}" bash "$APP_DIR/starting_script.sh"
