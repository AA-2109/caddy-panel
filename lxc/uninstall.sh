#!/bin/bash
# Remove Caddy Panel. Keeps configuration, state, and backups
# unless --purge is given. Never touches Caddy or the Caddyfile.
set -euo pipefail

PURGE=0
NO_SYSTEMD=0
for arg in "$@"; do
    case "$arg" in
        --purge) PURGE=1 ;;
        --no-systemd) NO_SYSTEMD=1 ;;
        *) echo "unknown option: $arg" >&2; exit 2 ;;
    esac
done

if [[ $EUID -ne 0 ]]; then
    echo "Run as root inside the container." >&2
    exit 1
fi

if [[ $NO_SYSTEMD -eq 0 ]] && command -v systemctl >/dev/null; then
    systemctl disable --now caddy-panel.service || true
    rm -f /etc/systemd/system/caddy-panel.service
    systemctl daemon-reload || true
fi

rm -rf /opt/caddy-panel

if [[ $PURGE -eq 1 ]]; then
    rm -rf /etc/caddy-panel /var/lib/caddy-panel
    rm -f /root/INITIAL_ADMIN_PASSWORD
    echo "Caddy Panel removed, including config, state, and backups."
else
    echo "Caddy Panel removed. Kept /etc/caddy-panel (secrets) and" \
        "/var/lib/caddy-panel (state, backups, certs)."
    echo "Re-run install.sh to reinstall, or uninstall.sh --purge" \
        "to delete them too."
fi
echo "Caddy and /etc/caddy/Caddyfile were not touched."
