#!/bin/bash
# Remove Caddy Panel. Keeps configuration, state, backups, the
# service user, and Caddyfile permissions unless --purge is given.
# Never touches the Caddy service or Caddyfile contents. With
# --purge, installer-recorded metadata is restored where possible.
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

INSTALLER_STATE=/etc/caddy-panel/installer-state
MARKER_FOUND=0
CADDYFILE_PATH=/etc/caddy/Caddyfile
USER_EXISTED=""
GROUP_EXISTED=""
CADDY_GROUP_MEMBER_BEFORE=""
CADDY_DIR_EXISTED=""
CADDY_DIR_OWNER=""
CADDY_DIR_GROUP=""
CADDY_DIR_MODE=""
CADDYFILE_EXISTED=""
CADDYFILE_OWNER=""
CADDYFILE_GROUP=""
CADDYFILE_MODE=""

# Parse only known keys; never source the marker as shell code.
if [[ -f "$INSTALLER_STATE" ]]; then
    MARKER_FOUND=1
    while IFS='=' read -r key value; do
        case "$key" in
            caddyfile_path) CADDYFILE_PATH="$value" ;;
            user_existed) USER_EXISTED="$value" ;;
            group_existed) GROUP_EXISTED="$value" ;;
            caddy_group_member_before)
                CADDY_GROUP_MEMBER_BEFORE="$value" ;;
            caddy_dir_existed) CADDY_DIR_EXISTED="$value" ;;
            caddy_dir_owner) CADDY_DIR_OWNER="$value" ;;
            caddy_dir_group) CADDY_DIR_GROUP="$value" ;;
            caddy_dir_mode) CADDY_DIR_MODE="$value" ;;
            caddyfile_existed) CADDYFILE_EXISTED="$value" ;;
            caddyfile_owner) CADDYFILE_OWNER="$value" ;;
            caddyfile_group) CADDYFILE_GROUP="$value" ;;
            caddyfile_mode) CADDYFILE_MODE="$value" ;;
        esac
    done < "$INSTALLER_STATE"
fi

valid_name() {
    [[ "$1" =~ ^[A-Za-z_][A-Za-z0-9_-]*$ ]]
}

valid_mode() {
    [[ "$1" =~ ^[0-7]{3,4}$ ]]
}

# Restore owner/group/mode without touching file contents. Missing
# accounts are skipped with a warning rather than guessed at.
restore_metadata() {
    local path="$1" owner="$2" group="$3" mode="$4" label="$5"
    if [[ ! -e "$path" ]]; then
        return 0
    fi
    # If the installer created caddypanel, it cannot have been the
    # original owner/group; substitute root/caddy instead of leaving
    # an orphaned numeric owner after deleting that user.
    if [[ "$USER_EXISTED" == "0" && "$owner" == "caddypanel" ]]; then
        owner=root
    fi
    if [[ "$GROUP_EXISTED" == "0" && "$group" == "caddypanel" ]]; then
        if getent group caddy >/dev/null; then
            group=caddy
        else
            group=root
        fi
    fi
    if valid_name "$owner" && valid_name "$group" \
            && id "$owner" >/dev/null 2>&1 \
            && getent group "$group" >/dev/null; then
        chown "$owner:$group" "$path" || \
            echo "Warning: could not restore $label ownership." >&2
    else
        echo "Warning: original $label owner/group unavailable;" \
            "ownership left unchanged." >&2
    fi
    if valid_mode "$mode"; then
        chmod "$mode" "$path" || \
            echo "Warning: could not restore $label mode." >&2
    fi
}

if [[ $NO_SYSTEMD -eq 0 ]] && command -v systemctl >/dev/null; then
    systemctl disable --now caddy-panel.service || true
    rm -f /etc/systemd/system/caddy-panel.service
    systemctl daemon-reload || true
fi

rm -rf /opt/caddy-panel

if [[ $PURGE -eq 1 ]]; then
    if [[ $MARKER_FOUND -eq 1 ]]; then
        if [[ "$CADDYFILE_PATH" != /* || "$CADDYFILE_PATH" == "/" ]]; then
            echo "Warning: invalid Caddyfile path in installer" \
                "marker; metadata left unchanged." >&2
        else
            CADDY_DIR="$(dirname "$CADDYFILE_PATH")"
            if [[ "$CADDYFILE_EXISTED" == "1" ]]; then
                restore_metadata "$CADDYFILE_PATH" \
                    "$CADDYFILE_OWNER" "$CADDYFILE_GROUP" \
                    "$CADDYFILE_MODE" "Caddyfile"
            elif [[ "$CADDYFILE_EXISTED" == "0" \
                    && -f "$CADDYFILE_PATH" ]]; then
                # Installer created the placeholder file. Keep its
                # contents, but return it to normal root ownership.
                if getent group caddy >/dev/null; then
                    restore_metadata "$CADDYFILE_PATH" root caddy \
                        644 "Caddyfile"
                else
                    restore_metadata "$CADDYFILE_PATH" root root \
                        644 "Caddyfile"
                fi
            fi
            if [[ "$CADDY_DIR_EXISTED" == "1" ]]; then
                restore_metadata "$CADDY_DIR" "$CADDY_DIR_OWNER" \
                    "$CADDY_DIR_GROUP" "$CADDY_DIR_MODE" \
                    "Caddy directory"
            elif [[ "$CADDY_DIR_EXISTED" == "0" \
                    && -d "$CADDY_DIR" ]]; then
                restore_metadata "$CADDY_DIR" root root 755 \
                    "Caddy directory"
            fi
        fi
    fi

    rm -rf /etc/caddy-panel /var/lib/caddy-panel
    rm -f /root/INITIAL_ADMIN_PASSWORD

    if [[ $MARKER_FOUND -eq 1 ]]; then
        if [[ "$CADDY_GROUP_MEMBER_BEFORE" == "0" ]] \
                && id caddypanel >/dev/null 2>&1; then
            case " $(id -nG caddypanel 2>/dev/null || true) " in
                *" caddy "*)
                    if command -v gpasswd >/dev/null; then
                        gpasswd -d caddypanel caddy >/dev/null || \
                            echo "Warning: could not remove" \
                                "caddypanel from the caddy group." >&2
                    elif command -v deluser >/dev/null; then
                        deluser caddypanel caddy >/dev/null || \
                            echo "Warning: could not remove" \
                                "caddypanel from the caddy group." >&2
                    fi
                    ;;
            esac
        fi
        if [[ "$USER_EXISTED" == "0" ]] \
                && id caddypanel >/dev/null 2>&1; then
            userdel caddypanel || \
                echo "Warning: could not remove the caddypanel" \
                    "user; remove it manually if it is unused." >&2
        fi
        if [[ "$GROUP_EXISTED" == "0" ]] \
                && getent group caddypanel >/dev/null; then
            groupdel caddypanel 2>/dev/null || \
                echo "Warning: caddypanel group left in place" \
                    "(it may still have members)." >&2
        fi
        echo "Caddy Panel removed, including config, state, and" \
            "backups. Installer-recorded Caddyfile/directory" \
            "metadata was restored where possible."
    else
        echo "Caddy Panel removed, including config, state, and" \
            "backups."
        echo "No installer marker was found (older install), so" \
            "the caddypanel user/group, any caddy group" \
            "membership, and Caddyfile/directory ownership and" \
            "modes were left unchanged rather than guessed at."
    fi
else
    echo "Caddy Panel removed. Kept /etc/caddy-panel (secrets and" \
        "installer marker) and /var/lib/caddy-panel (state," \
        "backups, certs)."
    echo "The caddypanel user and Caddyfile permissions were also" \
        "kept for reinstall. Re-run install.sh to reinstall, or" \
        "uninstall.sh --purge to delete/revert them too."
fi
echo "Caddy service and Caddyfile contents were not touched."
