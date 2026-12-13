"""Configuration for Caddy Panel.

Importing this module only reads defaults.  Validation and filesystem
setup happen in ``app.create_app()`` so tests can create isolated
instances with explicit overrides.
"""
import os
from dataclasses import dataclass, field

from pihole import normalize_piholes

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_DIR = os.path.dirname(BASE_DIR)
DATA_DIR = os.path.join(PROJECT_DIR, "data")


def _int_env(name, default):
    try:
        return int(os.getenv(name, str(default)))
    except ValueError:
        return default


BACKUP_KEEP_MIN = 1
BACKUP_KEEP_MAX = 500
BACKUP_KEEP_DEFAULT = 20


def parse_backup_keep(value):
    """Validate a backups-to-keep value: integer 1-500.

    0 is deliberately not "keep all" — retention is always bounded
    and the most recent backup is never pruned.  Raises ValueError
    with a user-facing message.
    """
    if isinstance(value, bool):
        raise ValueError("Backups to keep must be a whole number "
                         f"between {BACKUP_KEEP_MIN} and "
                         f"{BACKUP_KEEP_MAX}.")
    try:
        number = int(str(value).strip(), 10)
    except (TypeError, ValueError):
        raise ValueError("Backups to keep must be a whole number "
                         f"between {BACKUP_KEEP_MIN} and "
                         f"{BACKUP_KEEP_MAX}.") from None
    if not BACKUP_KEEP_MIN <= number <= BACKUP_KEEP_MAX:
        raise ValueError("Backups to keep must be a whole number "
                         f"between {BACKUP_KEEP_MIN} and "
                         f"{BACKUP_KEEP_MAX}.")
    return number


def resolve_backup_keep(stored, env_value):
    """Effective retention: panel setting (DB) wins, env is default.

    The installer always writes BACKUP_KEEP into the env file, so
    env-wins would make the Settings field useless; like the
    Pi-hole/homelab settings, the stored value takes precedence
    once saved.  Invalid stored/env values fall back safely.
    """
    if stored not in (None, ""):
        try:
            return parse_backup_keep(stored)
        except ValueError:
            pass
    try:
        return parse_backup_keep(env_value)
    except ValueError:
        return BACKUP_KEEP_DEFAULT


MAX_PIHOLES = 8


def piholes_from_env(environ=None):
    """Configured Pi-holes from the environment.

    ``PIHOLE_URL``/``PIHOLE_PASSWORD``/``PIHOLE_NAME`` is the
    first; additional Pi-holes (redundant DNS) use numbered
    variables ``PIHOLE_2_URL`` ... ``PIHOLE_8_URL`` with matching
    ``_PASSWORD``/``_NAME``. Entries without a URL are skipped,
    so numbering gaps are fine.
    """
    env = os.environ if environ is None else environ
    entries = [{
        "name": env.get("PIHOLE_NAME", ""),
        "url": env.get("PIHOLE_URL", ""),
        "password": env.get("PIHOLE_PASSWORD", ""),
    }]
    for number in range(2, MAX_PIHOLES + 1):
        entries.append({
            "name": env.get("PIHOLE_%d_NAME" % number, ""),
            "url": env.get("PIHOLE_%d_URL" % number, ""),
            "password": env.get("PIHOLE_%d_PASSWORD" % number, ""),
        })
    return normalize_piholes(entries)


@dataclass
class AppConfig:
    admin_password: str | None
    secret_key: bytes
    host_ip: str | None
    app_port: int
    container_port: int
    caddyfile_path: str
    caddy_admin_url: str
    caddy_bin: str
    backup_dir: str
    backup_keep: int
    state_db: str
    tls_cert: str
    tls_key: str
    pihole_record_ip: str
    pihole_timeout: float
    caddy_data_dir: str
    audit_log: str
    # Bearer token for caddy-admin-guard when the admin API is
    # reached through it (panel on another host). Empty = direct
    # loopback admin API. Never shown in the UI.
    caddy_admin_token: str = ""
    # SHA-256 fingerprint pin for the guard's self-signed cert.
    caddy_admin_tls_fingerprint: str = ""
    # Skip TLS verification for the admin API (prefer fingerprint).
    caddy_admin_insecure_tls: bool = False
    homelab_domain: str = ""
    panel_hostname: str = ""
    # Upstream the managed panel site reverse-proxies to. Empty =
    # https://127.0.0.1:<panel port> (panel and Caddy on the same
    # host/container). Set it when Caddy runs elsewhere, e.g.
    # https://caddy-panel:8443 for the panel-only Docker image.
    panel_upstream: str = ""
    reset_admin_password: bool = False
    # Configured Pi-holes: [{name, url, password}], first is the
    # primary. Settings saved in the panel DB override this.
    piholes: list = field(default_factory=list)

    @classmethod
    def from_env(cls, overrides=None):
        host_ip = os.getenv("HOST_IP") or None
        values = {
            "admin_password": os.getenv("ADMIN_PASSWORD"),
            "secret_key": os.getenv("SECRET_KEY", "").encode("utf-8"),
            "host_ip": host_ip,
            "app_port": _int_env(
                "APP_PORT", _int_env("CONTAINER_PORT", 8443)),
            "container_port": _int_env("CONTAINER_PORT", 8443),
            "caddyfile_path": os.getenv(
                "CADDYFILE_PATH", "/etc/caddy/Caddyfile"),
            "caddy_admin_url": os.getenv(
                "CADDY_ADMIN_URL", "http://127.0.0.1:2019").rstrip("/"),
            "caddy_bin": os.getenv("CADDY_BIN", "caddy").strip(),
            "caddy_admin_token": os.getenv(
                "CADDY_ADMIN_TOKEN", "").strip(),
            "caddy_admin_tls_fingerprint": os.getenv(
                "CADDY_ADMIN_TLS_FINGERPRINT", "").strip(),
            "caddy_admin_insecure_tls": os.getenv(
                "CADDY_ADMIN_INSECURE_TLS", "").strip()
                in ("1", "true"),
            "backup_dir": os.getenv(
                "BACKUP_DIR", os.path.join(DATA_DIR, "backups")),
            "backup_keep": resolve_backup_keep(
                None, os.getenv("BACKUP_KEEP", BACKUP_KEEP_DEFAULT)),
            "state_db": os.getenv(
                "STATE_DB", os.path.join(DATA_DIR, "state.sqlite3")),
            "tls_cert": os.getenv(
                "TLS_CERT", os.path.join(DATA_DIR, "certs", "cert.pem")),
            "tls_key": os.getenv(
                "TLS_KEY", os.path.join(DATA_DIR, "certs", "key.pem")),
            "piholes": piholes_from_env(),
            "pihole_record_ip": os.getenv(
                "PIHOLE_RECORD_IP", host_ip or "").strip(),
            "pihole_timeout": float(os.getenv("PIHOLE_TIMEOUT", "5")),
            "caddy_data_dir": os.getenv(
                "CADDY_DATA_DIR",
                "/var/lib/caddy/.local/share/caddy"),
            "audit_log": os.getenv(
                "AUDIT_LOG", os.path.join(DATA_DIR, "audit.log")),
            # Homelab domain suffix (e.g. home.arpa): new single-label
            # sites get it appended; panel cert SAN includes
            # <panel_hostname>.<domain>. Empty = feature off.
            "homelab_domain": os.getenv("HOMELAB_DOMAIN", "").strip(),
            "panel_hostname": os.getenv("PANEL_HOSTNAME", "").strip(),
            "panel_upstream": os.getenv("PANEL_UPSTREAM", "").strip(),
            "reset_admin_password": os.getenv(
                "RESET_ADMIN_PASSWORD", "").strip() in ("1", "true"),
        }
        if overrides:
            overrides = dict(overrides)
            # Legacy single-Pi-hole overrides (tests, older code).
            legacy_url = overrides.pop("pihole_url", None)
            legacy_password = overrides.pop("pihole_password", None)
            if legacy_url is not None and "piholes" not in overrides:
                overrides["piholes"] = normalize_piholes([{
                    "url": legacy_url,
                    "password": legacy_password or "",
                }])
            values.update(overrides)
        values["piholes"] = normalize_piholes(values["piholes"])
        if isinstance(values["secret_key"], str):
            values["secret_key"] = values["secret_key"].encode("utf-8")
        values["caddy_admin_url"] = str(
            values["caddy_admin_url"]).rstrip("/")
        values["backup_keep"] = resolve_backup_keep(
            None, values["backup_keep"])
        return cls(**values)
