"""Configuration for Caddy Panel.

Importing this module only reads defaults.  Validation and filesystem
setup happen in ``app.create_app()`` so tests can create isolated
instances with explicit overrides.
"""
import os
from dataclasses import dataclass

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_DIR = os.path.dirname(BASE_DIR)
DATA_DIR = os.path.join(PROJECT_DIR, "data")


def _int_env(name, default):
    try:
        return int(os.getenv(name, str(default)))
    except ValueError:
        return default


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
    pihole_url: str
    pihole_password: str
    pihole_record_ip: str
    pihole_timeout: float
    caddy_data_dir: str
    audit_log: str
    homelab_domain: str = ""
    panel_hostname: str = ""
    reset_admin_password: bool = False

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
            "caddy_bin": os.getenv("CADDY_BIN", "caddy"),
            "backup_dir": os.getenv(
                "BACKUP_DIR", os.path.join(DATA_DIR, "backups")),
            "backup_keep": max(1, _int_env("BACKUP_KEEP", 20)),
            "state_db": os.getenv(
                "STATE_DB", os.path.join(DATA_DIR, "state.sqlite3")),
            "tls_cert": os.getenv(
                "TLS_CERT", os.path.join(DATA_DIR, "certs", "cert.pem")),
            "tls_key": os.getenv(
                "TLS_KEY", os.path.join(DATA_DIR, "certs", "key.pem")),
            "pihole_url": os.getenv("PIHOLE_URL", "").strip(),
            "pihole_password": os.getenv("PIHOLE_PASSWORD", ""),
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
            "reset_admin_password": os.getenv(
                "RESET_ADMIN_PASSWORD", "").strip() in ("1", "true"),
        }
        if overrides:
            values.update(overrides)
        if isinstance(values["secret_key"], str):
            values["secret_key"] = values["secret_key"].encode("utf-8")
        values["caddy_admin_url"] = str(
            values["caddy_admin_url"]).rstrip("/")
        return cls(**values)
