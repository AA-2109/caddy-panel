"""Caddy Panel application factory.

Importing this module is side-effect free; ``create_app()`` validates
secrets and initializes state.  A lazy proxy keeps the gunicorn
target ``app:app`` working.
"""
import os
from datetime import timedelta

from flask import Flask
from flask_bcrypt import Bcrypt

import auth
import routes
from caddy_client import CaddyClient
from config_service import ConfigService
from settings import AppConfig, resolve_backup_keep
from version import __version__
from state import StateStore


def create_app(overrides=None):
    cfg = AppConfig.from_env(overrides)
    auth.validate_secrets(cfg.admin_password, cfg.secret_key)

    app = Flask(__name__)
    app.secret_key = cfg.secret_key
    app.config.update(
        PERMANENT_SESSION_LIFETIME=timedelta(minutes=30),
        SESSION_REFRESH_EACH_REQUEST=True,
        SESSION_COOKIE_SECURE=True,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        MAX_CONTENT_LENGTH=2 * 1024 * 1024,
    )
    bcrypt = Bcrypt(app)
    password_hash = bcrypt.generate_password_hash(
        cfg.admin_password).decode("utf-8")

    store = StateStore(cfg.state_db)
    store.initialize()
    if cfg.reset_admin_password:
        # Documented recovery path: clear the panel-changed password
        # hash so ADMIN_PASSWORD from the env works again. The flag
        # should be removed after one start (see SECURITY.md).
        store.set_setting(auth.PASSWORD_HASH_SETTING, None)
        store.delete_other_sessions(None)
    os.makedirs(cfg.backup_dir, exist_ok=True)
    client = CaddyClient(
        cfg.caddy_admin_url, cfg.caddy_bin,
        admin_token=cfg.caddy_admin_token,
        tls_fingerprint=cfg.caddy_admin_tls_fingerprint,
        insecure_tls=cfg.caddy_admin_insecure_tls)
    service = ConfigService(
        cfg.caddyfile_path, cfg.backup_dir, client,
        # Resolved per prune: Settings value (DB) wins over the
        # BACKUP_KEEP env default, no restart needed.
        backup_keep=lambda: resolve_backup_keep(
            store.get_setting("backup_keep", None), cfg.backup_keep))

    app.context_processor(auth.inject_csrf_token)
    app.context_processor(lambda: {"panel_version": __version__})
    app.before_request(auth.check_csrf)
    app.after_request(auth.security_headers)
    routes.register(app, cfg, store, bcrypt, password_hash,
                    client, service)
    app.extensions["caddy_panel"] = {
        "config": cfg, "store": store, "client": client,
        "service": service,
    }
    return app


class _LazyApp:
    """WSGI proxy so `gunicorn app:app` works without import-time
    secret validation or filesystem setup."""

    def __init__(self):
        self._app = None

    def __call__(self, environ, start_response):
        if self._app is None:
            self._app = create_app()
        return self._app(environ, start_response)


app = _LazyApp()


def main():
    """Exec the starting script (single gunicorn config source)."""
    script = os.path.join(
        os.path.dirname(os.path.abspath(__file__)),
        "starting_script.sh")
    os.execvp("bash", ["bash", script])


if __name__ == "__main__":
    main()
