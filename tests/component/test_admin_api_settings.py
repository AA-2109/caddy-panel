"""Caddy admin API / caddy-admin-guard Settings card.

Env vars are initial defaults; values saved in Settings win per
field, apply immediately, and clearing them falls back to the
environment. The token is never rendered back into HTML.
"""
import json
import shutil
import ssl
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from conftest import PASSWORD, SECRET, SAMPLE_CADDYFILE, csrf, \
    write_fake_caddy

ENV_TOKEN = "env-guard-token-secret"
SAVED_TOKEN = "saved-guard-token-secret"
ENV_FINGERPRINT = ":".join(["AA"] * 32)


def make_panel(tmp_path, stub_url, **overrides):
    from app import create_app
    caddyfile = tmp_path / "Caddyfile"
    caddyfile.write_text(SAMPLE_CADDYFILE)
    values = {
        "admin_password": PASSWORD,
        "secret_key": SECRET,
        "host_ip": "192.168.1.10",
        "caddyfile_path": str(caddyfile),
        "caddy_admin_url": stub_url,
        "caddy_bin": write_fake_caddy(tmp_path / "caddy"),
        "backup_dir": str(tmp_path / "backups"),
        "state_db": str(tmp_path / "state.sqlite3"),
        "tls_cert": str(tmp_path / "cert.pem"),
        "tls_key": str(tmp_path / "key.pem"),
        "piholes": [],
        "pihole_record_ip": "192.168.1.10",
        "caddy_data_dir": str(tmp_path / "caddy-data"),
        "audit_log": str(tmp_path / "audit.log"),
    }
    values.update(overrides)
    app = create_app(values)
    app.config["TESTING"] = True
    client = app.test_client()
    token = csrf(client)
    response = client.post(
        "/login", data={"csrf_token": token, "password": PASSWORD})
    assert response.status_code == 302
    return app, client


def settings_html(client):
    response = client.get("/settings")
    assert response.status_code == 200
    return response.get_data(as_text=True)


def save_admin(client, **fields):
    data = {"csrf_token": csrf(client, "/settings"),
            "admin_api_url": "", "admin_api_token": "",
            "admin_api_fingerprint": ""}
    data.update(fields)
    return client.post("/settings/admin-api", data=data)


def post_admin_test(client, **payload):
    return client.post(
        "/api/admin-api/test", json=payload,
        headers={"X-CSRF-Token": csrf(client, "/settings")})


def test_card_shows_env_values_and_sources(tmp_path, stub):
    _state, stub_url = stub
    _app, client = make_panel(
        tmp_path, stub_url,
        caddy_admin_token=ENV_TOKEN,
        caddy_admin_tls_fingerprint=ENV_FINGERPRINT)
    html = settings_html(client)
    assert "Caddy admin API" in html
    assert "caddy-admin-guard" in html
    assert f'value="{stub_url}"' in html
    assert f'value="{ENV_FINGERPRINT}"' in html
    assert "From environment" in html
    assert "token configured" in html
    # Token state only: the value is never rendered.
    assert ENV_TOKEN not in html
    dashboard = client.get("/").get_data(as_text=True)
    assert stub_url in dashboard
    assert "token configured" in dashboard
    assert "from environment" in dashboard
    assert ENV_TOKEN not in dashboard


def test_save_overrides_env_and_applies_immediately(tmp_path, stub):
    _state, stub_url = stub
    # Env points at a dead port: dashboard starts unreachable.
    app, client = make_panel(
        tmp_path, "http://127.0.0.1:9",
        caddy_admin_token=ENV_TOKEN)
    dashboard = client.get("/").get_data(as_text=True)
    assert "admin API unreachable" in dashboard
    fingerprint = ":".join(["BB"] * 32)
    response = save_admin(
        client, admin_api_url=stub_url,
        admin_api_token=SAVED_TOKEN,
        admin_api_fingerprint=fingerprint.lower().replace(":", ""),
        admin_api_insecure_tls="1")
    assert response.status_code == 302
    # No restart: the shared client already follows the save.
    shared = app.extensions["caddy_panel"]["client"]
    assert shared.admin_url == stub_url
    assert shared.admin_token == SAVED_TOKEN
    assert shared.insecure_tls is True
    html = settings_html(client)
    assert "Saved in panel" in html
    assert f'value="{fingerprint}"' in html  # normalized
    assert SAVED_TOKEN not in html
    assert ENV_TOKEN not in html
    dashboard = client.get("/").get_data(as_text=True)
    assert "admin API reachable" in dashboard
    assert "saved in panel" in dashboard
    assert SAVED_TOKEN not in dashboard


def test_clear_saved_values_falls_back_to_env(tmp_path, stub):
    _state, stub_url = stub
    app, client = make_panel(
        tmp_path, stub_url,
        caddy_admin_token=ENV_TOKEN,
        caddy_admin_tls_fingerprint=ENV_FINGERPRINT)
    save_admin(client, admin_api_url="http://127.0.0.1:9",
               admin_api_token=SAVED_TOKEN,
               admin_api_fingerprint=":".join(["CC"] * 32))
    html = settings_html(client)
    assert "Saved in panel" in html
    assert "Clear saved token" in html
    # Blank URL/fingerprint + clear token: env applies again.
    response = save_admin(client, clear_admin_token="1")
    assert response.status_code == 302
    shared = app.extensions["caddy_panel"]["client"]
    assert shared.admin_url == stub_url
    assert shared.admin_token == ENV_TOKEN
    html = settings_html(client)
    assert f'value="{stub_url}"' in html
    assert f'value="{ENV_FINGERPRINT}"' in html
    assert "From environment" in html
    assert "Clear saved token" not in html


def test_saving_env_values_keeps_following_environment(
        tmp_path, stub):
    # Guard reinstall rotates the env fingerprint: saving the
    # prefilled env values must not freeze a panel copy.
    _state, stub_url = stub
    _app, client = make_panel(
        tmp_path, stub_url,
        caddy_admin_tls_fingerprint=ENV_FINGERPRINT)
    save_admin(client, admin_api_url=stub_url,
               admin_api_fingerprint=ENV_FINGERPRINT)
    html = settings_html(client)
    assert "Saved in panel" not in html.split(
        'id="admin-api"')[1].split("</section>")[0]


def test_validation_errors_point_at_fields_and_save_nothing(
        tmp_path, stub):
    _state, stub_url = stub
    app, client = make_panel(tmp_path, stub_url)
    for fields, needle in (
            ({"admin_api_url": "ftp://example.com"},
             "must start with http:// or https://"),
            ({"admin_api_url": "https://"},
             "must include a host"),
            ({"admin_api_url": "https://user:pass@host:2020"},
             "must not contain credentials"),
            ({"admin_api_fingerprint": "AA:BB"},
             "64 hex characters")):
        response = save_admin(
            client, admin_api_token=SAVED_TOKEN, **fields)
        assert response.status_code == 400, fields
        html = response.get_data(as_text=True)
        assert needle in html
        assert 'class="field-error"' in html
        assert SAVED_TOKEN not in html
    # Nothing was saved by the rejected submissions.
    shared = app.extensions["caddy_panel"]["client"]
    assert shared.admin_url == stub_url
    assert shared.admin_token == ""
    html = settings_html(client)
    assert "No token configured" in html


def test_test_connection_success_unsaved_values(tmp_path, stub):
    _state, stub_url = stub
    _app, client = make_panel(tmp_path, "http://127.0.0.1:9")
    response = post_admin_test(
        client, admin_api_url=stub_url,
        admin_api_token="typed-token",
        admin_api_fingerprint="", fingerprint_provided=True)
    assert response.status_code == 200
    data = response.get_json()
    assert data["ok"] is True
    assert data["status"] == "ok"
    assert "Connected to the Caddy admin API" in data["message"]
    assert "typed-token" not in data["message"]


def test_test_connection_unreachable(tmp_path, stub):
    _state, stub_url = stub
    _app, client = make_panel(tmp_path, stub_url)
    response = post_admin_test(
        client, admin_api_url="http://127.0.0.1:9")
    assert response.status_code == 502
    data = response.get_json()
    assert data["ok"] is False
    assert data["status"] == "unreachable"
    assert "unreachable" in data["message"]


def test_test_connection_validation_error(tmp_path, stub):
    _state, stub_url = stub
    _app, client = make_panel(tmp_path, stub_url)
    response = post_admin_test(
        client, admin_api_url="not-a-url")
    assert response.status_code == 400
    assert response.get_json()["field"] == "url"
    response = post_admin_test(
        client, admin_api_fingerprint="xyz",
        fingerprint_provided=True)
    assert response.status_code == 400
    assert response.get_json()["field"] == "fingerprint"


class GuardStub:
    """Admin API behind a bearer-token check, like the guard."""

    def __init__(self, token):
        self.token = token
        self.seen_auth = []

    def handler(self):
        state = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                state.seen_auth.append(
                    self.headers.get("Authorization"))
                if self.headers.get("Authorization") != \
                        f"Bearer {state.token}":
                    body = b'{"error":"unauthorized"}'
                    self.send_response(401)
                else:
                    body = json.dumps({"apps": {"http": {
                        "servers": {"srv0": {}}}}}).encode()
                    self.send_response(200)
                self.send_header("Content-Type",
                                 "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
        return Handler


@pytest.fixture()
def guard_stub():
    state = GuardStub("right-token")
    server = ThreadingHTTPServer(("127.0.0.1", 0), state.handler())
    threading.Thread(
        target=server.serve_forever, daemon=True).start()
    yield state, f"http://127.0.0.1:{server.server_address[1]}"
    server.shutdown()


def test_test_connection_unauthorized_and_blank_token_fallback(
        tmp_path, stub, guard_stub):
    _state, stub_url = stub
    guard, guard_url = guard_stub
    _app, client = make_panel(
        tmp_path, stub_url, caddy_admin_token="right-token")
    # Wrong typed token: guard rejects it, distinctly reported.
    response = post_admin_test(
        client, admin_api_url=guard_url,
        admin_api_token="wrong-token")
    assert response.status_code == 502
    data = response.get_json()
    assert data["status"] == "unauthorized"
    assert "rejected the bearer token" in data["message"]
    assert "wrong-token" not in data["message"]
    # Blank token falls back to the effective (env) token.
    response = post_admin_test(
        client, admin_api_url=guard_url, admin_api_token="")
    assert response.status_code == 200
    assert response.get_json()["ok"] is True
    assert "bearer token accepted" in \
        response.get_json()["message"]


@pytest.mark.skipif(not shutil.which("openssl"),
                    reason="openssl not available")
def test_test_connection_fingerprint_mismatch_and_match(
        tmp_path, stub):
    _state, stub_url = stub
    cert = tmp_path / "guard-cert.pem"
    key = tmp_path / "guard-key.pem"
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048",
         "-keyout", str(key), "-out", str(cert), "-days", "1",
         "-nodes", "-subj", "/CN=localhost"],
        check=True, capture_output=True)
    fingerprint = subprocess.run(
        ["openssl", "x509", "-in", str(cert), "-noout",
         "-fingerprint", "-sha256"],
        check=True, capture_output=True, text=True).stdout
    fingerprint = fingerprint.strip().split("=", 1)[1]

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            body = b'{"apps":{}}'
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(str(cert), str(key))
    server.socket = context.wrap_socket(
        server.socket, server_side=True)
    threading.Thread(
        target=server.serve_forever, daemon=True).start()
    guard_url = f"https://127.0.0.1:{server.server_address[1]}"
    try:
        _app, client = make_panel(tmp_path, stub_url)
        wrong = ":".join(["DD"] * 32)
        response = post_admin_test(
            client, admin_api_url=guard_url,
            admin_api_fingerprint=wrong, fingerprint_provided=True)
        assert response.status_code == 502
        data = response.get_json()
        assert data["status"] == "fingerprint-mismatch"
        assert "fingerprint mismatch" in data["message"]
        response = post_admin_test(
            client, admin_api_url=guard_url,
            admin_api_fingerprint=fingerprint,
            fingerprint_provided=True)
        assert response.status_code == 200
        assert response.get_json()["ok"] is True
    finally:
        server.shutdown()
