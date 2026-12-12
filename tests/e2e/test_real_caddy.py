"""End-to-end against a real Caddy binary, when available.

Set CADDY_E2E_BIN to the binary path (default /tmp/caddy).  Skipped
when no binary exists; the mocked component tests cover the pipeline
in that case.
"""
import os
import socket
import subprocess
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from conftest import PASSWORD, SECRET, csrf

CADDY_BIN = os.environ.get("CADDY_E2E_BIN", "/tmp/caddy")
pytestmark = pytest.mark.skipif(
    not os.path.isfile(CADDY_BIN),
    reason="real Caddy binary not available")


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def wait_for(url, timeout=15):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=2) as resp:
                return resp.read().decode()
        except Exception:
            time.sleep(0.2)
    raise AssertionError(f"timed out waiting for {url}")


def test_real_caddy_add_site_and_rollback(tmp_path):
    backend_port, site_port, site2_port, admin_port = (
        free_port(), free_port(), free_port(), free_port())

    class Backend(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            body = b"hello from backend"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    backend = ThreadingHTTPServer(("127.0.0.1", backend_port), Backend)
    threading.Thread(target=backend.serve_forever, daemon=True).start()

    caddyfile = tmp_path / "Caddyfile"
    caddyfile.write_text(
        "{\n\tadmin localhost:%d\n\tauto_https off\n}\n\n"
        "http://127.0.0.1:%d {\n\treverse_proxy 127.0.0.1:%d\n}\n"
        % (admin_port, site_port, backend_port))
    env = dict(os.environ, HOME=str(tmp_path),
               XDG_DATA_HOME=str(tmp_path / "data"),
               XDG_CONFIG_HOME=str(tmp_path / "config"))
    caddy = subprocess.Popen(
        [CADDY_BIN, "run", "--config", str(caddyfile),
         "--adapter", "caddyfile"],
        env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    try:
        wait_for(f"http://127.0.0.1:{admin_port}/config/")
        assert "hello from backend" in wait_for(
            f"http://127.0.0.1:{site_port}/")

        from app import create_app
        app = create_app({
            "admin_password": PASSWORD, "secret_key": SECRET,
            "caddyfile_path": str(caddyfile),
            "caddy_admin_url": f"http://127.0.0.1:{admin_port}",
            "caddy_bin": CADDY_BIN,
            "backup_dir": str(tmp_path / "backups"),
            "state_db": str(tmp_path / "state.sqlite3"),
            "tls_cert": str(tmp_path / "cert.pem"),
            "tls_key": str(tmp_path / "key.pem"),
            "audit_log": str(tmp_path / "audit.log"),
        })
        client = app.test_client()
        token = csrf(client)
        assert client.post("/login", data={
            "csrf_token": token, "password": PASSWORD}
        ).status_code == 302

        # Add a second site through the raw editor save pipeline.
        new_text = caddyfile.read_text() + (
            "\nhttp://127.0.0.1:%d {\n\trespond \"second site\"\n}\n"
            % site2_port)
        token = csrf(client, "/raw")
        response = client.post(
            "/api/save/raw", json={"text": new_text},
            headers={"X-CSRF-Token": token})
        data = response.get_json()
        assert response.status_code == 200, data
        assert data["caddy"]["reloaded"]
        assert data["caddy"]["validation"] == "binary"
        assert "second site" in wait_for(
            f"http://127.0.0.1:{site2_port}/")

        # Break the config: real `caddy adapt` must reject it and
        # the running config + file must stay untouched.
        before = caddyfile.read_text()
        response = client.post(
            "/api/save/raw",
            json={"text": before + "\nhttp://127.0.0.1:1 {\n"
                                   "\tnot_a_directive foo\n}\n"},
            headers={"X-CSRF-Token": token})
        assert response.status_code == 400
        assert caddyfile.read_text() == before
        assert "second site" in wait_for(
            f"http://127.0.0.1:{site2_port}/")
        assert "hello from backend" in wait_for(
            f"http://127.0.0.1:{site_port}/")
    finally:
        caddy.terminate()
        try:
            caddy.wait(timeout=10)
        except subprocess.TimeoutExpired:
            caddy.kill()
        backend.shutdown()
