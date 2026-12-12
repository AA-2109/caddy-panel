import json
import os
import re
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote, urlparse, parse_qs

import pytest

sys.path.insert(
    0, os.path.join(os.path.dirname(__file__), "..", "app"))

PASSWORD = "correct horse battery staple"
SECRET = "0123456789abcdef0123456789abcdef"

SAMPLE_CADDYFILE = """{
\temail admin@example.com
\tadmin localhost:2019
}

# main app
app.home.lan {
\treverse_proxy localhost:8080 {
\t\theader_up X-Real-IP {remote_host}
\t}
}

files.home.lan {
\troot * /srv/files
\tfile_server browse
}
"""


def write_fake_caddy(path):
    script = """#!/bin/sh
case "$1" in
  version) echo "v2.10.2 fake"; exit 0 ;;
  adapt)
    config=""
    while [ $# -gt 0 ]; do
      if [ "$1" = "--config" ]; then config="$2"; fi
      shift
    done
    if grep -q "BADCONFIG" "$config"; then
      echo "adapt: BADCONFIG is not a valid directive" >&2
      exit 1
    fi
    echo '{"apps":{"http":{"servers":{"srv0":{"listen":[":443"],"routes":[]}}}}}'
    exit 0 ;;
  reload)
    config=""
    while [ $# -gt 0 ]; do
      if [ "$1" = "--config" ]; then config="$2"; fi
      shift
    done
    if grep -q "RELOADFAIL" "$config"; then
      echo "reload rejected" >&2
      exit 1
    fi
    exit 0 ;;
  *) echo "unknown command" >&2; exit 1 ;;
esac
"""
    path.write_text(script)
    path.chmod(0o755)
    return str(path)


class StubState:
    def __init__(self):
        self.loaded = []
        self.reject_load = False
        self.pihole_records = ["192.168.1.10 existing.home.lan"]
        self.pihole_cnames = []
        self.pihole_down = False
        self.teleporter = b"PK\x03\x04fake-teleporter-zip"


def make_stub_server(state):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def _send(self, code, body, content_type="application/json",
                  extra=None):
            if isinstance(body, (dict, list)):
                body = json.dumps(body).encode()
            elif isinstance(body, str):
                body = body.encode()
            self.send_response(code)
            self.send_header("Content-Type", content_type)
            for key, value in (extra or {}).items():
                self.send_header(key, value)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            parsed = urlparse(self.path)
            path = parsed.path
            if path == "/config/":
                return self._send(200, {"apps": {"http": {"servers": {
                    "srv0": {"listen": [":443"], "routes": [{}]}}}}})
            if path in ("/api/config/dns/hosts",
                        "/api/config/dns.hosts"):
                if state.pihole_down:
                    return self._send(503, {"error": "down"})
                return self._send(200, {"config": {"dns": {
                    "hosts": list(state.pihole_records)}}})
            if path in ("/api/config/dns/cnameRecords",
                        "/api/config/dns.cnameRecords"):
                return self._send(200, {"config": {"dns": {
                    "cnameRecords": list(state.pihole_cnames)}}})
            if path == "/api/teleporter":
                if state.pihole_down:
                    return self._send(503, {"error": "down"})
                return self._send(
                    200, state.teleporter, "application/zip",
                    {"Content-Disposition":
                     'attachment; filename="pi-hole_teleporter.zip"'})
            if path == "/admin/api.php":
                query = parse_qs(parsed.query)
                if "customdns" in parsed.query:
                    data = [[r.split(" ", 1)[1], r.split(" ", 1)[0]]
                            for r in state.pihole_records]
                    return self._send(200, {"data": data})
                return self._send(200, {"data": []})
            if "teleporter.php" in path:
                return self._send(
                    200, state.teleporter, "application/gzip",
                    {"Content-Disposition":
                     'attachment; filename="teleporter.tar.gz"'})
            return self._send(404, {"error": "not found"})

        def do_POST(self):
            parsed = urlparse(self.path)
            length = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(length) if length else b""
            if parsed.path == "/load":
                if state.reject_load or b"REJECTLOAD" in body:
                    return self._send(400, {"error": "load rejected"})
                state.loaded.append(body)
                return self._send(200, {})
            if parsed.path == "/adapt":
                if b"BADCONFIG" in body:
                    return self._send(400, {"error": "bad config"})
                return self._send(200, {"apps": {}})
            if parsed.path == "/api/auth":
                payload = json.loads(body or b"{}")
                if payload.get("password") == "wrong":
                    return self._send(401, {"error": "bad password"})
                return self._send(200, {"session": {
                    "valid": True, "sid": "test-sid",
                    "validity": 3600}})
            return self._send(404, {"error": "not found"})

        def do_PUT(self):
            return self._pihole_write(add=True)

        def do_DELETE(self):
            if urlparse(self.path).path == "/api/auth":
                return self._send(204, b"")
            return self._pihole_write(add=False)

        def _pihole_write(self, add):
            path = unquote(urlparse(self.path).path)
            if state.pihole_down:
                return self._send(503, {"error": "down"})
            for prefix, records in (
                    ("/api/config/dns/hosts/", state.pihole_records),
                    ("/api/config/dns.hosts/", state.pihole_records),
                    ("/api/config/dns/cnameRecords/",
                     state.pihole_cnames),
                    ("/api/config/dns.cnameRecords/",
                     state.pihole_cnames)):
                if path.startswith(prefix):
                    element = path[len(prefix):]
                    if add:
                        if element in records:
                            return self._send(
                                409, {"error": "already exists"})
                        records.append(element)
                        return self._send(201, {})
                    if element in records:
                        records.remove(element)
                        return self._send(204, b"")
                    return self._send(404, {"error": "not found"})
            return self._send(404, {"error": "not found"})

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://127.0.0.1:{server.server_address[1]}"


@pytest.fixture()
def stub():
    state = StubState()
    server, url = make_stub_server(state)
    yield state, url
    server.shutdown()


def _make_panel(tmp_path, stub_url, piholes):
    from app import create_app
    caddyfile = tmp_path / "Caddyfile"
    caddyfile.write_text(SAMPLE_CADDYFILE)
    fake_caddy = write_fake_caddy(tmp_path / "caddy")
    app = create_app({
        "admin_password": PASSWORD,
        "secret_key": SECRET,
        "host_ip": "192.168.1.10",
        "caddyfile_path": str(caddyfile),
        "caddy_admin_url": stub_url,
        "caddy_bin": fake_caddy,
        "backup_dir": str(tmp_path / "backups"),
        "state_db": str(tmp_path / "state.sqlite3"),
        "tls_cert": str(tmp_path / "cert.pem"),
        "tls_key": str(tmp_path / "key.pem"),
        "piholes": piholes,
        "pihole_record_ip": "192.168.1.10",
        "caddy_data_dir": str(tmp_path / "caddy-data"),
        "audit_log": str(tmp_path / "audit.log"),
    })
    app.config["TESTING"] = True
    return app, caddyfile


@pytest.fixture()
def panel(tmp_path, stub):
    """Flask app + test client wired to stub Caddy/Pi-hole APIs."""
    state, stub_url = stub
    app, caddyfile = _make_panel(tmp_path, stub_url, [{
        "name": "primary", "url": stub_url,
        "password": "pihole-password",
    }])
    return {
        "app": app, "client": app.test_client(), "state": state,
        "stub_url": stub_url, "tmp": tmp_path,
        "caddyfile": caddyfile,
    }


@pytest.fixture()
def panel_two_piholes(tmp_path, stub):
    """Panel with two stub Pi-holes (redundant DNS pair)."""
    state, stub_url = stub
    state2 = StubState()
    server2, stub2_url = make_stub_server(state2)
    app, caddyfile = _make_panel(tmp_path, stub_url, [
        {"name": "primary", "url": stub_url,
         "password": "pihole-password"},
        {"name": "secondary", "url": stub2_url,
         "password": "pihole-password"},
    ])
    yield {
        "app": app, "client": app.test_client(), "state": state,
        "state2": state2, "stub_url": stub_url,
        "stub2_url": stub2_url, "tmp": tmp_path,
        "caddyfile": caddyfile,
    }
    server2.shutdown()


def csrf(client, path="/login"):
    html = client.get(path).get_data(as_text=True)
    match = re.search(r'name="csrf-token" content="([^"]+)"', html) or \
        re.search(r'name="csrf_token" value="([^"]+)"', html)
    assert match, f"no CSRF token on {path}"
    return match.group(1)


def login(panel):
    client = panel["client"]
    token = csrf(client)
    response = client.post(
        "/login", data={"csrf_token": token, "password": PASSWORD})
    assert response.status_code == 302, response.status_code
    return client


@pytest.fixture()
def authed(panel):
    login(panel)
    return panel


@pytest.fixture()
def authed_two_piholes(panel_two_piholes):
    login(panel_two_piholes)
    return panel_two_piholes
