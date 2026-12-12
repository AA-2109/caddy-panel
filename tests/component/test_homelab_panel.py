"""Component tests: homelab domain setting + panel certificate."""
import json
import re
import shutil
import subprocess

import pytest
from conftest import csrf


def _save_homelab(client, domain, hostname="caddy-panel"):
    token = csrf(client, "/settings")
    return client.post("/settings/homelab", data={
        "csrf_token": token, "homelab_domain": domain,
        "panel_hostname": hostname})


def test_homelab_settings_save_and_normalize(authed):
    client = authed["client"]
    response = _save_homelab(client, ".HOME.ARPA.")
    assert response.status_code == 302
    html = client.get("/settings").get_data(as_text=True)
    assert 'value="home.arpa"' in html
    assert "caddy-panel.home.arpa" in html
    editor = client.get("/editor").get_data(as_text=True)
    assert '"homelab_domain": "home.arpa"' in editor
    assert "plex.home.arpa" in editor  # Pi-hole checkbox example


def test_homelab_settings_rejects_garbage(authed):
    client = authed["client"]
    _save_homelab(client, "not a domain!")
    html = client.get("/settings").get_data(as_text=True)
    assert "not a valid domain suffix" in html
    assert 'value="not a domain!"' not in html


def test_new_site_full_hostname_saved_and_dns_record(authed):
    client = authed["client"]
    _save_homelab(client, "home.arpa")
    html = client.get("/editor").get_data(as_text=True)
    model = json.loads(re.search(
        r'id="model-data"[^>]*>(.*?)</script>', html, re.S).group(1))
    # What the editor JS produces after typing "plex" with the
    # homelab domain set (append rule unit-tested in test_homelab).
    model["children"].append({
        "id": "new-1", "kind": "site", "name": "",
        "header": "plex.home.arpa", "args": [], "comment": "",
        "block": True, "opaque": False, "text": "",
        "children": [{
            "id": "new-2", "kind": "directive", "name": "reverse_proxy",
            "header": "", "args": ["192.168.100.52:32400"],
            "comment": "", "block": False, "opaque": False,
            "text": "", "children": [],
        }],
    })
    token = csrf(client, "/editor")
    response = client.post(
        "/api/save/structured",
        json={"model": model, "dns_add": True, "dns_remove": []},
        headers={"X-CSRF-Token": token})
    assert response.status_code == 200, response.get_json()
    text = authed["caddyfile"].read_text()
    assert "plex.home.arpa" in text
    assert "192.168.100.52:32400" in text
    # Pi-hole record uses the full hostname.
    assert any("plex.home.arpa" in record
               for record in authed["state"].pihole_records)


def test_feature_off_unchanged(authed):
    client = authed["client"]
    editor = client.get("/editor").get_data(as_text=True)
    assert '"homelab_domain": ""' in editor
    assert "plex." not in editor.split("Pi-hole")[0].split(
        "Add site hostnames")[-1]


@pytest.mark.skipif(shutil.which("openssl") is None,
                    reason="openssl not available")
def test_cert_divergence_and_regenerate(authed):
    client = authed["client"]
    tmp = authed["tmp"]
    cert, key = tmp / "cert.pem", tmp / "key.pem"
    # Existing cert without the homelab FQDN (e.g. user-supplied).
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048",
         "-keyout", str(key), "-out", str(cert), "-days", "365",
         "-nodes", "-subj", "/CN=localhost",
         "-addext", "subjectAltName=DNS:localhost"],
        capture_output=True, check=True)
    _save_homelab(client, "home.arpa")
    dashboard = client.get("/").get_data(as_text=True)
    assert "does not cover" in dashboard
    assert "caddy-panel.home.arpa" in dashboard
    assert "DNS:localhost" in dashboard  # current SANs shown

    # Without explicit confirmation nothing is overwritten.
    before = cert.read_bytes()
    token = csrf(client, "/settings")
    client.post("/settings/cert/regenerate",
                data={"csrf_token": token})
    assert cert.read_bytes() == before

    token = csrf(client, "/settings")
    response = client.post(
        "/settings/cert/regenerate",
        data={"csrf_token": token, "confirm": "1"})
    assert response.status_code == 302
    assert cert.read_bytes() != before
    assert (tmp / "cert.pem.bak").exists()
    dashboard = client.get("/").get_data(as_text=True)
    assert "DNS:caddy-panel.home.arpa" in dashboard
    assert "does not cover" not in dashboard
    settings = client.get("/settings").get_data(as_text=True)
    assert "restart" in settings.lower()
