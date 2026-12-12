"""Unit tests: homelab domain suffix + panel certificate helpers."""
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "app"))
import homelab  # noqa: E402


# --- normalization / validation ------------------------------------------

@pytest.mark.parametrize("raw,want", [
    ("home.arpa", "home.arpa"),
    (".home.arpa", "home.arpa"),
    ("HOME.ARPA.", "home.arpa"),
    ("  home.arpa  ", "home.arpa"),
    ("lan", "lan"),
    ("", ""),
    (None, ""),
])
def test_normalize_domain(raw, want):
    assert homelab.normalize_domain(raw) == want


@pytest.mark.parametrize("raw", [
    "home arpa", "-home.arpa", "home-.arpa", "home..arpa",
    "home_arpa", "http://home.arpa", "a" * 64 + ".arpa",
])
def test_normalize_domain_rejects_garbage(raw):
    with pytest.raises(ValueError):
        homelab.normalize_domain(raw)


def test_normalize_hostname():
    assert homelab.normalize_hostname("Caddy-Panel") == "caddy-panel"
    assert homelab.normalize_hostname("caddy-panel.home.arpa") == \
        "caddy-panel"
    with pytest.raises(ValueError):
        homelab.normalize_hostname("not a host!")


# --- append rules ----------------------------------------------------------

@pytest.mark.parametrize("address,want", [
    ("plex", "plex.home.arpa"),                    # single label
    ("plex.home.arpa", "plex.home.arpa"),          # already suffixed
    ("example.com", "example.com"),                # other domain
    ("sub.example.com", "sub.example.com"),
    ("localhost", "localhost"),
    ("localhost:8080", "localhost:8080"),
    ("192.168.100.52", "192.168.100.52"),
    ("plex:8443", "plex.home.arpa:8443"),
    ("https://plex", "https://plex.home.arpa"),
    ("plex, app:8443", "plex.home.arpa, app.home.arpa:8443"),
    ("plex.home.arpa, example.com", "plex.home.arpa, example.com"),
])
def test_apply_domain(address, want):
    assert homelab.apply_domain(address, "home.arpa") == want
    assert homelab.apply_domain(address, ".home.arpa") == want


def test_apply_domain_off_is_unchanged():
    assert homelab.apply_domain("plex", "") == "plex"
    assert homelab.apply_domain("", "home.arpa") == ""


# --- FQDN + SAN construction ----------------------------------------------

def test_panel_fqdn():
    assert homelab.panel_fqdn("caddy-panel", "home.arpa") == \
        "caddy-panel.home.arpa"
    assert homelab.panel_fqdn("caddy-panel", "") == "caddy-panel"


def test_desired_sans_full():
    sans = homelab.desired_sans("192.168.100.10", "caddy-panel",
                                "home.arpa")
    assert sans == ["DNS:localhost", "DNS:caddy-panel.home.arpa",
                    "DNS:caddy-panel", "IP:192.168.100.10"]


def test_desired_sans_no_domain_no_ip():
    assert homelab.desired_sans("", "caddy-panel", "") == \
        ["DNS:localhost", "DNS:caddy-panel"]


# --- cert generation / divergence (real openssl) ---------------------------

pytestmark_openssl = pytest.mark.skipif(
    shutil.which("openssl") is None, reason="openssl not available")


@pytestmark_openssl
def test_regenerate_and_divergence(tmp_path):
    cert = tmp_path / "cert.pem"
    key = tmp_path / "key.pem"
    sans, backups = homelab.regenerate_cert(
        str(cert), str(key), "192.168.100.10", "caddy-panel",
        "home.arpa")
    assert "DNS:caddy-panel.home.arpa" in sans
    assert backups == []  # nothing existed before
    info = homelab.cert_info(str(cert))
    assert "DNS:caddy-panel.home.arpa" in info["sans"]
    assert "IP:192.168.100.10" in info["sans"]
    assert info["expiry"]
    assert not homelab.cert_diverges(
        str(cert), "192.168.100.10", "caddy-panel", "home.arpa")
    # Changing the domain diverges; old cert kept as .bak on regen.
    assert homelab.cert_diverges(
        str(cert), "192.168.100.10", "caddy-panel", "lan")
    _sans, backups = homelab.regenerate_cert(
        str(cert), str(key), "192.168.100.10", "caddy-panel", "lan")
    assert len(backups) == 2
    assert all(os.path.exists(b) for b in backups)
    assert not homelab.cert_diverges(
        str(cert), "192.168.100.10", "caddy-panel", "lan")
    assert oct(os.stat(key).st_mode)[-3:] == "600"


def test_missing_cert_does_not_diverge(tmp_path):
    assert not homelab.cert_diverges(
        str(tmp_path / "nope.pem"), "192.168.100.10",
        "caddy-panel", "home.arpa")


# --- JS mirror of the append rule ------------------------------------------

def test_js_apply_homelab_domain_matches_python():
    node = shutil.which("node")
    if node is None:
        pytest.skip("node not available")
    catalog_js = (Path(__file__).resolve().parents[2]
                  / "app" / "static" / "catalog.js")
    cases = ["plex", "plex.home.arpa", "example.com", "plex, app:8443",
             "https://plex", "localhost:8080"]
    script = (
        "const {applyHomelabDomain} = require(process.argv[1]);"
        "const cases = JSON.parse(process.argv[2]);"
        "console.log(JSON.stringify(cases.map("
        "c => applyHomelabDomain(c, 'home.arpa'))));")
    import json
    out = subprocess.run(
        [node, "-e", script, str(catalog_js), json.dumps(cases)],
        capture_output=True, text=True, timeout=30, check=True)
    js_results = json.loads(out.stdout)
    py_results = [homelab.apply_domain(c, "home.arpa") for c in cases]
    assert js_results == py_results
