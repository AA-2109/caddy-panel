import shutil
import subprocess

import pytest

import auth
from caddy_client import CaddyClient, ReloadRejected
from catalog import entries_for_scope, find_entry, template_for
from conftest import write_fake_caddy


def test_catalog_helpers():
    assert entries_for_scope("site")
    assert entries_for_scope("global")
    entry = find_entry("site", "reverse_proxy")
    template = template_for(entry)
    assert template.startswith("reverse_proxy")
    assert find_entry("site", "no_such_directive") is None


def test_reload_file_with_fake_binary(tmp_path):
    binary = write_fake_caddy(tmp_path / "caddy")
    config = tmp_path / "Caddyfile"
    config.write_text("app.lan {\n\trespond \"ok\"\n}\n")
    client = CaddyClient("http://127.0.0.1:9", binary)
    client.reload_file(str(config))  # must not raise
    config.write_text("RELOADFAIL\n")
    with pytest.raises(ReloadRejected):
        client.reload_file(str(config))


def test_cert_fingerprint(tmp_path):
    if not shutil.which("openssl"):
        pytest.skip("openssl not available")
    cert = tmp_path / "cert.pem"
    key = tmp_path / "key.pem"
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048",
         "-keyout", str(key), "-out", str(cert), "-days", "1",
         "-nodes", "-subj", "/CN=localhost"],
        check=True, capture_output=True)
    fingerprint = auth.cert_fingerprint(str(cert))
    assert fingerprint and ":" in fingerprint
    assert auth.cert_fingerprint(str(tmp_path / "missing.pem")) \
        in (None, "")
