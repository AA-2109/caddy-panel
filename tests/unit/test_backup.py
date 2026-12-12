import io
import json
import tarfile

import backup as backup_mod
from caddy_client import CaddyClient
from config_service import ConfigService


def make_service(tmp_path, text="app.lan {\n\trespond \"ok\"\n}\n"):
    caddyfile = tmp_path / "Caddyfile"
    caddyfile.write_text(text)
    client = CaddyClient("http://127.0.0.1:9", "caddy-does-not-exist")
    service = ConfigService(
        str(caddyfile), str(tmp_path / "backups"), client)
    return service, caddyfile


def test_archive_contents_and_manifest(tmp_path):
    service, _ = make_service(tmp_path)
    service.save("app.lan {\n\trespond \"v2\"\n}\n")
    data, filename, manifest = backup_mod.build_caddy_archive(
        service, service.client, str(tmp_path / "no-data"))
    assert filename.startswith("caddy-config-")
    assert filename.endswith(".tar.gz")
    assert manifest["contains_private_keys"] is False
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tar:
        names = tar.getnames()
        assert "Caddyfile" in names
        assert "manifest.json" in names
        assert any(n.startswith("backups/") for n in names)
        content = tar.extractfile("Caddyfile").read().decode()
        assert "v2" in content
        loaded = json.loads(
            tar.extractfile("manifest.json").read().decode())
        assert loaded["files"] == manifest["files"]


def test_archive_excludes_certs_by_default(tmp_path):
    service, _ = make_service(tmp_path)
    data_dir = tmp_path / "caddy-data"
    cert_dir = data_dir / "certificates" / "acme" / "app.lan"
    cert_dir.mkdir(parents=True)
    (cert_dir / "app.lan.key").write_text("PRIVATE KEY")
    (cert_dir / "app.lan.crt").write_text("CERT")
    data, _name, manifest = backup_mod.build_caddy_archive(
        service, service.client, str(data_dir))
    assert b"PRIVATE KEY" not in data
    assert manifest["contains_private_keys"] is False


def test_archive_includes_certs_only_when_asked(tmp_path):
    service, _ = make_service(tmp_path)
    data_dir = tmp_path / "caddy-data"
    cert_dir = data_dir / "certificates" / "acme" / "app.lan"
    cert_dir.mkdir(parents=True)
    (cert_dir / "app.lan.key").write_text("PRIVATE KEY")
    data, _name, manifest = backup_mod.build_caddy_archive(
        service, service.client, str(data_dir), include_certs=True)
    assert manifest["contains_private_keys"] is True
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tar:
        names = tar.getnames()
        key = next(n for n in names if n.endswith(".key"))
        assert tar.extractfile(key).read() == b"PRIVATE KEY"
        assert tar.getmember(key).mode == 0o600


def test_teleporter_filename_preserves_extension():
    assert backup_mod.teleporter_filename("x.zip").endswith(".zip")
    assert backup_mod.teleporter_filename(
        "teleporter.tar.gz").endswith(".tar.gz")
    assert backup_mod.teleporter_filename("").endswith(".zip")
    assert backup_mod.teleporter_filename(
        "../../etc/passwd.zip").endswith(".zip")
    assert "/" not in backup_mod.teleporter_filename(
        "../../etc/passwd.zip")


def test_audit_appends_and_never_raises(tmp_path):
    log = tmp_path / "audit.log"
    backup_mod.audit(str(log), "test-event", "detail")
    backup_mod.audit("/nonexistent-dir/audit.log", "x")
    assert "test-event" in log.read_text()
