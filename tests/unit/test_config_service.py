import pytest

from config_service import ConfigService, SaveError
from conftest import write_fake_caddy


class FakeClient:
    """CaddyClient stand-in with scriptable adapt/load."""

    def __init__(self):
        self.loaded = []
        self.reject = False
        self.unreachable = False
        self.reload_file_ok = True

    def adapt(self, text):
        from caddy_client import AdaptResult, ValidationError
        if "BADCONFIG" in text:
            raise ValidationError("adapt: BADCONFIG invalid")
        return AdaptResult(b'{"apps": {}}', "fake", [])

    def load(self, text, adapted_json):
        from caddy_client import AdminUnreachable, ReloadRejected
        if self.unreachable:
            raise AdminUnreachable("admin API unreachable")
        if self.reject or "REJECTLOAD" in text:
            raise ReloadRejected("load rejected by caddy")
        self.loaded.append(text)

    def reload_file(self, path):
        from caddy_client import AdminUnreachable
        if not self.reload_file_ok:
            raise AdminUnreachable("caddy reload failed")


def make(tmp_path, client=None, text="app.lan {\n\trespond \"ok\"\n}\n"):
    caddyfile = tmp_path / "Caddyfile"
    caddyfile.write_text(text)
    client = client or FakeClient()
    service = ConfigService(
        str(caddyfile), str(tmp_path / "backups"), client,
        backup_keep=3)
    return service, caddyfile, client


def test_save_writes_backup_and_reloads(tmp_path):
    service, caddyfile, client = make(tmp_path)
    result = service.save("app.lan {\n\trespond \"v2\"\n}\n")
    assert result.reloaded
    assert "v2" in caddyfile.read_text()
    assert len(service.list_backups()) == 1
    assert client.loaded and "v2" in client.loaded[0]


def test_validation_failure_touches_nothing(tmp_path):
    service, caddyfile, _client = make(tmp_path)
    with pytest.raises(SaveError):
        service.save("BADCONFIG here\n")
    assert "ok" in caddyfile.read_text()
    assert service.list_backups() == []


def test_reload_rejection_rolls_back(tmp_path):
    service, caddyfile, client = make(tmp_path)
    with pytest.raises(SaveError) as excinfo:
        service.save("app.lan {\n\trespond \"REJECTLOAD\"\n}\n")
    assert "rolled back" in str(excinfo.value).lower()
    assert "ok" in caddyfile.read_text()
    # Old config was reloaded after rollback.
    assert any("ok" in text for text in client.loaded)


def test_admin_unreachable_falls_back_to_reload_file(tmp_path):
    client = FakeClient()
    client.unreachable = True
    service, caddyfile, _ = make(tmp_path, client)
    result = service.save("app.lan {\n\trespond \"v2\"\n}\n")
    assert result.reloaded
    assert any("caddy reload" in w["message"]
               for w in result.warnings)


def test_both_reload_paths_down_warns_but_saves(tmp_path):
    client = FakeClient()
    client.unreachable = True
    client.reload_file_ok = False
    service, caddyfile, _ = make(tmp_path, client)
    result = service.save("app.lan {\n\trespond \"v2\"\n}\n")
    assert not result.reloaded
    assert any("NOT reloaded" in w["message"]
               for w in result.warnings)
    assert "v2" in caddyfile.read_text()


def test_no_change_save_is_noop(tmp_path):
    service, caddyfile, client = make(tmp_path)
    result = service.save(caddyfile.read_text())
    assert "No changes" in result.message
    assert service.list_backups() == []
    assert client.loaded == []


def test_empty_candidate_refused(tmp_path):
    service, _c, _client = make(tmp_path)
    with pytest.raises(SaveError):
        service.save("   \n")


def test_backup_pruning_and_restore(tmp_path):
    service, caddyfile, _client = make(tmp_path)
    for i in range(5):
        service.save(f"app.lan {{\n\trespond \"v{i}\"\n}}\n")
    backups = service.list_backups()
    assert len(backups) == 3  # backup_keep
    result = service.restore(backups[-1]["name"])
    assert result.reloaded


def test_backup_name_traversal_rejected(tmp_path):
    service, _c, _client = make(tmp_path)
    with pytest.raises(SaveError):
        service.read_backup("../../etc/passwd")
    with pytest.raises(SaveError):
        service.restore("Caddyfile.not-a-timestamp.bak")


def test_fake_caddy_binary_adapt(tmp_path):
    from caddy_client import CaddyClient, ValidationError
    binary = write_fake_caddy(tmp_path / "caddy")
    client = CaddyClient("http://127.0.0.1:9", binary)
    result = client.adapt("app.lan {\n\trespond \"ok\"\n}\n")
    assert result.method == "binary"
    assert result.adapted_json
    with pytest.raises(ValidationError):
        client.adapt("BADCONFIG\n")
    assert client.version() == "v2.10.2 fake"


def test_missing_binary_parser_fallback_warns(tmp_path):
    from caddy_client import CaddyClient, ValidationError
    client = CaddyClient("http://127.0.0.1:9", "no-such-caddy-bin")
    result = client.adapt("app.lan {\n\trespond \"ok\"\n}\n")
    assert result.method == "parser-only"
    assert result.warnings
    with pytest.raises(ValidationError):
        client.adapt("app.lan {\n")
    status = client.status()
    assert status["reachable"] is False
