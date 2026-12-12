"""Unit tests: backups-to-keep validation, precedence, pruning."""
import pytest

from config_service import ConfigService
from settings import parse_backup_keep, resolve_backup_keep


@pytest.mark.parametrize("value,expected", [
    (1, 1), (20, 20), (500, 500), ("3", 3), (" 7 ", 7),
])
def test_parse_backup_keep_valid(value, expected):
    assert parse_backup_keep(value) == expected


@pytest.mark.parametrize("value", [
    0, -1, 501, 10000, "", "abc", "3.5", 3.5, None, True, "1e3",
])
def test_parse_backup_keep_invalid(value):
    with pytest.raises(ValueError, match="between 1 and 500"):
        parse_backup_keep(value)


def test_resolve_precedence_db_over_env():
    # Stored panel setting wins; env is the initial default (the
    # installer always writes BACKUP_KEEP, so env-wins would make
    # the Settings field useless).
    assert resolve_backup_keep("3", 20) == 3
    assert resolve_backup_keep(None, 7) == 7
    assert resolve_backup_keep("", 7) == 7
    assert resolve_backup_keep(None, None) == 20
    # Corrupt values fall back safely, never to 0/unbounded.
    assert resolve_backup_keep("garbage", 7) == 7
    assert resolve_backup_keep("0", 7) == 7
    assert resolve_backup_keep(None, "garbage") == 20
    assert resolve_backup_keep(None, 99999) == 20


def _seed_backups(tmp_path, count):
    backup_dir = tmp_path / "backups"
    backup_dir.mkdir(exist_ok=True)
    names = []
    for i in range(count):
        name = f"Caddyfile.20261212T12000{i}.000000Z.bak"
        (backup_dir / name).write_text(f"# backup {i}\n")
        names.append(name)
    return names  # oldest first


def test_prune_respects_callable_retention(tmp_path):
    caddyfile = tmp_path / "Caddyfile"
    caddyfile.write_text("app.lan {\n\trespond \"ok\"\n}\n")
    names = _seed_backups(tmp_path, 5)
    keep = {"value": 5}
    service = ConfigService(
        str(caddyfile), str(tmp_path / "backups"), client=None,
        backup_keep=lambda: keep["value"])
    assert service.prune_backups() == []
    keep["value"] = 2  # changed in Settings, no restart
    removed = service.prune_backups()
    assert sorted(removed) == sorted(names[:3])
    remaining = [b["name"] for b in service.list_backups()]
    assert remaining == [names[4], names[3]]  # newest first


def test_prune_never_deletes_most_recent(tmp_path):
    caddyfile = tmp_path / "Caddyfile"
    caddyfile.write_text("app.lan {\n\trespond \"ok\"\n}\n")
    names = _seed_backups(tmp_path, 4)
    service = ConfigService(
        str(caddyfile), str(tmp_path / "backups"), client=None,
        backup_keep=1)
    service.prune_backups()
    assert [b["name"] for b in service.list_backups()] == [names[3]]
