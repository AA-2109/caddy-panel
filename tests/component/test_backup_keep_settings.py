"""Component tests: Settings -> Backups to keep."""
from conftest import csrf


def _seed_backups(panel, count):
    backup_dir = panel["tmp"] / "backups"
    backup_dir.mkdir(exist_ok=True)
    names = []
    for i in range(count):
        name = f"Caddyfile.20261212T12000{i}.000000Z.bak"
        (backup_dir / name).write_text(
            panel["caddyfile"].read_text())
        names.append(name)
    return names  # oldest first


def _remaining(panel):
    backup_dir = panel["tmp"] / "backups"
    return sorted(p.name for p in backup_dir.glob("*.bak"))


def _save_keep(client, value):
    token = csrf(client, "/settings")
    response = client.post("/settings/backups", data={
        "csrf_token": token, "backup_keep": str(value)})
    assert response.status_code == 302
    return client.get("/settings").get_data(as_text=True)


def test_settings_shows_default_and_saves(authed):
    client = authed["client"]
    html = client.get("/settings").get_data(as_text=True)
    assert "Backups to keep" in html
    assert 'value="20"' in html
    assert "(keep 20)" in html
    html = _save_keep(client, 5)
    assert "Backups to keep saved: 5" in html
    assert 'value="5"' in html
    assert "(keep 5)" in html
    history = client.get("/history").get_data(as_text=True)
    assert "last 5 kept" in history


def test_invalid_values_rejected(authed):
    client = authed["client"]
    for bad in ("0", "501", "-3", "abc", "2.5", ""):
        html = _save_keep(client, bad)
        assert "between 1 and 500" in html, bad
        assert 'value="20"' in html, bad


def test_save_prunes_immediately_keeps_newest(authed):
    names = _seed_backups(authed, 5)
    html = _save_keep(authed["client"], 2)
    assert "Pruned 3 older backups now" in html
    assert _remaining(authed) == sorted(names[3:])


def test_pruning_after_config_save_with_small_keep(authed):
    client = authed["client"]
    _save_keep(client, 2)
    base = authed["caddyfile"].read_text()
    for i in range(4):
        token = csrf(client, "/raw")
        response = client.post(
            "/api/save/raw",
            json={"text": base + f"\n# change {i}\n",
                  "dns_add": False, "dns_remove": False},
            headers={"X-CSRF-Token": token})
        assert response.status_code == 200, response.get_json()
        base = authed["caddyfile"].read_text()
    assert len(_remaining(authed)) == 2


def test_db_setting_overrides_env_default(authed):
    # cfg.backup_keep is the BACKUP_KEEP env value (20 in the
    # fixture); once saved in Settings, the DB value wins.
    client = authed["client"]
    ext = authed["app"].extensions["caddy_panel"]
    assert ext["config"].backup_keep == 20
    _save_keep(client, 3)
    html = client.get("/settings").get_data(as_text=True)
    assert "(keep 3)" in html
    assert ext["service"].backup_keep == 3
    history = client.get("/history").get_data(as_text=True)
    assert "last 3 kept" in history
