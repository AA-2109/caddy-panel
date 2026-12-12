import time

import pytest

import auth
from settings import AppConfig
from state import StateStore


def test_validate_secrets():
    auth.validate_secrets("long enough password", "x" * 16)
    with pytest.raises(RuntimeError):
        auth.validate_secrets("short", "x" * 16)
    with pytest.raises(RuntimeError):
        auth.validate_secrets("long enough password", "short")
    with pytest.raises(RuntimeError):
        auth.validate_secrets("", "")
    with pytest.raises(RuntimeError):
        auth.validate_secrets("a" * 73, "x" * 16)


def test_password_candidate():
    assert auth.password_candidate("abc") == "abc"
    assert auth.password_candidate("a" * 73) != "a" * 73


def test_sessions_and_lockout(tmp_path):
    store = StateStore(str(tmp_path / "state.sqlite3"))
    store.initialize()
    now = time.time()
    store.create_session("sid-1", now)
    assert store.touch_session("sid-1", now + 10, 1800)
    assert not store.touch_session("sid-1", now + 4000, 1800)
    store.create_session("sid-2", now)
    store.delete_session("sid-2")
    assert not store.touch_session("sid-2", now, 1800)
    for _ in range(4):
        assert not store.record_failure("1.2.3.4", now, 5, 900, 900)
    assert store.record_failure("1.2.3.4", now, 5, 900, 900)
    assert store.locked_until("1.2.3.4", now) > now
    store.clear_login_state("1.2.3.4")
    assert store.locked_until("1.2.3.4", now) == 0


def test_settings_store(tmp_path):
    store = StateStore(str(tmp_path / "state.sqlite3"))
    store.initialize()
    store.set_setting("pihole_url", "http://192.168.1.2")
    store.set_setting("other", "x")
    assert store.get_settings("pihole_") == {
        "pihole_url": "http://192.168.1.2"}


def test_config_defaults_and_env(monkeypatch):
    monkeypatch.setenv("HOST_IP", "192.168.1.10")
    monkeypatch.setenv("CADDYFILE_PATH", "/tmp/Caddyfile")
    monkeypatch.delenv("PIHOLE_RECORD_IP", raising=False)
    cfg = AppConfig.from_env()
    assert cfg.pihole_record_ip == "192.168.1.10"
    assert cfg.caddy_admin_url == "http://127.0.0.1:2019"
    cfg = AppConfig.from_env({"pihole_record_ip": "10.0.0.1"})
    assert cfg.pihole_record_ip == "10.0.0.1"
