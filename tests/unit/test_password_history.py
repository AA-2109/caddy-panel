"""Unit tests: password change validation/precedence, history labels."""
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "app"))
import auth  # noqa: E402
from config_service import (changes_label, format_backup_time,  # noqa: E402
                            human_size, parse_backup_timestamp)
from state import StateStore  # noqa: E402


def test_validate_new_password():
    ok = auth.validate_new_password
    assert ok("old-password-1", "new-password-1", "new-password-1") \
        is None
    assert "12" in ok("old-password-1", "short", "short")
    assert "72" in ok("old-password-1", "x" * 73, "x" * 73)
    assert "match" in ok("old-password-1", "new-password-1",
                         "new-password-2")
    assert "differ" in ok("same-password-1", "same-password-1",
                          "same-password-1")


def test_hash_precedence(tmp_path):
    store = StateStore(str(tmp_path / "state.sqlite3"))
    store.initialize()
    assert auth.effective_password_hash(store, "env-hash") == "env-hash"
    assert not auth.password_changed_in_panel(store)
    store.set_setting(auth.PASSWORD_HASH_SETTING, "db-hash")
    assert auth.effective_password_hash(store, "env-hash") == "db-hash"
    assert auth.password_changed_in_panel(store)
    store.set_setting(auth.PASSWORD_HASH_SETTING, None)  # reset path
    assert auth.effective_password_hash(store, "env-hash") == "env-hash"


def test_delete_other_sessions(tmp_path):
    store = StateStore(str(tmp_path / "state.sqlite3"))
    store.initialize()
    store.create_session("keep", 1000.0)
    store.create_session("other", 1000.0)
    store.delete_other_sessions("keep")
    assert store.touch_session("keep", 1001.0, 1800)
    assert not store.touch_session("other", 1001.0, 1800)


def test_backup_time_labels():
    moment = datetime(2026, 12, 12, 12, 41, 50, tzinfo=timezone.utc)
    label, relative = format_backup_time(
        "20261212T124150.512150Z",
        now=moment + timedelta(hours=2, minutes=1))
    assert "Dec 2026" in label and ":" in label
    assert relative == "2 hours ago"
    _label, relative = format_backup_time(
        "20261212T124150Z", now=moment + timedelta(seconds=30))
    assert relative == "just now"
    assert parse_backup_timestamp("garbage") is None
    assert format_backup_time("garbage") == ("garbage", "")


def test_human_size_and_changes():
    assert human_size(757) == "757 B"
    assert human_size(2048) == "2.0 KiB"
    assert changes_label(0, 0) == "identical to current"
    assert changes_label(1, 1) == \
        "1 line removed, 1 line added since backup"
    assert changes_label(3, 0) == "3 lines added since backup"
    assert changes_label(0, 4) == "4 lines removed since backup"


def test_human_time_dashboard_label():
    from config_service import format_cert_expiry, human_time
    moment = datetime(2026, 12, 12, 13, 43, 31, tzinfo=timezone.utc)
    label = human_time(moment, now=moment + timedelta(minutes=26))
    # No raw ISO/microseconds; local date + relative, like history.
    assert "2026-12-12T" not in label and "." not in label.split("·")[0]
    assert "Dec 2026" in label
    assert label.endswith("· 26 minutes ago")
    future = human_time(moment + timedelta(days=400), now=moment)
    assert future.endswith("· in 1 year")


def test_format_cert_expiry_openssl_date():
    from config_service import format_cert_expiry
    now = datetime(2026, 12, 12, tzinfo=timezone.utc)
    label = format_cert_expiry("Dec 12 13:43:31 2027 GMT", now=now)
    assert "Dec 2027" in label and "in 1 year" in label
    assert format_cert_expiry("") == ""
    assert format_cert_expiry("garbage") == "garbage"
