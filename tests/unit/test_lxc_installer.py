"""LXC installer summary wording: fresh install vs upgrade.

Regression test for the upgrade message claiming an "initial admin
password above" when none was generated or printed (existing env
file kept). The summary must branch on whether a password was
actually generated.
"""
import subprocess
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
INSTALL = REPO_ROOT / "lxc" / "install.sh"


def _text():
    return INSTALL.read_text(encoding="utf-8")


def test_install_script_parses():
    result = subprocess.run(["bash", "-n", str(INSTALL)],
                            capture_output=True, text=True)
    assert result.returncode == 0, result.stderr


def test_summary_branches_on_generated_password():
    text = _text()
    # Tracked explicitly, set only in the fresh-install branch.
    assert 'GENERATED_PASSWORD=""' in text
    assert 'GENERATED_PASSWORD="$ADMIN_PASSWORD"' in text
    assert 'if [[ -n "$GENERATED_PASSWORD" ]]; then' in text
    # The misleading unconditional wording is gone.
    assert "initial admin password above (or the" not in text


def test_upgrade_summary_says_password_unchanged():
    text = _text()
    assert "Admin password: unchanged (upgrade)" in text
    assert "RESET_ADMIN_PASSWORD=1" in text


def test_initial_password_file_in_state_dir():
    text = _text()
    assert 'INITIAL_PASSWORD_FILE="$STATE_DIR/INITIAL_ADMIN_PASSWORD"' \
        in text
    assert 'LEGACY_INITIAL_PASSWORD_FILE="/root/INITIAL_ADMIN_PASSWORD"' \
        in text
    # Upgrade cleanup of stale files once password changed.
    assert "password_changed_in_panel" in text
    assert "Removed stale initial password file" in text
    assert "deleted automatically" in text


def test_delete_initial_password_files_helper(tmp_path):
    import auth
    state_db = tmp_path / "state.sqlite3"
    initial = tmp_path / "INITIAL_ADMIN_PASSWORD"
    legacy = tmp_path / "legacy" / "INITIAL_ADMIN_PASSWORD"
    legacy.parent.mkdir()
    initial.write_text("secret\n")
    legacy.write_text("secret\n")
    deleted, may_remain = auth.delete_initial_password_files(
        str(state_db), legacy_path=str(legacy))
    assert not initial.exists() and not legacy.exists()
    assert len(deleted) == 2 and may_remain is False
    # Absent files: no error, nothing deleted.
    deleted, may_remain = auth.delete_initial_password_files(
        str(state_db), legacy_path=str(legacy))
    assert deleted == [] and may_remain is False
