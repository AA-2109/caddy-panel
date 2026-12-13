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


def test_installer_records_preinstall_marker_once():
    text = _text()
    assert 'INSTALLER_STATE="$ENV_DIR/installer-state"' in text
    assert 'if [[ ! -f "$INSTALLER_STATE" ]]; then' in text
    # Original metadata is captured before permissions are changed.
    assert text.index("CADDYFILE_OWNER=") < text.index(
        'chgrp caddypanel "$CADDY_DIR"')
    assert "caddy_group_member_before=" in text
    assert "caddy_dir_mode=" in text
    assert "caddyfile_mode=" in text


def test_uninstall_purge_reverts_only_marker_recorded_changes():
    text = (REPO_ROOT / "lxc" / "uninstall.sh").read_text(
        encoding="utf-8")
    assert "INSTALLER_STATE=/etc/caddy-panel/installer-state" in text
    # Marker is parsed, never sourced as shell code.
    assert 'done < "$INSTALLER_STATE"' in text
    assert 'source "$INSTALLER_STATE"' not in text
    assert '[[ "$USER_EXISTED" == "0" ]]' in text
    assert '[[ "$GROUP_EXISTED" == "0" ]]' in text
    assert '[[ "$CADDY_GROUP_MEMBER_BEFORE" == "0" ]]' in text
    assert "No installer marker was found" in text
    assert "Caddyfile contents were not touched" in text


def test_version_file_matches_app_version():
    import version

    assert (REPO_ROOT / "VERSION").read_text(
        encoding="utf-8").strip() == version.__version__ == "1.1.1"
    assert 'cp -a "$SOURCE_DIR/VERSION" "$APP_HOME/VERSION"' in _text()


def test_ci_and_dependabot_configuration_present():
    workflow = (REPO_ROOT / ".github" / "workflows" /
                "tests.yml").read_text(encoding="utf-8")
    assert "python -m pytest" in workflow
    assert "shellcheck lxc/install.sh lxc/uninstall.sh" in workflow
    dependabot = (REPO_ROOT / ".github" /
                  "dependabot.yml").read_text(encoding="utf-8")
    assert "package-ecosystem: pip" in dependabot
    assert "package-ecosystem: github-actions" in dependabot
    assert dependabot.count("interval: weekly") == 2
