"""Safe save pipeline: validate -> backup -> atomic replace ->
reload -> rollback on rejection.  Pi-hole DNS is deliberately NOT
part of this pipeline; routes apply DNS afterwards and report both
outcomes separately, so a Pi-hole outage can never block Caddy.
"""
import difflib
import fcntl
import os
import re
import tempfile
import threading
from dataclasses import dataclass, field
from datetime import datetime, timezone

from caddy_client import (AdaptUnavailable, AdminUnreachable, CaddyError,
                          ReloadRejected, ValidationError,
                          parse_adapt_errors)
from settings import resolve_backup_keep

_BACKUP_RE = re.compile(
    r"^Caddyfile\.(\d{8}T\d{6}(?:\.\d+)?Z)(?:\.(\d+))?\.bak$")


class SaveError(CaddyError):
    pass


def _warning(message):
    """Structured warning without a source location."""
    return {"line": None, "column": None, "message": message,
            "fix": None}


def parse_backup_timestamp(timestamp):
    """'20261212T124150.512150Z' -> aware datetime (UTC), or None."""
    try:
        return datetime.strptime(
            timestamp, "%Y%m%dT%H%M%S.%fZ").replace(
                tzinfo=timezone.utc)
    except ValueError:
        pass
    try:
        return datetime.strptime(
            timestamp, "%Y%m%dT%H%M%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def relative_label(moment, now=None):
    """'26 minutes ago' / 'in 11 months' for an aware datetime."""
    now = now or datetime.now(timezone.utc)
    seconds = (now - moment).total_seconds()
    future = seconds < 0
    seconds = abs(seconds)
    if seconds < 60:
        return "in under a minute" if future else "just now"
    for limit, divisor, unit in (
            (3600, 60, "minute"), (86400, 3600, "hour"),
            (86400 * 30, 86400, "day"),
            (86400 * 365, 86400 * 30, "month"),
            (None, 86400 * 365, "year")):
        if limit is None or seconds < limit:
            count = int(seconds // divisor)
            text = f"{count} {unit}{'s' if count != 1 else ''}"
            return f"in {text}" if future else f"{text} ago"
    return ""


def human_time(moment, now=None, with_seconds=False):
    """'12 Dec 2026, 14:43 · 26 minutes ago' in local time.

    The dashboard/history display format — never a raw ISO string
    with microseconds.
    """
    local = moment.astimezone()
    label = local.strftime(
        "%d %b %Y, %H:%M:%S" if with_seconds else "%d %b %Y, %H:%M")
    relative = relative_label(moment, now)
    return f"{label} · {relative}" if relative else label


def format_backup_time(timestamp, now=None):
    """(human local label, relative label) for a backup timestamp."""
    moment = parse_backup_timestamp(timestamp)
    if moment is None:
        return timestamp, ""
    local = moment.astimezone()
    label = local.strftime("%d %b %Y, %H:%M:%S")
    return label, relative_label(moment, now)


def format_cert_expiry(raw, now=None):
    """openssl notAfter ('Dec 12 13:43:31 2027 GMT') -> human label."""
    if not raw:
        return ""
    try:
        moment = datetime.strptime(
            " ".join(raw.split()), "%b %d %H:%M:%S %Y %Z").replace(
                tzinfo=timezone.utc)
    except ValueError:
        return raw
    return human_time(moment, now)


def human_size(size):
    if size < 1024:
        return f"{size} B"
    if size < 1024 * 1024:
        return f"{size / 1024:.1f} KiB"
    return f"{size / (1024 * 1024):.1f} MiB"


def changes_label(added, removed):
    """Label for backup -> current changes (old -> new direction).

    ``added`` lines exist only in the current config (added since
    the backup); ``removed`` lines exist only in the backup
    (deleted since the backup).
    """
    if not added and not removed:
        return "identical to current"
    parts = []
    if removed:
        parts.append(
            f"{removed} line{'s' if removed != 1 else ''} removed")
    if added:
        parts.append(f"{added} line{'s' if added != 1 else ''} added")
    return ", ".join(parts) + " since backup"


@dataclass
class SaveResult:
    ok: bool
    message: str
    reloaded: bool = False
    backup_name: str | None = None
    validation_method: str = ""
    warnings: list = field(default_factory=list)


def diff_summary(old, new):
    diff = list(difflib.unified_diff(
        old.splitlines(), new.splitlines(), lineterm=""))
    added = sum(1 for line in diff
                if line.startswith("+") and not line.startswith("+++"))
    removed = sum(1 for line in diff
                  if line.startswith("-") and not line.startswith("---"))
    return {"added": added, "removed": removed,
            "diff": "\n".join(diff)}


class ConfigService:
    def __init__(self, caddyfile_path, backup_dir, client,
                 backup_keep=20):
        self.caddyfile_path = caddyfile_path
        self.backup_dir = backup_dir
        self.client = client
        # int, or a zero-arg callable returning the current
        # retention (Settings -> Backups to keep), resolved on
        # every prune so changes take effect without a restart.
        self._backup_keep = backup_keep
        self._lock = threading.Lock()

    @property
    def backup_keep(self):
        value = self._backup_keep() \
            if callable(self._backup_keep) else self._backup_keep
        return resolve_backup_keep(value, 20)

    @backup_keep.setter
    def backup_keep(self, value):
        self._backup_keep = value

    # --- reading --------------------------------------------------------
    def read_current(self):
        try:
            with open(self.caddyfile_path, encoding="utf-8") as handle:
                return handle.read(), True
        except FileNotFoundError:
            return "", False
        except OSError as exc:
            raise SaveError(
                f"cannot read {self.caddyfile_path}: {exc}") from exc

    def file_info(self):
        try:
            stat = os.stat(self.caddyfile_path)
        except OSError:
            return {"path": self.caddyfile_path, "exists": False,
                    "size": 0, "size_label": human_size(0),
                    "modified": None, "modified_label": None}
        return {
            "path": self.caddyfile_path,
            "exists": True,
            "size": stat.st_size,
            "size_label": human_size(stat.st_size),
            "modified": datetime.fromtimestamp(
                stat.st_mtime, timezone.utc).isoformat(),
            "modified_label": human_time(datetime.fromtimestamp(
                stat.st_mtime, timezone.utc)),
        }

    # --- backups ----------------------------------------------------------
    def list_backups(self):
        current, _exists = self.read_current()
        backups = []
        try:
            names = os.listdir(self.backup_dir)
        except OSError:
            names = []
        for name in sorted(names, reverse=True):
            match = _BACKUP_RE.match(name)
            if not match:
                continue
            path = os.path.join(self.backup_dir, name)
            try:
                with open(path, encoding="utf-8") as handle:
                    content = handle.read()
                stat = os.stat(path)
            except OSError:
                continue
            # Old -> new: backup is the old side, current the new.
            summary = diff_summary(content, current)
            label, relative = format_backup_time(match.group(1))
            backups.append({
                "name": name,
                "timestamp": match.group(1),
                "label": label,
                "relative": relative,
                "size": stat.st_size,
                "size_label": human_size(stat.st_size),
                "added_since_backup": summary["added"],
                "removed_since_backup": summary["removed"],
                "changes_label": changes_label(
                    summary["added"], summary["removed"]),
            })
        return backups

    def read_backup(self, name):
        if not _BACKUP_RE.match(name or ""):
            raise SaveError("invalid backup name")
        path = os.path.join(self.backup_dir, name)
        try:
            with open(path, encoding="utf-8") as handle:
                return handle.read()
        except OSError as exc:
            raise SaveError(f"cannot read backup {name}: {exc}") from exc

    def _make_backup(self, current_text):
        os.makedirs(self.backup_dir, exist_ok=True)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S.%fZ")
        name = f"Caddyfile.{stamp}.bak"
        counter = 1
        while os.path.exists(os.path.join(self.backup_dir, name)):
            counter += 1
            name = f"Caddyfile.{stamp}.{counter}.bak"
        path = os.path.join(self.backup_dir, name)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(current_text)
            handle.flush()
            os.fsync(handle.fileno())
        return name

    def _prune_backups_locked(self):
        """Delete backups beyond retention; return removed names.

        Retention is at least 1 and backups list newest-first, so
        the most recent backup is never deleted.
        """
        backups = self.list_backups()
        removed = []
        for backup in backups[self.backup_keep:]:
            try:
                os.unlink(os.path.join(self.backup_dir, backup["name"]))
                removed.append(backup["name"])
            except OSError:
                pass
        return removed

    def _prune_backups(self):
        return self._prune_backups_locked()

    def prune_backups(self):
        """Prune now (e.g. retention just lowered in Settings).

        Takes the same lock as saves so it cannot race a save in
        progress.  Returns the removed backup names.
        """
        with self._lock:
            os.makedirs(self.backup_dir, exist_ok=True)
            lock_path = os.path.join(self.backup_dir, ".save.lock")
            with open(lock_path, "a+") as lock_handle:
                fcntl.flock(lock_handle, fcntl.LOCK_EX)
                return self._prune_backups_locked()

    # --- writing ----------------------------------------------------------
    def _atomic_write(self, text):
        directory = os.path.dirname(
            os.path.abspath(self.caddyfile_path))
        os.makedirs(directory, exist_ok=True)
        mode = 0o644
        try:
            mode = os.stat(self.caddyfile_path).st_mode & 0o777
        except OSError:
            pass
        fd, tmp = tempfile.mkstemp(
            dir=directory, prefix=".Caddyfile.panel-")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(text)
                handle.flush()
                os.fsync(handle.fileno())
            os.chmod(tmp, mode)
            os.replace(tmp, self.caddyfile_path)
            dir_fd = os.open(directory, os.O_DIRECTORY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        except OSError as exc:
            if os.path.exists(tmp):
                os.unlink(tmp)
            raise SaveError(
                f"cannot write {self.caddyfile_path}: {exc}. "
                "Check that the panel user owns the Caddyfile or "
                "its directory is group-writable (see README)."
            ) from exc

    def _reload(self, text, adapted_json):
        """Return (reloaded, warnings); raise ReloadRejected."""
        try:
            self.client.load(text, adapted_json)
            return True, []
        except AdminUnreachable as api_error:
            try:
                self.client.reload_file(self.caddyfile_path)
                return True, [_warning(
                    f"admin API unreachable ({api_error}); "
                    "reloaded via `caddy reload` instead")]
            except AdaptUnavailable:
                return False, [_warning(
                    "saved, but NOT reloaded: admin API unreachable "
                    "and no caddy binary available for `caddy "
                    "reload`. Caddy will pick the file up on its "
                    "next restart/reload.")]
            except AdminUnreachable:
                return False, [_warning(
                    "saved, but NOT reloaded: Caddy does not appear "
                    "to be running (admin API unreachable). Caddy "
                    "will pick the file up when it next starts.")]

    def save(self, candidate, source="editor"):
        with self._lock:
            os.makedirs(self.backup_dir, exist_ok=True)
            lock_path = os.path.join(self.backup_dir, ".save.lock")
            with open(lock_path, "a+") as lock_handle:
                fcntl.flock(lock_handle, fcntl.LOCK_EX)
                return self._save_locked(candidate, source)

    def _save_locked(self, candidate, source):
        if not isinstance(candidate, str) or not candidate.strip():
            raise SaveError("configuration is empty; refusing to save")
        if not candidate.endswith("\n"):
            candidate += "\n"
        current, exists = self.read_current()
        # Validate BEFORE touching the live file or making a backup
        # of a config we are not going to replace.
        try:
            adapted = self.client.adapt(candidate)
        except ValidationError as exc:
            raise SaveError(f"validation failed: {exc}",
                            errors=exc.errors,
                            warnings=exc.warnings) from exc
        if exists and candidate == current:
            return SaveResult(
                ok=True, message="No changes to save.",
                reloaded=False, validation_method=adapted.method,
                warnings=list(adapted.warnings))
        backup_name = self._make_backup(current) if exists else None
        self._atomic_write(candidate)
        try:
            reloaded, warnings = self._reload(
                candidate, adapted.adapted_json)
        except ReloadRejected as exc:
            rollback_note = self._rollback(current, exists)
            raise SaveError(
                f"Caddy rejected the new configuration: {exc}. "
                f"{rollback_note}",
                errors=exc.errors or parse_adapt_errors(str(exc)),
                warnings=list(adapted.warnings),
            ) from exc
        self._prune_backups()
        message = ("Configuration saved and reloaded."
                   if reloaded else
                   "Configuration saved (not reloaded, see warning).")
        return SaveResult(
            ok=True, message=message, reloaded=reloaded,
            backup_name=backup_name,
            validation_method=adapted.method,
            warnings=list(adapted.warnings) + warnings)

    def _rollback(self, previous_text, existed):
        try:
            if existed:
                self._atomic_write(previous_text)
            elif os.path.exists(self.caddyfile_path):
                os.unlink(self.caddyfile_path)
        except (OSError, SaveError) as exc:
            return f"ROLLBACK OF THE FILE ALSO FAILED: {exc}"
        try:
            adapted = self.client.adapt(previous_text) \
                if existed else None
            self._reload(previous_text,
                         adapted.adapted_json if adapted else None)
            return "Rolled back to the previous configuration."
        except CaddyError as exc:
            return ("File rolled back, but reloading the previous "
                    f"configuration failed: {exc}")

    def restore(self, backup_name):
        content = self.read_backup(backup_name)
        return self.save(content, source=f"restore:{backup_name}")
