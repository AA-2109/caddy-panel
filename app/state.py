"""SQLite-backed server-side state.

Sessions and brute-force lockouts persist across restarts and are
shared by gunicorn workers.  The same database holds panel settings
(currently the optional Pi-hole connection); the database file is
created mode 0600 because a Pi-hole password may be stored in it.
"""
import os
import sqlite3
from contextlib import contextmanager

_SCHEMA = """
CREATE TABLE IF NOT EXISTS sessions (
    sid TEXT PRIMARY KEY,
    last_seen REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS login_failures (
    ip TEXT NOT NULL,
    ts REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_login_failures_ip
    ON login_failures(ip, ts);
CREATE TABLE IF NOT EXISTS lockouts (
    ip TEXT PRIMARY KEY,
    locked_until REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS app_settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
"""


class StateStore:
    def __init__(self, path):
        self.path = path

    @contextmanager
    def _connect(self):
        conn = sqlite3.connect(self.path, timeout=30)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA synchronous=NORMAL")
            conn.execute("PRAGMA busy_timeout=30000")
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def initialize(self):
        parent = os.path.dirname(os.path.abspath(self.path))
        os.makedirs(parent, exist_ok=True)
        with self._connect() as conn:
            conn.executescript(_SCHEMA)
        try:
            os.chmod(self.path, 0o600)
        except OSError:
            pass

    def clear_all(self):
        with self._connect() as conn:
            for table in ("sessions", "login_failures", "lockouts",
                          "app_settings"):
                conn.execute(f"DELETE FROM {table}")

    # --- sessions -----------------------------------------------------
    def create_session(self, sid, now):
        with self._connect() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO sessions(sid, last_seen) "
                "VALUES (?, ?)", (sid, now))

    def touch_session(self, sid, now, timeout):
        with self._connect() as conn:
            row = conn.execute(
                "SELECT last_seen FROM sessions WHERE sid = ?",
                (sid,)).fetchone()
            if row is None:
                return False
            if now - row["last_seen"] > timeout:
                conn.execute("DELETE FROM sessions WHERE sid = ?", (sid,))
                return False
            conn.execute(
                "UPDATE sessions SET last_seen = ? WHERE sid = ?",
                (now, sid))
            return True

    def delete_other_sessions(self, keep_sid):
        """Invalidate every session except keep_sid (password change)."""
        with self._connect() as conn:
            if keep_sid:
                conn.execute(
                    "DELETE FROM sessions WHERE sid != ?", (keep_sid,))
            else:
                conn.execute("DELETE FROM sessions")

    def delete_session(self, sid):
        if not sid:
            return
        with self._connect() as conn:
            conn.execute("DELETE FROM sessions WHERE sid = ?", (sid,))

    # --- login failures / lockouts ------------------------------------
    def locked_until(self, ip, now):
        with self._connect() as conn:
            row = conn.execute(
                "SELECT locked_until FROM lockouts WHERE ip = ?",
                (ip,)).fetchone()
            if row is None:
                return 0
            if row["locked_until"] <= now:
                conn.execute("DELETE FROM lockouts WHERE ip = ?", (ip,))
                return 0
            return row["locked_until"]

    def record_failure(self, ip, now, max_attempts, window, lockout):
        """Record a failed login; True if this failure locks the IP."""
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                "DELETE FROM login_failures WHERE ip = ? AND ts <= ?",
                (ip, now - window))
            conn.execute(
                "INSERT INTO login_failures(ip, ts) VALUES (?, ?)",
                (ip, now))
            count = conn.execute(
                "SELECT COUNT(*) AS n FROM login_failures WHERE ip = ?",
                (ip,)).fetchone()["n"]
            if count >= max_attempts:
                conn.execute(
                    "INSERT OR REPLACE INTO lockouts(ip, locked_until) "
                    "VALUES (?, ?)", (ip, now + lockout))
                conn.execute(
                    "DELETE FROM login_failures WHERE ip = ?", (ip,))
                return True
            return False

    def clear_login_state(self, ip):
        with self._connect() as conn:
            conn.execute("DELETE FROM login_failures WHERE ip = ?", (ip,))
            conn.execute("DELETE FROM lockouts WHERE ip = ?", (ip,))

    def failure_count(self, ip, now, window):
        with self._connect() as conn:
            return conn.execute(
                "SELECT COUNT(*) AS n FROM login_failures "
                "WHERE ip = ? AND ts > ?", (ip, now - window)
            ).fetchone()["n"]

    # --- panel settings -------------------------------------------------
    def get_setting(self, key, default=""):
        with self._connect() as conn:
            row = conn.execute(
                "SELECT value FROM app_settings WHERE key = ?",
                (key,)).fetchone()
            return default if row is None else row["value"]

    def set_setting(self, key, value):
        with self._connect() as conn:
            if value is None:
                conn.execute(
                    "DELETE FROM app_settings WHERE key = ?", (key,))
            else:
                conn.execute(
                    "INSERT OR REPLACE INTO app_settings(key, value) "
                    "VALUES (?, ?)", (key, str(value)))

    def get_settings(self, prefix=""):
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT key, value FROM app_settings WHERE key LIKE ?",
                (prefix + "%",)).fetchall()
            return {row["key"]: row["value"] for row in rows}
