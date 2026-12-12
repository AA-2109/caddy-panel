"""Authentication, CSRF, security headers, and small web helpers."""
import base64
import hashlib
import hmac
import os
import re
import secrets
import time
from functools import wraps

from flask import abort, jsonify, redirect, request, session, url_for

SESSION_TIMEOUT_SECONDS = 30 * 60
MAX_LOGIN_ATTEMPTS = 5
LOCKOUT_SECONDS = 15 * 60


def validate_secrets(admin_password, secret_key):
    """Fail closed on missing/weak secrets."""
    if not admin_password or len(admin_password) < 12:
        raise RuntimeError(
            "ADMIN_PASSWORD environment variable must be set to a "
            "password of at least 12 characters (see README). "
            "There is no default.")
    if len(admin_password.encode("utf-8")) > 72:
        raise RuntimeError(
            "ADMIN_PASSWORD must be at most 72 bytes (bcrypt limit).")
    if len(secret_key) < 16:
        raise RuntimeError(
            "SECRET_KEY environment variable must be set to at least "
            "16 characters (see README). It must stay stable across "
            "restarts.")


def is_authenticated(store, now=None):
    sid = session.get("sid")
    if not sid or not session.get("authenticated"):
        return False
    return store.touch_session(
        sid, time.time() if now is None else now, SESSION_TIMEOUT_SECONDS)


def login_required(store):
    """Decorator factory: bounce unauthenticated requests to /login.

    API calls get a clean JSON 401 instead of an HTML redirect the
    fetch() client cannot usefully follow.
    """
    def decorator(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            if not is_authenticated(store):
                if request.path.startswith("/api/"):
                    return jsonify(
                        error="Session expired. Log in again."), 401
                return redirect(url_for("login"))
            return view(*args, **kwargs)
        return wrapped
    return decorator


def inject_csrf_token():
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_urlsafe(32)
    return {"csrf_token": session["csrf_token"]}


def check_csrf():
    """Require the session CSRF token on every POST.

    HTML forms send it as a field; the vanilla-JS editors send it as
    the X-CSRF-Token header.
    """
    if request.method != "POST":
        return None
    expected = session.get("csrf_token", "")
    sent = (request.form.get("csrf_token")
            or request.headers.get("X-CSRF-Token", ""))
    if not expected or not hmac.compare_digest(expected, sent):
        abort(400, "Invalid or missing CSRF token.")
    return None


def security_headers(response):
    response.headers.setdefault(
        "Strict-Transport-Security", "max-age=31536000; includeSubDomains")
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'self'; script-src 'self'; style-src 'self'; "
        "img-src 'self' data:; connect-src 'self'; "
        "frame-ancestors 'none'; base-uri 'self'; form-action 'self'")
    return response


def cert_fingerprint(cert_path):
    """SHA-256 fingerprint of a PEM certificate, or None."""
    try:
        with open(cert_path, "r", encoding="utf-8") as cert_file:
            pem = cert_file.read()
    except OSError:
        return None
    match = re.search(
        r"-----BEGIN CERTIFICATE-----(.+?)-----END CERTIFICATE-----",
        pem, re.DOTALL)
    if not match:
        return None
    try:
        der = base64.b64decode(
            re.sub(r"\s+", "", match.group(1)), validate=True)
    except (ValueError, base64.binascii.Error):
        return None
    digest = hashlib.sha256(der).hexdigest().upper()
    return ":".join(digest[i:i + 2] for i in range(0, len(digest), 2))


def password_candidate(password):
    """bcrypt only uses the first 72 bytes; reject longer input
    outright instead of silently truncating."""
    if 0 < len(password.encode("utf-8")) <= 72:
        return password
    return "invalid-password-placeholder"


def start_session(store, now=None):
    """Rotate the Flask session and register a server-side session."""
    session.clear()
    session.permanent = True
    sid = secrets.token_urlsafe(32)
    store.create_session(sid, time.time() if now is None else now)
    session["sid"] = sid
    session["authenticated"] = True
    session["csrf_token"] = secrets.token_urlsafe(32)
    return sid


def end_session(store):
    store.delete_session(session.get("sid"))
    session.clear()


# --- admin password (env bootstrap, DB override) --------------------------
# ADMIN_PASSWORD from the environment is the initial password. Once
# changed in Settings, the bcrypt hash in the state DB takes
# precedence and the env value no longer logs in. Recovery: set
# RESET_ADMIN_PASSWORD=1 (with ADMIN_PASSWORD set to the desired
# password) and restart once; the DB hash is cleared and the env
# password works again. Remove the flag afterwards.
PASSWORD_HASH_SETTING = "admin_password_hash"


def effective_password_hash(store, env_password_hash):
    """DB-stored hash wins; env hash is the bootstrap fallback."""
    return store.get_setting(PASSWORD_HASH_SETTING) or env_password_hash


def password_changed_in_panel(store):
    return bool(store.get_setting(PASSWORD_HASH_SETTING))


def validate_new_password(current, new, confirm):
    """Error message for a proposed password change, or None."""
    if len(new or "") < 12:
        return "New password must be at least 12 characters."
    if len(new.encode("utf-8")) > 72:
        return "New password must be at most 72 bytes (bcrypt limit)."
    if new != confirm:
        return "New password and confirmation do not match."
    if new == current:
        return "New password must differ from the current one."
    return None


# The installer writes the generated initial password to a file in
# the state directory (service-user-owned, mode 600) so the panel
# can delete it automatically on the first password change. Older
# installs used /root/INITIAL_ADMIN_PASSWORD, which the unprivileged
# panel cannot remove; the installer (root) cleans that up on
# upgrade once the password has been changed.
INITIAL_PASSWORD_FILENAME = "INITIAL_ADMIN_PASSWORD"
LEGACY_INITIAL_PASSWORD_FILE = "/root/INITIAL_ADMIN_PASSWORD"


def initial_password_file(state_db_path):
    """Path of the initial-password file next to the state DB."""
    return os.path.join(
        os.path.dirname(os.path.abspath(state_db_path)),
        INITIAL_PASSWORD_FILENAME)


def delete_initial_password_files(
        state_db_path, legacy_path=LEGACY_INITIAL_PASSWORD_FILE):
    """Delete stale initial-password files after a password change.

    Returns (deleted_paths, legacy_may_remain). The state-dir file is
    service-user-owned and deletes cleanly. The legacy /root file
    usually cannot even be stat'ed by the panel user, so a
    permission error means it *may* still exist; the caller decides
    whether to mention manual removal.
    """
    deleted = []
    state_file = initial_password_file(state_db_path)
    try:
        os.unlink(state_file)
        deleted.append(state_file)
    except FileNotFoundError:
        pass
    except OSError:
        pass
    legacy_may_remain = False
    if os.path.abspath(legacy_path) != os.path.abspath(state_file):
        try:
            os.unlink(legacy_path)
            deleted.append(legacy_path)
        except FileNotFoundError:
            pass
        except OSError:
            legacy_may_remain = True
    return deleted, legacy_may_remain
