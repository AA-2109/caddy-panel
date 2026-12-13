"""Client for the Caddy binary and the Caddy admin API.

The admin API has no authentication, so it must stay unreachable
from untrusted networks: localhost (Caddy's default, LXC install),
host loopback via a loopback-only Docker port publish, or behind
caddy-admin-guard (https + bearer token, CADDY_ADMIN_TOKEN) when
the panel runs on a different host than Caddy. This panel never
exposes it; it only talks to it. With an empty caddy_bin there is
no local binary and validation goes through the admin API of the
real Caddy.
"""
import hashlib
import http.client
import json
import os
import re
import shutil
import ssl
import subprocess
import tempfile
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from urllib.parse import urlparse

from caddyfile import ParseError, parse
from lint import lint_warnings


class CaddyError(Exception):
    """Base class with a user-presentable message.

    ``errors`` carries structured locations where known:
    [{"line": int|None, "column": int|None, "message": str}] so the
    editors can highlight the offending line(s).  ``warnings``
    carries non-blocking lint warnings in the same shape (plus an
    optional "fix"), so they are shown even when validation fails.
    """

    def __init__(self, message, errors=None, warnings=None):
        super().__init__(message)
        self.errors = list(errors or [])
        self.warnings = list(warnings or [])


# `caddy adapt` (and the admin API /adapt) report locations as
# "path/to/Caddyfile:3: message" or "...:3:5: message".  The path is
# a temp file for binary adapt, so only line/column/message matter.
_ADAPT_LOCATION_RE = re.compile(
    r'(?:^|[\s"\'{])(?:[^\s:"\']*Caddyfile|[^\s:"\']+)'
    r':(\d+)(?::(\d+))?:\s*([^"\'}\n]+)')


def parse_adapt_errors(detail):
    """Extract [{line, column, message}] from caddy adapt output."""
    errors = []
    seen = set()
    for match in _ADAPT_LOCATION_RE.finditer(detail or ""):
        line = int(match.group(1))
        column = int(match.group(2)) if match.group(2) else None
        message = match.group(3).strip().rstrip(",")
        # JSON-wrapped admin API errors can leave trailing debris.
        message = message.split('",')[0].strip()
        if not message or (line, message) in seen:
            continue
        seen.add((line, message))
        errors.append({"line": line, "column": column,
                       "message": message})
    return errors


class ValidationError(CaddyError):
    pass


class AdaptUnavailable(CaddyError):
    pass


class AdminUnreachable(CaddyError):
    pass


class ReloadRejected(CaddyError):
    pass


@dataclass
class AdaptResult:
    adapted_json: bytes | None
    method: str  # "binary" | "admin-api" | "parser-only"
    warnings: list = field(default_factory=list)


def _normalize_fingerprint(value):
    return re.sub(r"[^0-9a-fA-F]", "", value or "").lower()


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPS connection that pins the peer certificate by SHA-256
    fingerprint (for caddy-admin-guard's self-signed cert). Chain
    validation is off; the fingerprint is the trust anchor."""

    def __init__(self, *args, fingerprint="", **kwargs):
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        kwargs["context"] = context
        super().__init__(*args, **kwargs)
        self._fingerprint = fingerprint

    def connect(self):
        super().connect()
        der = self.sock.getpeercert(binary_form=True)
        actual = hashlib.sha256(der).hexdigest()
        if actual != self._fingerprint:
            self.close()
            raise ssl.SSLError(
                "admin API TLS fingerprint mismatch: got "
                + ":".join(actual[i:i + 2] for i in range(0, len(actual), 2)).upper())


class _PinnedHTTPSHandler(urllib.request.HTTPSHandler):
    def __init__(self, fingerprint):
        super().__init__()
        self._fingerprint = fingerprint

    def https_open(self, req):
        return self.do_open(
            lambda host, **kw: _PinnedHTTPSConnection(
                host, fingerprint=self._fingerprint, **kw),
            req)


class CaddyClient:
    def __init__(self, admin_url="http://127.0.0.1:2019",
                 caddy_bin="caddy", timeout=10, urlopen=None,
                 runner=None, admin_token="",
                 tls_fingerprint="", insecure_tls=False):
        self.admin_url = admin_url.rstrip("/")
        self.caddy_bin = caddy_bin
        self.timeout = timeout
        self.admin_token = (admin_token or "").strip()
        self.tls_fingerprint = _normalize_fingerprint(tls_fingerprint)
        self.insecure_tls = bool(insecure_tls)
        self._runner = runner or subprocess.run
        if urlopen is not None:
            self._urlopen = urlopen
        elif self.tls_fingerprint:
            self._urlopen = urllib.request.build_opener(
                _PinnedHTTPSHandler(self.tls_fingerprint)).open
        elif self.insecure_tls:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            self._urlopen = urllib.request.build_opener(
                urllib.request.HTTPSHandler(context=context)).open
        else:
            self._urlopen = urllib.request.urlopen

    # --- binary -------------------------------------------------------
    def binary_path(self):
        if os.path.sep in self.caddy_bin:
            return self.caddy_bin if os.access(
                self.caddy_bin, os.X_OK) else None
        return shutil.which(self.caddy_bin)

    def version(self):
        path = self.binary_path()
        if not path:
            return None
        try:
            result = self._runner(
                [path, "version"], capture_output=True, text=True,
                timeout=self.timeout)
        except (OSError, subprocess.TimeoutExpired):
            return None
        if result.returncode != 0:
            return None
        return (result.stdout or result.stderr).strip().splitlines()[0] \
            if (result.stdout or result.stderr).strip() else None

    def _adapt_with_binary(self, text):
        path = self.binary_path()
        if not path:
            raise AdaptUnavailable(
                f"caddy binary {self.caddy_bin!r} not found")
        tmp = None
        try:
            with tempfile.NamedTemporaryFile(
                    "w", encoding="utf-8", suffix=".Caddyfile",
                    delete=False) as handle:
                handle.write(text)
                tmp = handle.name
            result = self._runner(
                [path, "adapt", "--config", tmp,
                 "--adapter", "caddyfile"],
                capture_output=True, timeout=self.timeout)
        except FileNotFoundError as exc:
            raise AdaptUnavailable(
                f"caddy binary {self.caddy_bin!r} not found") from exc
        except subprocess.TimeoutExpired as exc:
            raise ValidationError(
                "caddy adapt timed out") from exc
        finally:
            if tmp and os.path.exists(tmp):
                os.unlink(tmp)
        if result.returncode != 0:
            detail = (result.stderr or result.stdout or b"").decode(
                "utf-8", "replace").strip()
            raise ValidationError(
                detail or "caddy adapt rejected the configuration",
                errors=parse_adapt_errors(detail))
        return result.stdout

    # --- admin API ------------------------------------------------------
    def _request(self, method, path, body=None, content_type=None):
        request = urllib.request.Request(
            self.admin_url + path, data=body, method=method)
        if content_type:
            request.add_header("Content-Type", content_type)
        if self.admin_token:
            # caddy-admin-guard bearer token. Never logged/shown.
            request.add_header(
                "Authorization", f"Bearer {self.admin_token}")
        try:
            with self._urlopen(request, timeout=self.timeout) as response:
                return response.status, response.read()
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", "replace").strip()
            raise ReloadRejected(
                f"Caddy admin API returned HTTP {exc.code}"
                + (f": {detail}" if detail else "")) from exc
        except (urllib.error.URLError, OSError) as exc:
            raise AdminUnreachable(
                f"Caddy admin API unreachable at {self.admin_url} "
                f"({exc})") from exc

    def status(self):
        """Dashboard status; never raises for an unreachable API."""
        result = {
            "admin_url": self.admin_url,
            "token_configured": bool(self.admin_token),
            "reachable": False,
            "error": None,
            "version": self.version(),
            "binary": self.binary_path(),
            "servers": [],
            "apps": [],
        }
        try:
            _status, body = self._request("GET", "/config/")
        except CaddyError as exc:
            result["error"] = str(exc)
            return result
        result["reachable"] = True
        try:
            config = json.loads(body or b"{}")
        except ValueError:
            config = {}
        apps = config.get("apps", {}) if isinstance(config, dict) else {}
        result["apps"] = sorted(apps.keys())
        servers = apps.get("http", {}).get("servers", {}) \
            if isinstance(apps, dict) else {}
        for name, server in sorted(servers.items()):
            if isinstance(server, dict):
                result["servers"].append({
                    "name": name,
                    "listen": server.get("listen", []),
                    "routes": len(server.get("routes", [])),
                })
        return result

    def _adapt_with_admin_api(self, text):
        try:
            _status, body = self._request(
                "POST", "/adapt", body=text.encode("utf-8"),
                content_type="text/caddyfile")
        except ReloadRejected as exc:
            raise ValidationError(
                str(exc),
                errors=parse_adapt_errors(str(exc))) from exc
        return body

    def adapt(self, text):
        """Validate + adapt; falls back to parser-only with a warning.

        Lint warnings (detached ports, duplicate site addresses --
        see lint.py) ride along on success and on validation
        failure; they never block anything by themselves.
        """
        try:
            document = parse(text)
        except ParseError as exc:
            raise ValidationError(
                str(exc), errors=[exc.to_dict()]) from exc
        lints = lint_warnings(text, document)
        errors = document.validate_errors()
        if errors:
            raise ValidationError(
                "; ".join(
                    (f"line {e['line']}: " if e["line"] else "")
                    + e["message"] for e in errors),
                errors=errors, warnings=lints)
        # An empty caddy_bin means "no local binary by design"
        # (panel-only Docker image): the real Caddy validates via
        # its admin API, plugins included, and that is not a
        # warning-worthy fallback. A configured-but-missing binary
        # still warns, as before.
        fallback_note = None
        if self.caddy_bin:
            try:
                return AdaptResult(
                    self._adapt_with_binary(text), "binary",
                    warnings=lints)
            except AdaptUnavailable as binary_error:
                fallback_note = (
                    str(binary_error)
                    + "; adapted via the admin API instead")
            except ValidationError as exc:
                exc.warnings = lints + exc.warnings
                raise
        try:
            result = AdaptResult(
                self._adapt_with_admin_api(text), "admin-api",
                warnings=lints)
        except AdminUnreachable:
            if self.caddy_bin:
                message = (
                    "caddy binary not found and admin API "
                    "unreachable: validated with the built-in "
                    "parser only, Caddy itself has not checked "
                    "this configuration")
            else:
                message = (
                    "admin API unreachable: validated with the "
                    "built-in parser only, Caddy itself has not "
                    "checked this configuration")
            return AdaptResult(
                None, "parser-only",
                warnings=lints + [{
                    "line": None, "column": None, "fix": None,
                    "message": message}])
        except ValidationError as exc:
            exc.warnings = lints + exc.warnings
            raise
        if fallback_note:
            result.warnings = lints + [{
                "line": None, "column": None, "fix": None,
                "message": fallback_note}]
        return result

    def load(self, text, adapted_json=None):
        """POST /load; raises AdminUnreachable or ReloadRejected."""
        if adapted_json is not None:
            self._request("POST", "/load", body=adapted_json,
                          content_type="application/json")
        else:
            self._request("POST", "/load",
                          body=text.encode("utf-8"),
                          content_type="text/caddyfile")

    def reload_file(self, config_path):
        """Fallback reload via `caddy reload`; raises CaddyError."""
        path = self.binary_path()
        if not path:
            if not self.caddy_bin:
                raise AdaptUnavailable(
                    "no caddy binary configured (CADDY_BIN is empty)")
            raise AdaptUnavailable(
                f"caddy binary {self.caddy_bin!r} not found")
        command = [path, "reload", "--config", config_path,
                   "--adapter", "caddyfile"]
        parsed = urlparse(self.admin_url)
        if parsed.netloc:
            command += ["--address", parsed.netloc]
        try:
            result = self._runner(
                command, capture_output=True, text=True,
                timeout=self.timeout)
        except FileNotFoundError as exc:
            raise AdaptUnavailable(
                f"caddy binary {self.caddy_bin!r} not found") from exc
        except subprocess.TimeoutExpired as exc:
            raise ReloadRejected("caddy reload timed out") from exc
        if result.returncode != 0:
            detail = (result.stderr or result.stdout or "").strip()
            if "connection refused" in detail.lower() or \
                    "dial tcp" in detail.lower():
                raise AdminUnreachable(
                    detail or "caddy reload could not reach the "
                              "admin API")
            raise ReloadRejected(
                detail or "caddy reload rejected the configuration")
