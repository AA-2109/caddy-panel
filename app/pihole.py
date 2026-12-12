"""Pi-hole local-DNS client for the Caddy admin panel.

Stdlib-only (``urllib``); no Flask imports, so it can be unit-tested in
isolation and reused from any context.

Supported Pi-hole APIs
----------------------
* **v6 (primary)** -- ``POST /api/auth`` with ``{"password": ...}`` returns a
  session id (``session.sid``; a top-level ``sid`` is also accepted).  The sid
  is sent as both ``X-FTL-SID`` and ``sid`` headers.  Local A/AAAA records
  live under ``/api/config/dns/hosts`` (fallback ``/api/config/dns.hosts``)
  as ``"IP hostname"`` strings; CNAMEs under
  ``/api/config/dns/cnameRecords`` (fallback ``dns.cnameRecords``) as
  ``"domain,target[,ttl]"`` strings.  Writes are
  ``PUT``/``DELETE .../{quote(element)}`` and succeed on 200/201/204.
  ``DELETE /api/auth`` logs out (best effort, see :meth:`PiholeClient.close`).

  Note: if the password is an *app password*, config writes are refused
  (HTTP 403) unless ``webserver.api.app_sudo`` is enabled on the Pi-hole.
  That case is mapped to an explicit, actionable message.

* **v5 (fallback)** -- used only when the v6 endpoints answer 404 (never on
  an authentication failure, so a wrong v6 password is not masked by a v5
  probe).  ``GET /admin/api.php?customdns&action=get|add|delete&...&auth=TOKEN``
  and the ``customcname`` equivalent; the ``password`` argument doubles as
  the v5 API token.  The detected version is cached for the client's life.

Result vs. exception policy
---------------------------
Public methods never raise for network/auth/server problems; they return a
:class:`PiholeResult` with ``ok=False``, a human-readable ``message`` (never
containing the password/token/session id) and a machine-readable ``status``
(``"auth_error"``, ``"unreachable"``, ``"not_found"``, ``"exists"``,
``"invalid"``, ``"conflict"``, ``"error"`` ...).  The exception types below
are used internally and are exported for callers that prefer to build on the
lower-level helpers.  The constructor raises :class:`ValueError` for an
empty/invalid base URL or timeout, and :func:`validate_hostname` /
:func:`validate_ip` raise :class:`ValueError` on bad input.

Transport injection (for tests)
-------------------------------
``PiholeClient(url, password, opener=fake)`` where ``fake`` is a callable
``fake(request, timeout=...) -> response``; the response needs ``status``
(or ``code``/``getcode()``), ``read()`` and optionally ``headers``/``close()``.
An object with an ``open(request, timeout=...)`` method (e.g.
``urllib.request.OpenerDirector``) also works.  With ``opener=None`` the
client calls ``urllib.request.urlopen`` looked up dynamically on every
request, so ``unittest.mock.patch("urllib.request.urlopen")`` works too.
A fake may either return a response with an error status or raise
``urllib.error.HTTPError`` -- both are handled identically.
"""

from __future__ import annotations

import inspect
import ipaddress
import json
import logging
import os
import re
import socket
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import Callable, Iterable, List, Optional, Sequence, Tuple

__all__ = [
    "DnsRecord",
    "PiholeResult",
    "TeleporterDownload",
    "PiholeError",
    "PiholeUnreachable",
    "PiholeAuthError",
    "PiholeRecordExists",
    "PiholeNotFound",
    "PiholeClient",
    "is_hostname",
    "is_ip_address",
    "validate_hostname",
    "validate_ip",
    "normalize_base_url",
    "extract_hostnames",
    "default_pihole_name",
    "normalize_piholes",
    "aggregate_dns_status",
]

logger = logging.getLogger(__name__)

_USER_AGENT = "caddy-panel/pihole-client"
_MAX_SERVER_MESSAGE = 300


# ---------------------------------------------------------------------------
# Data types
# ---------------------------------------------------------------------------


@dataclass
class DnsRecord:
    """One local DNS entry.

    ``kind`` is ``"A"``, ``"AAAA"`` or ``"CNAME"``.  For CNAMEs ``ip`` is
    empty and ``target`` holds the destination hostname.  ``raw`` is the
    element exactly as Pi-hole stored it (``"IP hostname"`` or
    ``"domain,target[,ttl]"``); ``ttl`` is set for CNAMEs that carry one.
    """

    hostname: str
    ip: str = ""
    kind: str = "A"
    target: Optional[str] = None
    raw: str = ""
    ttl: Optional[int] = None

    def __post_init__(self) -> None:
        self.hostname = (self.hostname or "").strip().rstrip(".").lower()
        self.ip = (self.ip or "").strip()
        self.kind = (self.kind or "A").strip().upper()
        if self.target:
            self.target = self.target.strip().rstrip(".").lower()
            if self.kind == "A" and not self.ip:
                self.kind = "CNAME"
        if self.kind in ("A", "AAAA") and self.ip:
            try:
                parsed = ipaddress.ip_address(self.ip)
            except ValueError:
                pass  # keep as-is; validation happens on write paths
            else:
                self.ip = str(parsed)
                self.kind = "AAAA" if parsed.version == 6 else "A"

    @property
    def is_cname(self) -> bool:
        return self.kind == "CNAME"


@dataclass
class PiholeResult:
    """Outcome of a client operation.

    ``version`` is ``"v6"``, ``"v5"`` or ``None`` (not detected yet).
    ``status`` is a short machine-readable code; see module docstring.
    """

    ok: bool
    version: Optional[str] = None
    message: str = ""
    records: List[DnsRecord] = field(default_factory=list)
    status: Optional[str] = None

    def __bool__(self) -> bool:  # allow ``if client.add_record(...):``
        return self.ok


# ---------------------------------------------------------------------------
# Exceptions (internal control flow; public methods convert to PiholeResult)
# ---------------------------------------------------------------------------


@dataclass
class TeleporterDownload:
    """A fetched Pi-hole Teleporter archive (or the error instead)."""
    ok: bool
    version: Optional[str] = None
    message: str = ""
    status: Optional[str] = None
    data: bytes = b""
    filename: str = ""
    content_type: str = "application/octet-stream"

    def __bool__(self) -> bool:
        return self.ok


class PiholeError(Exception):
    """Base class for Pi-hole client errors."""


class PiholeUnreachable(PiholeError):
    """Connection refused / DNS failure / timeout / TLS error."""


class PiholeAuthError(PiholeError):
    """Wrong/missing password or token, or insufficient permission (403)."""


class PiholeRecordExists(PiholeError):
    """The record already exists on the Pi-hole."""


class PiholeNotFound(PiholeError):
    """The record (or the Pi-hole API itself) was not found."""


class _V6NotFound(PiholeError):
    """Internal: v6 endpoint answered 404, so v5 fallback may be probed."""


# ---------------------------------------------------------------------------
# Validation / parsing helpers
# ---------------------------------------------------------------------------

_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


def is_ip_address(value: object) -> bool:
    if not isinstance(value, str):
        return False
    try:
        ipaddress.ip_address(value.strip().strip("[]"))
    except ValueError:
        return False
    return True


def is_hostname(value: object) -> bool:
    """True for a syntactically valid DNS hostname (single label allowed).

    A trailing dot is accepted.  IP addresses, underscores, wildcards and
    all-numeric names/TLDs are rejected.
    """
    if not isinstance(value, str):
        return False
    name = value.strip().rstrip(".").lower()
    if not name or len(name) > 253 or is_ip_address(name):
        return False
    labels = name.split(".")
    if any(not _LABEL_RE.match(label) for label in labels):
        return False
    if labels[-1].isdigit():  # "12345" or "1.2.3.999" are not hostnames
        return False
    return True


def validate_hostname(value: str) -> str:
    """Return the normalised hostname or raise :class:`ValueError`."""
    name = (value or "").strip().rstrip(".").lower()
    if not is_hostname(name):
        raise ValueError("Invalid hostname: %r" % (value,))
    return name


def validate_ip(value: str) -> str:
    """Return the normalised IP address string or raise :class:`ValueError`."""
    text = (value or "").strip().strip("[]")
    try:
        parsed = ipaddress.ip_address(text)
    except ValueError:
        raise ValueError("Invalid IP address: %r" % (value,)) from None
    if parsed.is_unspecified or parsed.is_multicast:
        raise ValueError("IP address %r cannot be used for a DNS record" % (value,))
    return str(parsed)


def _validate_ttl(ttl: Optional[int]) -> Optional[int]:
    if ttl is None:
        return None
    if isinstance(ttl, bool) or not isinstance(ttl, int) or not 0 < ttl <= 2_147_483_647:
        raise ValueError("Invalid TTL: %r (expected a positive integer of seconds)" % (ttl,))
    return ttl


def normalize_base_url(base_url: str) -> str:
    """Normalise a user-supplied Pi-hole address.

    Adds ``http://`` when no scheme is given, strips trailing slashes,
    query/fragment and any userinfo, and drops a trailing ``/admin`` or
    ``/api`` path segment (people paste the admin URL).  A real path prefix
    (reverse proxy, e.g. ``http://host/pihole``) is preserved.
    """
    text = (base_url or "").strip()
    if not text:
        raise ValueError("Pi-hole address is empty")
    if "://" not in text:
        text = "http://" + text
    parsed = urllib.parse.urlparse(text)
    if parsed.scheme.lower() not in ("http", "https"):
        raise ValueError("Pi-hole address must start with http:// or https://")
    host = parsed.hostname
    if not host:
        raise ValueError("Pi-hole address has no host: %r" % (base_url,))
    try:
        port = parsed.port
    except ValueError:
        raise ValueError("Pi-hole address has an invalid port: %r" % (base_url,)) from None
    netloc = "[%s]" % host if ":" in host else host
    if port:
        netloc = "%s:%d" % (netloc, port)
    path = parsed.path.rstrip("/")
    while path.endswith("/admin") or path.endswith("/api"):
        path = path.rsplit("/", 1)[0].rstrip("/")
    return "%s://%s%s" % (parsed.scheme.lower(), netloc, path)


def default_pihole_name(url: str, index: int = 0) -> str:
    """Display name for a Pi-hole without an explicit one: its host."""
    text = (url or "").strip()
    if text and "://" not in text:
        text = "http://" + text
    host = urllib.parse.urlparse(text).hostname if text else None
    return host or "Pi-hole %d" % (index + 1)


def normalize_piholes(entries) -> List[dict]:
    """Clean a configured Pi-hole list.

    Entries are ``{name, url, password}`` dicts from the env, the
    settings DB, or the Settings form. Blank-URL rows are dropped
    (that is how a Pi-hole is removed), missing names default to
    the URL host, and duplicate names get a ``(2)`` suffix so
    status badges and messages stay unambiguous. Order is kept:
    the first entry is the primary.
    """
    cleaned: List[dict] = []
    seen: dict = {}
    for entry in entries or []:
        if not isinstance(entry, dict):
            continue
        url = str(entry.get("url") or "").strip()
        if not url:
            continue
        name = str(entry.get("name") or "").strip() or \
            default_pihole_name(url, len(cleaned))
        count = seen.get(name, 0) + 1
        seen[name] = count
        if count > 1:
            name = "%s (%d)" % (name, count)
        cleaned.append({
            "name": name,
            "url": url,
            "password": str(entry.get("password") or ""),
        })
    return cleaned


def aggregate_dns_status(statuses) -> str:
    """Overall hostname status across several Pi-holes.

    ``present`` requires the record in *every* Pi-hole — that is
    the point of running several for redundancy. A record
    pointing elsewhere anywhere wins over missing, missing wins
    over unreachable, and present-plus-unreachable is ``unknown``
    (redundancy cannot be confirmed).
    """
    values = [s for s in statuses if s]
    if not values:
        return "not configured"
    if "elsewhere" in values:
        return "elsewhere"
    if "missing" in values:
        return "missing"
    if all(s == "present" for s in values):
        return "present"
    return "unknown"


def extract_hostnames(addresses) -> List[str]:
    """Extract plain hostnames from Caddy site addresses.

    Accepts a single string or an iterable of strings; each string may hold
    several comma/space/semicolon separated addresses.  Scheme, port, path,
    query and IPv6 brackets are stripped.  IPs, ``localhost`` (and
    ``*.localhost``), wildcards (``*.example.com``) and placeholders
    (``{env.HOST}``, ``$HOST``, ``<host>`` ...) are skipped.  Results are
    lower-cased, de-duplicated, in first-seen order.
    """
    if addresses is None:
        return []
    if isinstance(addresses, str):
        items: Iterable = [addresses]
    else:
        items = addresses

    found: List[str] = []
    seen = set()
    for item in items:
        if item is None:
            continue
        for token in re.split(r"[\s,;]+", str(item).strip()):
            host = _hostname_from_address_token(token)
            if host and host not in seen:
                seen.add(host)
                found.append(host)
    return found


def _hostname_from_address_token(token: str) -> Optional[str]:
    token = token.strip().strip("\"'")
    if not token:
        return None
    # Wildcards and placeholders are not concrete hostnames.
    if any(ch in token for ch in "*{}$<>%"):
        return None
    if "://" in token:
        token = token.split("://", 1)[1]
    token = re.split(r"[/?#]", token, maxsplit=1)[0]  # drop path/query/fragment
    if not token or token.startswith("["):  # bracketed IPv6 literal
        return None
    if token.count(":") > 1:  # bare IPv6 literal
        return None
    if ":" in token:  # host:port (or ":port", which leaves an empty host)
        token = token.split(":", 1)[0]
    host = token.strip().rstrip(".").lower()
    if not host or host == "localhost" or host.endswith(".localhost"):
        return None
    if is_ip_address(host) or not is_hostname(host):
        return None
    return host


# ---------------------------------------------------------------------------
# Response parsing (tolerant of the shapes Pi-hole versions have used)
# ---------------------------------------------------------------------------


def _dig(payload, *keys):
    current = payload
    for key in keys:
        if not isinstance(current, dict) or key not in current:
            return None
        current = current[key]
    return current


def _extract_entries(payload, key_paths: Sequence[Tuple[str, ...]], what: str) -> list:
    """Pull the record list out of any of the known payload shapes."""
    if isinstance(payload, list):
        return payload
    if isinstance(payload, dict):
        for path in key_paths:
            value = _dig(payload, *path)
            if isinstance(value, list):
                return value
            if isinstance(value, dict):
                return list(value.items())  # mapping form -> (key, value) pairs
        # A single record dict, e.g. {"ip": ..., "hostname": ...}
        if any(k in payload for k in ("ip", "hostname", "domain", "target", "name")):
            return [payload]
        raise PiholeError(
            "Unexpected Pi-hole response for %s (keys: %s)"
            % (what, ", ".join(sorted(str(k) for k in payload)) or "none")
        )
    raise PiholeError("Unexpected Pi-hole response for %s" % what)


_HOST_KEY_PATHS = (
    ("config", "dns", "hosts"),
    ("dns", "hosts"),
    ("hosts",),
    ("customdns",),
    ("records",),
    ("data",),
)
_CNAME_KEY_PATHS = (
    ("config", "dns", "cnameRecords"),
    ("dns", "cnameRecords"),
    ("cnameRecords",),
    ("config", "dns", "cname_records"),
    ("dns", "cname_records"),
    ("cname_records",),
    ("customcname",),
    ("data",),
)


def _first_str(mapping: dict, keys: Sequence[str]) -> str:
    for key in keys:
        value = mapping.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
        if isinstance(value, (list, tuple)) and value and isinstance(value[0], str):
            return value[0].strip()
    return ""


def _parse_host_entry(entry) -> List[DnsRecord]:
    """Parse one hosts element; returns [] for unparseable entries."""
    if isinstance(entry, str):
        tokens = [t for t in re.split(r"[\s,]+", entry.strip()) if t and not t.startswith("#")]
        ip = next((t for t in tokens if is_ip_address(t)), "")
        names = [t for t in tokens if t != ip and is_hostname(t)]
        if not ip or not names:
            return []
        return [DnsRecord(hostname=n, ip=ip, raw=entry.strip()) for n in names]
    if isinstance(entry, dict):
        ip = _first_str(entry, ("ip", "address", "value"))
        names_value = None
        for key in ("hostname", "hostnames", "domain", "name", "host"):
            if entry.get(key):
                names_value = entry[key]
                break
        if isinstance(names_value, (list, tuple)):
            names = [str(n) for n in names_value]
        elif isinstance(names_value, str):
            names = re.split(r"[\s,]+", names_value.strip())
        else:
            names = []
        if not is_ip_address(ip):
            return []
        return [
            DnsRecord(hostname=n, ip=ip, raw="%s %s" % (ip, n))
            for n in names
            if is_hostname(n)
        ]
    if isinstance(entry, (list, tuple)):
        # v5: [domain, ip]; mapping form: (ip, hostname) or (hostname, ip).
        flat = [str(x).strip() for x in entry if str(x).strip()]
        ip = next((t for t in flat if is_ip_address(t)), "")
        names = [t for t in flat if t != ip and is_hostname(t)]
        if not ip or not names:
            return []
        return [DnsRecord(hostname=n, ip=ip, raw="%s %s" % (ip, n)) for n in names]
    return []


def _parse_cname_entry(entry) -> List[DnsRecord]:
    if isinstance(entry, str):
        parts = [p.strip() for p in re.split(r"[,\s]+", entry.strip()) if p.strip()]
        if len(parts) < 2 or not is_hostname(parts[0]) or not is_hostname(parts[1]):
            return []
        ttl = int(parts[2]) if len(parts) > 2 and parts[2].isdigit() else None
        return [
            DnsRecord(
                hostname=parts[0], kind="CNAME", target=parts[1],
                raw=entry.strip(), ttl=ttl,
            )
        ]
    if isinstance(entry, dict):
        domain = _first_str(entry, ("domain", "cname", "hostname", "name", "host"))
        target = _first_str(entry, ("target", "destination", "value"))
        ttl_raw = entry.get("ttl")
        ttl = ttl_raw if isinstance(ttl_raw, int) and not isinstance(ttl_raw, bool) else None
        if is_hostname(domain) and is_hostname(target):
            raw = "%s,%s" % (domain, target) + (",%d" % ttl if ttl else "")
            return [DnsRecord(hostname=domain, kind="CNAME", target=target, raw=raw, ttl=ttl)]
        return []
    if isinstance(entry, (list, tuple)):
        flat = [str(x).strip() for x in entry if str(x).strip()]
        if len(flat) >= 2 and is_hostname(flat[0]) and is_hostname(flat[1]):
            ttl = int(flat[2]) if len(flat) > 2 and flat[2].isdigit() else None
            raw = "%s,%s" % (flat[0], flat[1]) + (",%d" % ttl if ttl else "")
            return [
                DnsRecord(hostname=flat[0], kind="CNAME", target=flat[1], raw=raw, ttl=ttl)
            ]
    return []


def _parse_hosts_payload(payload) -> List[DnsRecord]:
    records: List[DnsRecord] = []
    for entry in _extract_entries(payload, _HOST_KEY_PATHS, "local DNS records"):
        records.extend(_parse_host_entry(entry))
    return records


def _parse_cnames_payload(payload) -> List[DnsRecord]:
    records: List[DnsRecord] = []
    for entry in _extract_entries(payload, _CNAME_KEY_PATHS, "CNAME records"):
        records.extend(_parse_cname_entry(entry))
    return records


# ---------------------------------------------------------------------------
# Client
# ---------------------------------------------------------------------------


class _Response:
    __slots__ = ("status", "body", "headers")

    def __init__(self, status: int, body: bytes, headers=None):
        self.status = status
        self.body = body
        self.headers = headers


class PiholeClient:
    """Client for Pi-hole local DNS records (v6, with v5 fallback).

    ``password`` is the v6 admin/app password, or the v5 API token when
    talking to a v5 Pi-hole; leave empty for a password-less Pi-hole.
    Instances are safe to share between threads (operations serialise).
    """

    def __init__(
        self,
        base_url: str,
        password: str = "",
        timeout: float = 5,
        opener=None,
    ):
        self._base_url = normalize_base_url(base_url)
        self._password = password or ""
        if not isinstance(timeout, (int, float)) or isinstance(timeout, bool) or timeout <= 0:
            raise ValueError("timeout must be a positive number of seconds")
        self._timeout = float(timeout)
        self._opener = opener
        self._lock = threading.RLock()
        self._version: Optional[str] = None  # "v6" | "v5" once detected
        self._sid: Optional[str] = None
        self._sid_expires_at: Optional[float] = None
        # Which config path spelling this Pi-hole uses, once learned.
        self._hosts_path = "/api/config/dns/hosts"
        self._cnames_path = "/api/config/dns/cnameRecords"

    # -- introspection ------------------------------------------------------

    @property
    def base_url(self) -> str:
        return self._base_url

    @property
    def version(self) -> Optional[str]:
        """Detected API version: ``"v6"``, ``"v5"`` or ``None``."""
        return self._version

    def __repr__(self) -> str:  # never include the password
        return "PiholeClient(%r, version=%r)" % (self._base_url, self._version)

    def __enter__(self) -> "PiholeClient":
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    # -- public API ---------------------------------------------------------

    def test_connection(self) -> PiholeResult:
        """Detect the Pi-hole version and verify credentials by listing records."""
        result = self.list_records()
        if result.ok:
            result.message = "Connected to Pi-hole %s at %s (%d local DNS record%s)" % (
                result.version or "",
                self._base_url,
                len(result.records),
                "" if len(result.records) == 1 else "s",
            )
            result.status = "ok"
        return result

    def list_records(self) -> PiholeResult:
        """List local A/AAAA records."""
        with self._lock:
            try:
                records = self._dispatch(self._v6_list_hosts, self._v5_list_hosts)
            except (PiholeError, ValueError) as exc:
                return self._error_result(exc)
            return self._result(True, "%d local DNS record(s)" % len(records),
                                records=records, status="ok")

    def list_cnames(self) -> PiholeResult:
        """List local CNAME records."""
        with self._lock:
            try:
                records = self._dispatch(self._v6_list_cnames, self._v5_list_cnames)
            except (PiholeError, ValueError) as exc:
                return self._error_result(exc)
            return self._result(True, "%d CNAME record(s)" % len(records),
                                records=records, status="ok")

    def list_all(self) -> PiholeResult:
        """List A/AAAA and CNAME records combined."""
        hosts = self.list_records()
        if not hosts.ok:
            return hosts
        cnames = self.list_cnames()
        if not cnames.ok:
            cnames.records = hosts.records
            return cnames
        records = hosts.records + cnames.records
        return self._result(True, "%d local DNS record(s)" % len(records),
                            records=records, status="ok")

    def add_record(self, hostname: str, ip: str) -> PiholeResult:
        """Add an A/AAAA record.  ``status``: ``added``/``exists``/..."""
        with self._lock:
            try:
                name, addr = validate_hostname(hostname), validate_ip(ip)
                self._ensure_version()
                self._dispatch(
                    lambda: self._v6_write_host("PUT", name, addr),
                    lambda: self._v5_write_host("add", name, addr),
                )
            except (PiholeError, ValueError) as exc:
                return self._error_result(exc)
            return self._result(True, "Added %s -> %s" % (name, addr),
                                records=[DnsRecord(hostname=name, ip=addr)],
                                status="added")

    def delete_record(self, hostname: str, ip: str) -> PiholeResult:
        """Delete an A/AAAA record.  ``status``: ``deleted``/``not_found``/..."""
        with self._lock:
            try:
                name, addr = validate_hostname(hostname), validate_ip(ip)
                self._ensure_version()
                self._dispatch(
                    lambda: self._v6_write_host("DELETE", name, addr),
                    lambda: self._v5_write_host("delete", name, addr),
                )
            except (PiholeError, ValueError) as exc:
                return self._error_result(exc)
            return self._result(True, "Deleted %s -> %s" % (name, addr),
                                status="deleted")

    def add_cname(self, hostname: str, target: str, ttl: Optional[int] = None) -> PiholeResult:
        """Add a CNAME record (``ttl`` in seconds, v6; sent to v5 too)."""
        with self._lock:
            try:
                name = validate_hostname(hostname)
                dest = validate_hostname(target)
                ttl = _validate_ttl(ttl)
                if name == dest:
                    raise ValueError("CNAME %s cannot point to itself" % name)
                self._ensure_version()
                self._dispatch(
                    lambda: self._v6_write_cname("PUT", name, dest, ttl),
                    lambda: self._v5_write_cname("add", name, dest, ttl),
                )
            except (PiholeError, ValueError) as exc:
                return self._error_result(exc)
            return self._result(
                True, "Added CNAME %s -> %s" % (name, dest),
                records=[DnsRecord(hostname=name, kind="CNAME", target=dest, ttl=ttl)],
                status="added",
            )

    def delete_cname(
        self, hostname: str, target: Optional[str] = None, ttl: Optional[int] = None
    ) -> PiholeResult:
        """Delete a CNAME.  ``target`` may be omitted (looked up first);
        when ``ttl`` is omitted the stored element (incl. its TTL) is
        matched exactly, which v6 requires."""
        with self._lock:
            try:
                name = validate_hostname(hostname)
                dest = validate_hostname(target) if target else None
                ttl = _validate_ttl(ttl)
                if dest is None or ttl is None:
                    existing = self.list_cnames()
                    if not existing.ok:
                        return existing
                    match = next(
                        (r for r in existing.records
                         if r.hostname == name and (dest is None or r.target == dest)),
                        None,
                    )
                    if match is None:
                        raise PiholeNotFound("No CNAME record for %s" % name)
                    dest = dest or match.target
                    if ttl is None:
                        ttl = match.ttl
                self._ensure_version()
                self._dispatch(
                    lambda: self._v6_write_cname("DELETE", name, dest, ttl),
                    lambda: self._v5_write_cname("delete", name, dest, ttl),
                )
            except (PiholeError, ValueError) as exc:
                return self._error_result(exc)
            return self._result(True, "Deleted CNAME %s -> %s" % (name, dest),
                                status="deleted")

    def record_status(
        self, hostname: str, ip: str, records: Optional[Iterable[DnsRecord]] = None
    ) -> str:
        """``"present"`` (hostname already points at ``ip``), ``"elsewhere"``
        (hostname exists with a different address / as a CNAME),
        ``"missing"``, or ``"unknown"`` when records had to be fetched and
        that failed.  Pass ``records`` to answer without any network call."""
        name = (hostname or "").strip().rstrip(".").lower()
        try:
            addr = validate_ip(ip)
        except ValueError:
            addr = (ip or "").strip()
        if records is None:
            listed = self.list_all()
            if not listed.ok:
                return "unknown"
            records = listed.records
        elsewhere = False
        for record in records:
            if record.hostname != name:
                continue
            if not record.is_cname and record.ip == addr:
                return "present"
            elsewhere = True
        return "elsewhere" if elsewhere else "missing"

    def ensure_record(self, hostname: str, ip: str) -> PiholeResult:
        """Make ``hostname -> ip`` exist without overwriting anything.

        ``status`` is ``"present"`` (already there), ``"added"``, or
        ``"conflict"`` (hostname exists pointing elsewhere / as a CNAME;
        ``ok=False`` and ``records`` holds the conflicting entries).
        """
        with self._lock:
            try:
                name, addr = validate_hostname(hostname), validate_ip(ip)
            except ValueError as exc:
                return self._error_result(exc)
            listed = self.list_all()
            if not listed.ok:
                return listed
            status = self.record_status(name, addr, records=listed.records)
            if status == "present":
                return self._result(True, "%s already points to %s" % (name, addr),
                                    records=[r for r in listed.records
                                             if r.hostname == name and r.ip == addr],
                                    status="present")
            if status == "elsewhere":
                conflicts = [r for r in listed.records if r.hostname == name]
                described = ", ".join(
                    "-> %s" % (r.target if r.is_cname else r.ip)
                    for r in conflicts
                )
                return self._result(
                    False,
                    "%s already exists (%s); not overwriting it with %s"
                    % (name, described, addr),
                    records=conflicts, status="conflict",
                )
            added = self.add_record(name, addr)
            if added.ok:
                added.status = "added"
            elif added.status == "exists":  # raced with another writer
                added.ok = True
                added.status = "present"
                added.message = "%s already points to %s" % (name, addr)
            return added

    def ensure_cname(
        self, hostname: str, target: str, ttl: Optional[int] = None
    ) -> PiholeResult:
        """CNAME equivalent of :meth:`ensure_record`
        (``present`` / ``added`` / ``conflict``)."""
        with self._lock:
            try:
                name, dest = validate_hostname(hostname), validate_hostname(target)
                ttl = _validate_ttl(ttl)
            except ValueError as exc:
                return self._error_result(exc)
            listed = self.list_all()
            if not listed.ok:
                return listed
            same_name = [r for r in listed.records if r.hostname == name]
            if any(r.is_cname and r.target == dest for r in same_name):
                return self._result(True, "CNAME %s -> %s already exists" % (name, dest),
                                    records=same_name, status="present")
            if same_name:
                return self._result(
                    False, "%s already exists; not overwriting it with a CNAME" % name,
                    records=same_name, status="conflict",
                )
            added = self.add_cname(name, dest, ttl=ttl)
            if added.ok:
                added.status = "added"
            elif added.status == "exists":
                added.ok = True
                added.status = "present"
            return added

    def download_teleporter(self) -> TeleporterDownload:
        """Fetch the Teleporter export archive (v6, v5 fallback).

        Never returns a broken/empty archive as success: HTTP errors,
        empty bodies, and HTML/JSON error pages all come back as
        ``ok=False`` with a clear message.
        """
        with self._lock:
            try:
                response = self._dispatch(
                    self._v6_teleporter, self._v5_teleporter)
            except (PiholeError, ValueError) as exc:
                result = self._error_result(exc)
                return TeleporterDownload(
                    ok=False, version=result.version,
                    message=result.message, status=result.status)
            filename, content_type = self._archive_headers(response)
            if not response.body:
                return TeleporterDownload(
                    ok=False, version=self._version,
                    message="Pi-hole returned an empty Teleporter "
                            "archive; refusing to download it.",
                    status="error")
            return TeleporterDownload(
                ok=True, version=self._version,
                message="Teleporter archive downloaded from Pi-hole "
                        f"{self._version or ''}".strip(),
                status="ok", data=response.body, filename=filename,
                content_type=content_type)

    @staticmethod
    def _archive_headers(response):
        headers = response.headers
        def get(name):
            if headers is None:
                return ""
            try:
                return headers.get(name, "") or ""
            except AttributeError:
                if isinstance(headers, dict):
                    for key, value in headers.items():
                        if key.lower() == name.lower():
                            return value
                return ""
        disposition = get("Content-Disposition")
        filename = ""
        match = re.search(r'filename\*?=(?:UTF-8\'\')?"?([^";]+)"?',
                          disposition)
        if match:
            filename = urllib.parse.unquote(match.group(1)).strip()
            filename = os.path.basename(filename)
        content_type = get("Content-Type").split(";")[0].strip() or \
            "application/octet-stream"
        return filename, content_type

    def _check_archive_response(self, response, what):
        self._raise_for_status(response, what)
        body = response.body or b""
        stripped = body.lstrip()[:64].lower()
        if stripped.startswith((b"<!doctype", b"<html", b"{")):
            raise PiholeError(
                "Pi-hole returned an error page instead of a "
                "Teleporter archive; check the password/token and "
                "that Teleporter is available on this Pi-hole.")
        return response

    def _v6_teleporter(self):
        response = self._v6_request("GET", "/api/teleporter")
        if response.status == 404:
            raise _V6NotFound(
                "Pi-hole v6 Teleporter endpoint not found (HTTP 404)")
        return self._check_archive_response(
            response, "Teleporter export")

    def _v5_teleporter(self):
        query = ""
        if self._password:
            query = "auth=" + urllib.parse.quote(
                self._password, safe="")
        last_error = None
        for path in ("/admin/scripts/pi-hole/php/teleporter.php",
                     "/admin/teleporter.php"):
            response = self._raw_request("GET", path, query=query)
            if response.status == 404:
                last_error = PiholeNotFound(
                    "Pi-hole v5 Teleporter endpoint not found "
                    "(HTTP 404)")
                continue
            if response.status in (401, 403):
                raise PiholeAuthError(
                    "Pi-hole v5 rejected the API token for the "
                    f"Teleporter export (HTTP {response.status}).")
            self._version = "v5"
            return self._check_archive_response(
                response, "Teleporter export")
        raise last_error or PiholeError("Teleporter export failed")

    def close(self) -> PiholeResult:
        """Log out of the v6 session (best effort) and forget the sid.

        Always succeeds from the caller's point of view; the client stays
        usable afterwards (it will re-authenticate on next use)."""
        with self._lock:
            sid, self._sid, self._sid_expires_at = self._sid, None, None
            if sid and self._version == "v6":
                try:
                    self._raw_request(
                        "DELETE", "/api/auth",
                        extra_headers={"X-FTL-SID": sid, "sid": sid},
                    )
                except PiholeError:
                    pass  # best effort only
            return self._result(True, "Logged out" if sid else "No active session",
                                status="closed")

    def logout(self) -> PiholeResult:
        """Alias for :meth:`close`."""
        return self.close()

    # -- result helpers -----------------------------------------------------

    def _result(self, ok, message, records=None, status=None) -> PiholeResult:
        return PiholeResult(ok=ok, version=self._version, message=message,
                            records=list(records or []), status=status)

    def _error_result(self, exc: Exception) -> PiholeResult:
        if isinstance(exc, PiholeRecordExists):
            status = "exists"
        elif isinstance(exc, PiholeNotFound):
            status = "not_found"
        elif isinstance(exc, PiholeAuthError):
            status = "auth_error"
        elif isinstance(exc, PiholeUnreachable):
            status = "unreachable"
        elif isinstance(exc, ValueError):
            status = "invalid"
        else:
            status = "error"
        return self._result(False, self._sanitize(str(exc)), status=status)

    def _sanitize(self, text: str) -> str:
        """Strip secrets out of any message that might reach UI/logs."""
        cleaned = text or ""
        for secret in (self._password, self._sid):
            if secret:
                cleaned = cleaned.replace(secret, "***")
        return cleaned[:_MAX_SERVER_MESSAGE * 2]

    # -- version detection / dispatch ---------------------------------------

    def _ensure_version(self) -> None:
        """Detect (and cache) the API version before a mutation, so that a
        404 from a write unambiguously means 'record not found'."""
        if self._version:
            return
        if self._password:
            try:
                self._v6_authenticate()
                return
            except _V6NotFound:
                self._v5_list_hosts()  # raises if this is not a v5 either
                return
        # Password-less: probe with a read.
        self._dispatch(self._v6_list_hosts, self._v5_list_hosts)

    def _dispatch(self, v6_fn: Callable, v5_fn: Callable):
        if self._version == "v5":
            return v5_fn()
        if self._version == "v6":
            try:
                return v6_fn()
            except _V6NotFound as exc:
                raise PiholeNotFound(str(exc) or "Not found on the Pi-hole") from None
        try:
            return v6_fn()
        except _V6NotFound:
            # Only a 404 gets here: auth failures and connection problems
            # propagate, so they are never masked by the v5 probe.
            try:
                return v5_fn()
            except PiholeNotFound:
                raise PiholeError(
                    "No Pi-hole API found at %s: neither the v6 API (/api/...) "
                    "nor the v5 API (/admin/api.php) responded. Check the "
                    "address and port." % self._base_url
                ) from None

    # -- transport ----------------------------------------------------------

    def _call_transport(self, request: urllib.request.Request):
        opener = self._opener
        if opener is None:
            # Dynamic lookup so mock.patch("urllib.request.urlopen") works.
            return urllib.request.urlopen(request, timeout=self._timeout)
        func = opener if callable(opener) else getattr(opener, "open", None)
        if func is None:
            raise TypeError("opener must be callable or provide open(request, timeout=...)")
        # Call in whatever shape the injected callable accepts:
        # (request, timeout=...), (request, timeout) or just (request).
        try:
            params = list(inspect.signature(func).parameters.values())
        except (TypeError, ValueError):
            params = []
        names = {p.name for p in params}
        positional = [p for p in params
                      if p.kind in (p.POSITIONAL_ONLY, p.POSITIONAL_OR_KEYWORD)]
        if not params or "timeout" in names or any(
            p.kind == p.VAR_KEYWORD for p in params
        ):
            return func(request, timeout=self._timeout)
        if len(positional) >= 2 or any(p.kind == p.VAR_POSITIONAL for p in params):
            return func(request, self._timeout)
        return func(request)

    def _raw_request(
        self, method: str, path: str, *, json_body=None, query: str = "",
        extra_headers: Optional[dict] = None,
    ) -> _Response:
        url = self._base_url + path + (("?" + query) if query else "")
        data = None
        headers = {"Accept": "application/json", "User-Agent": _USER_AGENT}
        if json_body is not None:
            data = json.dumps(json_body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        if extra_headers:
            headers.update(extra_headers)
        request = urllib.request.Request(url, data=data, headers=headers, method=method)
        logger.debug("Pi-hole %s %s", method, path)  # path only: query may hold the token
        try:
            response = self._call_transport(request)
        except urllib.error.HTTPError as exc:
            return _Response(exc.code, self._read_body(exc), getattr(exc, "headers", None))
        except (urllib.error.URLError, TimeoutError, socket.timeout, OSError) as exc:
            raise PiholeUnreachable(self._unreachable_message(exc)) from None
        except ValueError as exc:  # e.g. unknown URL type from urlopen
            raise PiholeUnreachable(self._unreachable_message(exc)) from None
        status = getattr(response, "status", None)
        if status is None:
            status = getattr(response, "code", None)
        if status is None and hasattr(response, "getcode"):
            status = response.getcode()
        body = self._read_body(response)
        close = getattr(response, "close", None)
        if callable(close):
            try:
                close()
            except Exception:
                pass
        return _Response(int(status) if status else 200, body,
                         getattr(response, "headers", None))

    @staticmethod
    def _read_body(response) -> bytes:
        try:
            body = response.read()
        except Exception:
            return b""
        if body is None:
            return b""
        if isinstance(body, str):
            return body.encode("utf-8", "replace")
        return body

    def _unreachable_message(self, exc: Exception) -> str:
        reason = getattr(exc, "reason", exc)
        if isinstance(reason, (TimeoutError, socket.timeout)) or "timed out" in str(reason).lower():
            detail = "timed out after %gs" % self._timeout
        else:
            detail = self._sanitize(str(reason)) or exc.__class__.__name__
        return "Cannot reach Pi-hole at %s: %s" % (self._base_url, detail)

    def _json_payload(self, response: _Response, what: str):
        if not response.body.strip():
            return {}
        try:
            return json.loads(response.body.decode("utf-8", "replace"))
        except ValueError:
            raise PiholeError(
                "Pi-hole returned a non-JSON response for %s (HTTP %d); "
                "is %s really a Pi-hole?" % (what, response.status, self._base_url)
            ) from None

    def _server_message(self, response: _Response) -> str:
        try:
            payload = json.loads(response.body.decode("utf-8", "replace"))
        except (ValueError, UnicodeDecodeError):
            return ""
        message = ""
        if isinstance(payload, dict):
            error = payload.get("error")
            if isinstance(error, dict):
                message = str(error.get("message") or "")
                hint = str(error.get("hint") or "")
                if hint and hint not in message:
                    message = (message + " (" + hint + ")").strip()
            elif isinstance(error, str):
                message = error
            if not message:
                message = str(payload.get("message") or "")
        return self._sanitize(message.strip())[:_MAX_SERVER_MESSAGE]

    def _raise_for_status(self, response: _Response, what: str, *, write: bool = False):
        """Map an HTTP error status to the right exception (no-op on 2xx)."""
        status = response.status
        if status < 400:
            return
        server = self._server_message(response)
        suffix = (": " + server) if server else ""
        lowered = server.lower()
        if status == 404:
            raise _V6NotFound("%s not found on the Pi-hole (HTTP 404)%s" % (what, suffix))
        if status in (409,) or any(
            word in lowered for word in ("already exists", "already exist", "duplicate")
        ):
            raise PiholeRecordExists("%s already exists%s" % (what, suffix))
        if status == 401:
            raise PiholeAuthError(
                "Pi-hole rejected the password/session (HTTP 401)%s. "
                "Check the Pi-hole password." % suffix
            )
        if status == 403:
            hint = ""
            if write:
                hint = (
                    " If this is an app password, config writes need "
                    "webserver.api.app_sudo enabled on the Pi-hole "
                    "(Settings > All settings > webserver.api.app_sudo), "
                    "or use the main admin password."
                )
            raise PiholeAuthError(
                "Pi-hole refused %s (HTTP 403)%s.%s" % (what, suffix, hint)
            )
        raise PiholeError("Pi-hole error for %s (HTTP %d)%s" % (what, status, suffix))

    # -- v6 -----------------------------------------------------------------

    def _sid_valid(self) -> bool:
        if not self._sid:
            return False
        return self._sid_expires_at is None or time.monotonic() < self._sid_expires_at

    def _v6_authenticate(self) -> None:
        if self._sid_valid():
            return
        self._sid = None
        self._sid_expires_at = None
        response = self._raw_request(
            "POST", "/api/auth", json_body={"password": self._password}
        )
        if response.status == 404:
            raise _V6NotFound("Pi-hole v6 auth endpoint not found (HTTP 404)")
        if response.status in (401, 403):
            if not self._password:
                raise PiholeAuthError(
                    "This Pi-hole requires a password (HTTP %d); none was configured."
                    % response.status
                )
            raise PiholeAuthError(
                "Pi-hole rejected the password (HTTP %d). Check the Pi-hole "
                "password (for Pi-hole v5, use its API token)." % response.status
            )
        self._raise_for_status(response, "Pi-hole login")
        payload = self._json_payload(response, "Pi-hole login")
        session = payload.get("session") if isinstance(payload, dict) else None
        if isinstance(session, dict) and session.get("valid") is False:
            raise PiholeAuthError("Pi-hole rejected the password. Check the Pi-hole password.")
        sid = None
        validity = None
        if isinstance(session, dict):
            sid = session.get("sid")
            validity = session.get("validity")
        if not sid and isinstance(payload, dict):
            sid = payload.get("sid") or payload.get("session_id") or payload.get("token")
            validity = payload.get("validity", validity)
        self._sid = str(sid) if sid else None  # password-less Pi-hole: no sid needed
        if isinstance(validity, (int, float)) and validity > 10:
            self._sid_expires_at = time.monotonic() + float(validity) - 5
        self._version = "v6"

    def _v6_request(self, method: str, path: str, *, write: bool = False) -> _Response:
        if self._password and not self._sid_valid():
            self._v6_authenticate()
        response = self._raw_request(method, path, extra_headers=self._sid_headers())
        if response.status == 401:
            # Session expired (or password-less probe): (re-)authenticate once.
            self._sid = None
            self._sid_expires_at = None
            self._v6_authenticate()
            response = self._raw_request(method, path, extra_headers=self._sid_headers())
            if response.status == 401:
                raise PiholeAuthError(
                    "Pi-hole rejected the password/session (HTTP 401). "
                    "Check the Pi-hole password."
                )
        if response.status != 404:
            self._version = "v6"  # the v6 API demonstrably exists here
        return response

    def _sid_headers(self) -> dict:
        if not self._sid:
            return {}
        return {"X-FTL-SID": self._sid, "sid": self._sid}

    def _v6_list(self, paths: Sequence[str], parser, what: str) -> List[DnsRecord]:
        last_404 = None
        for path in self._ordered_paths(paths):
            response = self._v6_request("GET", path)
            if response.status == 404:
                last_404 = response
                continue
            self._raise_for_status(response, what)
            self._remember_path(paths, path)
            return parser(self._json_payload(response, what))
        if last_404 is not None:
            raise _V6NotFound(
                "%s endpoint not found on the Pi-hole (HTTP 404)" % what
            )
        raise PiholeError("Could not fetch %s from the Pi-hole" % what)

    def _v6_list_hosts(self) -> List[DnsRecord]:
        return self._v6_list(
            ("/api/config/dns/hosts", "/api/config/dns.hosts"),
            _parse_hosts_payload, "local DNS records",
        )

    def _v6_list_cnames(self) -> List[DnsRecord]:
        return self._v6_list(
            ("/api/config/dns/cnameRecords", "/api/config/dns.cnameRecords"),
            _parse_cnames_payload, "CNAME records",
        )

    def _ordered_paths(self, paths: Sequence[str]) -> List[str]:
        preferred = self._hosts_path if "hosts" in paths[0] else self._cnames_path
        return sorted(paths, key=lambda p: p != preferred)

    def _remember_path(self, paths: Sequence[str], used: str) -> None:
        if "hosts" in paths[0]:
            self._hosts_path = used
        else:
            self._cnames_path = used

    def _v6_write(self, method: str, paths: Sequence[str], element: str, what: str) -> None:
        quoted = urllib.parse.quote(element, safe="")
        for path in self._ordered_paths(paths):
            response = self._v6_request(method, "%s/%s" % (path, quoted), write=True)
            if response.status == 404:
                continue  # try the other path spelling, then v5 fallback
            self._raise_for_status(response, what, write=True)
            self._remember_path(paths, path)
            return
        raise _V6NotFound("%s not found on the Pi-hole (HTTP 404)" % what)

    def _v6_write_host(self, method: str, hostname: str, ip: str) -> None:
        self._v6_write(
            method,
            ("/api/config/dns/hosts", "/api/config/dns.hosts"),
            "%s %s" % (ip, hostname),
            "DNS record %s -> %s" % (hostname, ip),
        )

    def _v6_write_cname(self, method: str, hostname: str, target: str,
                        ttl: Optional[int]) -> None:
        element = "%s,%s" % (hostname, target) + (",%d" % ttl if ttl else "")
        self._v6_write(
            method,
            ("/api/config/dns/cnameRecords", "/api/config/dns.cnameRecords"),
            element,
            "CNAME record %s -> %s" % (hostname, target),
        )

    # -- v5 -----------------------------------------------------------------

    def _v5_request(self, kind: str, action: str, params: Sequence[Tuple[str, str]],
                    what: str):
        """GET /admin/api.php?<kind>&action=<action>&...&auth=TOKEN"""
        query_parts = [kind, "action=" + urllib.parse.quote(action, safe="")]
        for key, value in params:
            query_parts.append(
                "%s=%s" % (key, urllib.parse.quote(str(value), safe=""))
            )
        if self._password:
            query_parts.append("auth=" + urllib.parse.quote(self._password, safe=""))
        response = self._raw_request("GET", "/admin/api.php", query="&".join(query_parts))
        if response.status == 404:
            raise PiholeNotFound("Pi-hole v5 API not found (HTTP 404)")
        if response.status in (401, 403):
            raise PiholeAuthError(
                "Pi-hole v5 rejected the API token (HTTP %d). Use the API token "
                "from the Pi-hole admin (Settings > API) as the password."
                % response.status
            )
        if response.status >= 400:
            raise PiholeError(
                "Pi-hole v5 error for %s (HTTP %d)" % (what, response.status)
            )
        if not response.body.strip():
            # v5 answers an invalid token with an empty body.
            raise PiholeAuthError(
                "Pi-hole v5 returned no data for %s; check the API token "
                "(used as the password)." % what
            )
        try:
            payload = json.loads(response.body.decode("utf-8", "replace"))
        except ValueError:
            raise PiholeError(
                "Unexpected non-JSON response from %s/admin/api.php; "
                "is this really a Pi-hole v5?" % self._base_url
            ) from None
        self._version = "v5"
        return payload

    def _v5_check_success(self, payload, what: str) -> None:
        if isinstance(payload, dict) and payload.get("success") is False:
            message = self._sanitize(
                str(payload.get("message") or payload.get("error") or "")
            ).strip()
            lowered = message.lower()
            if any(w in lowered for w in ("already exists", "already exist", "duplicate")):
                raise PiholeRecordExists("%s already exists" % what)
            if any(w in lowered for w in ("not exist", "no such", "not found")):
                raise PiholeNotFound("%s not found on the Pi-hole" % what)
            raise PiholeError(
                "Pi-hole v5 refused %s%s" % (what, (": " + message) if message else "")
            )

    def _v5_list_hosts(self) -> List[DnsRecord]:
        payload = self._v5_request("customdns", "get", (), "local DNS records")
        self._v5_check_success(payload, "listing local DNS records")
        return _parse_hosts_payload(payload)

    def _v5_list_cnames(self) -> List[DnsRecord]:
        payload = self._v5_request("customcname", "get", (), "CNAME records")
        self._v5_check_success(payload, "listing CNAME records")
        return _parse_cnames_payload(payload)

    def _v5_write_host(self, action: str, hostname: str, ip: str) -> None:
        payload = self._v5_request(
            "customdns", action,
            (("ip", ip), ("domain", hostname)),
            "DNS record %s -> %s" % (hostname, ip),
        )
        self._v5_check_success(payload, "DNS record %s -> %s" % (hostname, ip))

    def _v5_write_cname(self, action: str, hostname: str, target: str,
                        ttl: Optional[int]) -> None:
        params = [("domain", hostname), ("target", target)]
        if ttl:
            params.append(("ttl", str(ttl)))
        payload = self._v5_request(
            "customcname", action, params,
            "CNAME record %s -> %s" % (hostname, target),
        )
        self._v5_check_success(payload, "CNAME record %s -> %s" % (hostname, target))
