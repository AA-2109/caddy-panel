"""Homelab domain suffix + panel certificate helpers.

The homelab domain (e.g. ``home.arpa``) is a global panel setting:
new sites typed as a single label (``plex``) are saved as
``plex.home.arpa``, and the panel's own TLS certificate carries the
panel FQDN (``<panel-hostname>.home.arpa``) as a SAN.

Address rule (predictable, documented in README):
  - single label        -> append the suffix   (plex -> plex.home.arpa)
  - already ends in it  -> keep                (plex.home.arpa)
  - other dotted name   -> keep as typed       (example.com)
  - localhost / IPs     -> keep
Existing Caddyfile addresses are never rewritten.
"""
import os
import re
import shutil
import socket
import subprocess
import tempfile

_LABEL = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")
_IPV4 = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")


def normalize_domain(value):
    """Normalize/validate a homelab domain suffix.

    ".home.arpa", "home.arpa" and "HOME.ARPA." all become
    "home.arpa". Empty means the feature is off. Raises ValueError
    for anything that is not a valid domain suffix.
    """
    domain = (value or "").strip().lower().strip(".")
    if not domain:
        return ""
    if len(domain) > 253 or any(
            not _LABEL.match(label) for label in domain.split(".")):
        raise ValueError(
            f"{value!r} is not a valid domain suffix "
            "(labels of letters, digits and hyphens, dot-separated)")
    return domain


def normalize_hostname(value):
    """Normalize/validate a single panel hostname label."""
    host = (value or "").strip().lower().strip(".")
    if not host:
        return ""
    if "." in host:  # accept a full FQDN, keep the first label
        host = host.split(".")[0]
    if not _LABEL.match(host):
        raise ValueError(f"{value!r} is not a valid hostname label")
    return host


def default_panel_hostname():
    try:
        return normalize_hostname(socket.gethostname()) or "caddy-panel"
    except ValueError:
        return "caddy-panel"


def apply_domain_to_host(host, domain):
    """Apply the homelab suffix to one hostname per the rule above."""
    domain = normalize_domain(domain)
    host = (host or "").strip().lower()
    if not domain or not host:
        return host
    if host == "localhost" or _IPV4.match(host) or ":" in host:
        return host
    if "." not in host:
        return f"{host}.{domain}"
    return host  # already suffixed, or a different dotted name: keep


def apply_domain(addresses, domain):
    """Apply the suffix to every address in a site header.

    Handles comma/space separated addresses with optional scheme,
    port and path: "plex, app:8443" -> "plex.home.arpa,
    app.home.arpa:8443" (for domain home.arpa).
    """
    domain = normalize_domain(domain)
    if not domain or not (addresses or "").strip():
        return addresses
    out = []
    for token in re.split(r"([,\s]+)", addresses.strip()):
        if not token or re.fullmatch(r"[,\s]+", token):
            out.append(token)
            continue
        match = re.match(r"^([a-z][a-z0-9+.-]*://)?([^/:]+)(.*)$",
                         token, re.IGNORECASE)
        if not match:
            out.append(token)
            continue
        scheme, host, rest = match.groups()
        out.append(f"{scheme or ''}{apply_domain_to_host(host, domain)}"
                   f"{rest}")
    return "".join(out)


def panel_fqdn(panel_hostname, domain):
    domain = normalize_domain(domain)
    host = normalize_hostname(panel_hostname)
    if not host:
        return ""
    return f"{host}.{domain}" if domain else host


def desired_sans(host_ip, panel_hostname, domain):
    """SAN list for the panel certificate, as openssl -addext items."""
    sans = ["DNS:localhost"]
    fqdn = panel_fqdn(panel_hostname, domain)
    if fqdn and fqdn != "localhost":
        sans.append(f"DNS:{fqdn}")
    host = normalize_hostname(panel_hostname)
    if host and host != "localhost" and host != fqdn:
        sans.append(f"DNS:{host}")
    if host_ip:
        sans.append(f"IP:{host_ip}")
    return sans


def cert_info(cert_path):
    """Current cert SANs + expiry via openssl; None if unreadable."""
    if not cert_path or not os.path.exists(cert_path):
        return None
    openssl = shutil.which("openssl")
    if not openssl:
        return None
    try:
        out = subprocess.run(
            [openssl, "x509", "-in", cert_path, "-noout",
             "-ext", "subjectAltName", "-enddate"],
            capture_output=True, text=True, timeout=10, check=True)
    except (OSError, subprocess.SubprocessError):
        return None
    sans = []
    expiry = ""
    for line in out.stdout.splitlines():
        line = line.strip()
        if line.startswith("notAfter="):
            expiry = line.split("=", 1)[1].strip()
        elif "DNS:" in line or "IP Address:" in line:
            for item in line.split(","):
                item = item.strip()
                if item.startswith("DNS:"):
                    sans.append(item)
                elif item.startswith("IP Address:"):
                    sans.append("IP:" + item.split(":", 1)[1].strip())
    return {"sans": sans, "expiry": expiry}


def cert_diverges(cert_path, host_ip, panel_hostname, domain):
    """True when desired SANs are not all present in the current cert.

    A missing/unreadable cert does not diverge (starting_script.sh
    generates one with the right SANs on next start).
    """
    info = cert_info(cert_path)
    if info is None:
        return False
    current = {san.lower() for san in info["sans"]}
    return any(san.lower() not in current
               for san in desired_sans(host_ip, panel_hostname, domain))


def regenerate_cert(cert_path, key_path, host_ip, panel_hostname,
                    domain):
    """Generate a fresh self-signed cert atomically.

    New cert/key are written to temp files in the same directory and
    os.replace()d over the old ones only once openssl succeeded, so
    the old certificate stays valid until the new one is ready.
    Previous files are kept as .bak. Returns (sans, backup_paths).
    Raises RuntimeError on failure, leaving the old cert untouched.
    """
    openssl = shutil.which("openssl")
    if not openssl:
        raise RuntimeError("openssl not found; cannot regenerate "
                           "the certificate")
    sans = desired_sans(host_ip, panel_hostname, domain)
    fqdn = panel_fqdn(panel_hostname, domain)
    cn = fqdn or host_ip or "localhost"
    cert_dir = os.path.dirname(os.path.abspath(cert_path))
    key_dir = os.path.dirname(os.path.abspath(key_path))
    os.makedirs(cert_dir, exist_ok=True)
    os.makedirs(key_dir, exist_ok=True)
    tmp_cert = tmp_key = None
    try:
        fd, tmp_cert = tempfile.mkstemp(dir=cert_dir, prefix=".cert-")
        os.close(fd)
        fd, tmp_key = tempfile.mkstemp(dir=key_dir, prefix=".key-")
        os.close(fd)
        result = subprocess.run(
            [openssl, "req", "-x509", "-newkey", "rsa:4096",
             "-keyout", tmp_key, "-out", tmp_cert, "-days", "365",
             "-nodes", "-subj", f"/CN={cn}",
             "-addext", "subjectAltName=" + ",".join(sans)],
            capture_output=True, text=True, timeout=60)
        if result.returncode != 0:
            raise RuntimeError(
                "openssl failed: " + (result.stderr.strip()[-300:]
                                      or "unknown error"))
        os.chmod(tmp_key, 0o600)
        backups = []
        for path in (cert_path, key_path):
            if os.path.exists(path):
                backup = path + ".bak"
                shutil.copy2(path, backup)
                backups.append(backup)
        os.replace(tmp_key, key_path)
        tmp_key = None
        os.replace(tmp_cert, cert_path)
        tmp_cert = None
        return sans, backups
    finally:
        for path in (tmp_cert, tmp_key):
            if path and os.path.exists(path):
                os.unlink(path)
