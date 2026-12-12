"""Backup archives: Caddy configuration tarball + audit log.

The Pi-hole Teleporter archive is fetched by the Pi-hole client and
streamed through unchanged; this module builds the Caddy side.
Certificates/private keys are included ONLY when explicitly
requested -- the default archive contains configuration only.
"""
import io
import json
import os
import re
import tarfile
from datetime import datetime, timezone

from caddy_client import CaddyError


def audit(audit_log_path, event, details=""):
    """Append one audit line; never raises into the request path."""
    try:
        parent = os.path.dirname(os.path.abspath(audit_log_path))
        os.makedirs(parent, exist_ok=True)
        stamp = datetime.now(timezone.utc).isoformat()
        line = f"{stamp} {event} {details}\n".rstrip() + "\n"
        with open(audit_log_path, "a", encoding="utf-8") as handle:
            handle.write(line)
            handle.flush()
            os.fsync(handle.fileno())
        return True
    except OSError:
        return False


def archive_filename(prefix, extension, now=None):
    stamp = (now or datetime.now(timezone.utc)).strftime(
        "%Y%m%d-%H%M%S")
    return f"{prefix}-{stamp}{extension}"


def teleporter_filename(original_name, now=None, label=None):
    """Timestamped Teleporter filename preserving its extension.

    ``label`` (the Pi-hole's display name) is included when
    several Pi-holes are configured, so downloads from each stay
    distinguishable.
    """
    extension = ".zip"
    if original_name:
        lowered = original_name.lower()
        for candidate in (".tar.gz", ".tgz", ".tar", ".zip"):
            if lowered.endswith(candidate):
                extension = candidate
                break
    prefix = "pihole-teleporter"
    if label:
        slug = re.sub(r"[^A-Za-z0-9._-]+", "-", str(label)).strip("-.")
        if slug:
            prefix = "%s-%s" % (prefix, slug)
    return archive_filename(prefix, extension, now)


def _add_bytes(tar, name, data, mtime, mode=0o644):
    info = tarfile.TarInfo(name)
    info.size = len(data)
    info.mtime = int(mtime)
    info.mode = mode
    tar.addfile(info, io.BytesIO(data))


def build_caddy_archive(config_service, client, caddy_data_dir,
                        include_certs=False, now=None):
    """Return (archive_bytes, filename, manifest_dict)."""
    now = now or datetime.now(timezone.utc)
    current, exists = config_service.read_current()
    warnings = []
    files = []

    adapted_json = None
    if exists and current.strip():
        try:
            adapted = client.adapt(current)
            adapted_json = adapted.adapted_json
            warnings.extend(
                w["message"] if isinstance(w, dict) else w
                for w in adapted.warnings)
            if adapted_json is None:
                warnings.append(
                    "adapted JSON unavailable (no caddy binary / "
                    "admin API); archive contains the Caddyfile only")
        except CaddyError as exc:
            warnings.append(f"adapted JSON unavailable: {exc}")

    cert_files = []
    if include_certs:
        for subdir in ("certificates", "acme", "ocsp"):
            root = os.path.join(caddy_data_dir, subdir)
            if not os.path.isdir(root):
                continue
            for dirpath, _dirs, names in os.walk(root):
                for name in sorted(names):
                    full = os.path.join(dirpath, name)
                    rel = os.path.relpath(full, caddy_data_dir)
                    cert_files.append((full, rel))
        if not cert_files:
            warnings.append(
                f"certificate inclusion requested but no certificate "
                f"data found under {caddy_data_dir}")

    backups = config_service.list_backups()
    manifest = {
        "created_at": now.isoformat(),
        "caddy_version": client.version(),
        "caddyfile_path": config_service.caddyfile_path,
        "caddyfile_exists": exists,
        "include_certs": bool(include_certs),
        "contains_private_keys": bool(include_certs and cert_files),
        "backups_included": [b["name"] for b in backups],
        "adapted_json_included": adapted_json is not None,
        "warnings": warnings,
        "files": files,
    }

    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as tar:
        if exists:
            _add_bytes(tar, "Caddyfile", current.encode("utf-8"),
                       now.timestamp())
            files.append("Caddyfile")
        for backup in backups:
            try:
                content = config_service.read_backup(backup["name"])
            except CaddyError:
                continue
            arcname = f"backups/{backup['name']}"
            _add_bytes(tar, arcname, content.encode("utf-8"),
                       now.timestamp())
            files.append(arcname)
        if adapted_json is not None:
            _add_bytes(tar, "adapted.json", adapted_json,
                       now.timestamp())
            files.append("adapted.json")
        for full, rel in cert_files:
            try:
                with open(full, "rb") as handle:
                    data = handle.read()
            except OSError as exc:
                warnings.append(f"could not read {rel}: {exc}")
                continue
            arcname = f"caddy-data/{rel}"
            _add_bytes(tar, arcname, data, now.timestamp(), mode=0o600)
            files.append(arcname)
        manifest["files"] = files + ["manifest.json"]
        _add_bytes(
            tar, "manifest.json",
            json.dumps(manifest, indent=2).encode("utf-8"),
            now.timestamp())
    filename = archive_filename("caddy-config", ".tar.gz", now)
    return buffer.getvalue(), filename, manifest
