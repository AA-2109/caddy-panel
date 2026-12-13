"""HTTP routes for Caddy Panel."""
import io
import json
import time

from flask import (flash, jsonify, redirect, render_template, request,
                   send_file, url_for)

import auth
import backup as backup_mod
import homelab
import panel_site
from caddy_client import CaddyClient, CaddyError, ValidationError
from caddyfile import ParseError, apply_model, parse
from catalog import CATALOG, catalog_counts
from config_service import (SaveError, changes_label,
                            diff_summary, format_backup_time,
                            format_cert_expiry)
from pihole import (PiholeClient, aggregate_dns_status,
                    extract_hostnames, normalize_piholes)
from settings import (ADMIN_API_DB_KEYS, fingerprint_key,
                      normalize_admin_fingerprint,
                      normalize_admin_url, parse_backup_keep,
                      resolve_admin_api_settings, resolve_backup_keep)


def register(app, cfg, store, bcrypt, password_hash, client, service):
    login_required = auth.login_required(store)

    # --- Pi-hole settings -------------------------------------------------
    # Several Pi-holes may be configured (redundant DNS): records
    # are kept in sync on all of them. Resolution order: the list
    # saved in Settings (DB key "piholes", JSON) wins, then the
    # legacy single-Pi-hole DB keys, then the environment
    # (PIHOLE_URL + PIHOLE_2_URL ...). An explicitly saved empty
    # list means "no Pi-hole", even if the env has one.
    def pihole_settings():
        stored = store.get_settings("pihole_")
        raw_list = store.get_setting("piholes", None)
        if raw_list is not None:
            try:
                entries = json.loads(raw_list)
            except ValueError:
                entries = []
            piholes = normalize_piholes(entries)
        elif "pihole_url" in stored:
            piholes = normalize_piholes([{
                "url": stored.get("pihole_url", ""),
                "password": stored.get("pihole_password", ""),
            }])
        else:
            piholes = list(cfg.piholes)
        return {
            "piholes": piholes,
            "record_ip": stored.get(
                "pihole_record_ip", cfg.pihole_record_ip),
            "configured": bool(piholes),
        }

    def make_piholes(values=None):
        """[(entry, client-or-None, error-or-None)] per Pi-hole."""
        values = values or pihole_settings()
        made = []
        for entry in values["piholes"]:
            try:
                client = PiholeClient(
                    entry["url"], entry["password"],
                    timeout=cfg.pihole_timeout)
                made.append((entry, client, None))
            except ValueError as exc:
                made.append((entry, None, str(exc)))
        return made, values

    def close_piholes(made):
        for _entry, client, _error in made:
            if client is not None:
                client.close()

    # --- Backup retention ---------------------------------------------------
    def backup_keep_setting():
        """Effective backups-to-keep: DB setting wins, env default."""
        return resolve_backup_keep(
            store.get_setting("backup_keep", None), cfg.backup_keep)

    # --- Caddy admin API / caddy-admin-guard --------------------------------
    # Env vars are the initial defaults (the guard installer
    # writes them into the panel env file); values saved in
    # Settings win per field and apply immediately — the shared
    # client is reconfigured per request when they change, so
    # saves, reloads, dashboard and backups all follow without a
    # restart. The token is stored in the DB like Pi-hole
    # passwords (the panel must send it) and never rendered.
    def admin_api_settings():
        stored = store.get_settings("admin_api_")
        return resolve_admin_api_settings(stored, {
            "url": cfg.caddy_admin_url,
            "token": cfg.caddy_admin_token,
            "fingerprint": cfg.caddy_admin_tls_fingerprint,
            "insecure_tls": cfg.caddy_admin_insecure_tls,
            "url_from_env": cfg.caddy_admin_url_from_env,
        })

    def sync_admin_client():
        values = admin_api_settings()
        if (client.admin_url != values["url"]
                or client.admin_token != values["token"]
                or client.tls_fingerprint
                != fingerprint_key(values["fingerprint"])
                or client.insecure_tls != values["insecure_tls"]):
            client.configure(
                values["url"], values["token"],
                values["fingerprint"], values["insecure_tls"])
        return values

    @app.before_request
    def _sync_admin_client():
        sync_admin_client()

    def admin_api_view(values=None, submitted=None):
        """Template-safe admin API settings (never the token)."""
        values = values or admin_api_settings()
        view = {
            "url": values["url"],
            "url_source": values["url_source"],
            "token_configured": values["token_configured"],
            "token_source": values["token_source"],
            "fingerprint": values["fingerprint"],
            "fingerprint_source": values["fingerprint_source"],
            "insecure_tls": values["insecure_tls"],
            "insecure_source": values["insecure_source"],
            "env_url": cfg.caddy_admin_url,
            "env_fingerprint": cfg.caddy_admin_tls_fingerprint,
            "env_token_configured": bool(cfg.caddy_admin_token),
        }
        if submitted:
            # Re-render after a validation error with what the
            # user typed (token excluded on purpose).
            view.update(submitted)
        return view

    # --- Homelab domain / panel certificate -------------------------------
    def homelab_settings():
        stored = store.get_settings("homelab_")
        stored_host = store.get_settings("panel_")
        try:
            domain = homelab.normalize_domain(
                stored.get("homelab_domain", cfg.homelab_domain))
        except ValueError:
            domain = ""
        try:
            hostname = homelab.normalize_hostname(
                stored_host.get("panel_hostname", cfg.panel_hostname))
        except ValueError:
            hostname = ""
        if not hostname:
            hostname = homelab.default_panel_hostname()
        return {"domain": domain, "panel_hostname": hostname,
                "panel_fqdn": homelab.panel_fqdn(hostname, domain)}

    def panel_site_status():
        values = homelab_settings()
        fqdn = values["panel_fqdn"] if values["domain"] else ""
        try:
            text, _exists = service.read_current()
        except SaveError as exc:
            return {"state": "error", "fqdn": fqdn,
                    "label": "Caddyfile cannot be read",
                    "detail": str(exc)}
        return panel_site.panel_site_status(
            text, fqdn, cfg.app_port, cfg.panel_upstream)

    def cert_status():
        values = homelab_settings()
        info = homelab.cert_info(cfg.tls_cert)
        return {
            "fingerprint": auth.cert_fingerprint(cfg.tls_cert),
            "sans": info["sans"] if info else [],
            "expiry": format_cert_expiry(info["expiry"]) if info else "",
            "diverges": homelab.cert_diverges(
                cfg.tls_cert, cfg.host_ip, values["panel_hostname"],
                values["domain"]),
            "desired_sans": homelab.desired_sans(
                cfg.host_ip, values["panel_hostname"], values["domain"]),
        }

    def dns_statuses(hostnames):
        """Per-hostname Pi-hole status across all Pi-holes.

        Never raises. Each hostname gets an aggregate ``status``
        (present only when the record is in every Pi-hole) plus a
        ``per_pihole`` breakdown for display. ``info`` carries one
        entry per configured Pi-hole with its version/error.
        """
        values = pihole_settings()
        info = {"configured": values["configured"],
                "record_ip": values["record_ip"],
                "piholes": []}
        if not values["piholes"]:
            return ({h: {"hostname": h, "status": "not configured",
                         "current": "", "per_pihole": []}
                     for h in hostnames}, info)
        if not hostnames:
            # Nothing to check; do not query Pi-hole just to fill
            # the dashboard card.
            info["piholes"] = [
                {"name": e["name"], "url": e["url"],
                 "version": None, "error": None}
                for e in values["piholes"]]
            return {}, info
        made, _values = make_piholes(values)
        per_host = {h: [] for h in hostnames}
        try:
            for entry, client, error in made:
                entry_info = {"name": entry["name"],
                              "url": entry["url"],
                              "version": None, "error": error}
                listed = None
                if client is not None:
                    listed = client.list_all()
                    entry_info["version"] = listed.version
                    if not listed.ok:
                        entry_info["error"] = listed.message
                info["piholes"].append(entry_info)
                for hostname in hostnames:
                    if listed is None or not listed.ok:
                        per_host[hostname].append({
                            "name": entry["name"],
                            "status": "unknown", "current": ""})
                        continue
                    status = client.record_status(
                        hostname, values["record_ip"],
                        records=listed.records)
                    current = ", ".join(
                        r.target if r.is_cname else r.ip
                        for r in listed.records
                        if r.hostname == hostname)
                    per_host[hostname].append({
                        "name": entry["name"], "status": status,
                        "current": current})
        finally:
            close_piholes(made)
        statuses = {}
        for hostname in hostnames:
            breakdown = per_host[hostname]
            currents = []
            for item in breakdown:
                if item["current"] and \
                        item["current"] not in currents:
                    currents.append(item["current"])
            statuses[hostname] = {
                "hostname": hostname,
                "status": aggregate_dns_status(
                    [item["status"] for item in breakdown]),
                "current": ", ".join(currents),
                "per_pihole": breakdown,
            }
        return statuses, info

    def apply_dns(candidate_text, old_text, dns_add, dns_remove):
        """Apply Pi-hole changes AFTER a successful Caddy save.

        Decoupled by design: every failure here is reported in the
        returned dict and never rolls back or blocks Caddy. With
        several Pi-holes configured, the same changes are applied
        to each of them; one being down does not stop the others.
        """
        add_hosts, remove_hosts = [], []
        try:
            if dns_add is True:
                add_hosts = extract_hostnames(
                    [site["header"]
                     for site in parse(candidate_text).sites()])
            elif isinstance(dns_add, list):
                add_hosts = extract_hostnames(dns_add)
            if dns_remove is True:
                old_hosts = set(extract_hostnames(
                    [site["header"]
                     for site in parse(old_text).sites()]))
                new_hosts = set(extract_hostnames(
                    [site["header"]
                     for site in parse(candidate_text).sites()]))
                remove_hosts = sorted(old_hosts - new_hosts)
            elif isinstance(dns_remove, list):
                remove_hosts = extract_hostnames(dns_remove)
        except ParseError:
            add_hosts, remove_hosts = [], []
        if not add_hosts and not remove_hosts:
            return {"ok": True, "message": "No Pi-hole changes requested.",
                    "results": []}
        values = pihole_settings()
        if not values["piholes"]:
            return {"ok": False,
                    "message": "Pi-hole is not configured; DNS "
                               "records were not changed.",
                    "results": []}
        if not values["record_ip"]:
            return {"ok": False,
                    "message": "No Pi-hole record IP configured "
                               "(set HOST_IP or PIHOLE_RECORD_IP); "
                               "DNS records were not changed.",
                    "results": []}
        made, _values = make_piholes(values)
        multi = len(made) > 1
        results = []
        ok = True
        try:
            for entry, pihole, error in made:
                name = entry["name"]

                def record(hostname, result_ok, changed, message):
                    results.append({
                        "hostname": hostname, "pihole": name,
                        "ok": result_ok, "changed": changed,
                        "message": message})

                if pihole is None:
                    ok = False
                    record(", ".join(add_hosts + remove_hosts),
                           False, False,
                           "invalid Pi-hole URL: %s" % error)
                    continue
                for hostname in add_hosts:
                    result = pihole.ensure_record(
                        hostname, values["record_ip"])
                    ok = ok and result.ok
                    record(hostname, result.ok,
                           result.status in ("added", "deleted"),
                           result.message)
                if remove_hosts:
                    listed = pihole.list_all()
                    if not listed.ok:
                        ok = False
                        record(", ".join(remove_hosts), False,
                               False, listed.message)
                    else:
                        for hostname in remove_hosts:
                            mine = [r for r in listed.records
                                    if r.hostname == hostname
                                    and not r.is_cname
                                    and r.ip == values["record_ip"]]
                            others = [r for r in listed.records
                                      if r.hostname == hostname
                                      and r not in mine]
                            if not mine:
                                record(
                                    hostname, True, False,
                                    "no panel-managed record "
                                    "to remove"
                                    + (" (record points "
                                       "elsewhere, left alone)"
                                       if others else ""))
                                continue
                            for rec in mine:
                                result = pihole.delete_record(
                                    hostname, rec.ip)
                                ok = ok and result.ok
                                record(
                                    hostname, result.ok,
                                    result.status in (
                                        "added", "deleted"),
                                    result.message)
        finally:
            close_piholes(made)
        lines = []
        unchanged = [r for r in results
                     if r["ok"] and not r["changed"]]
        if unchanged:
            count = len(unchanged)
            if multi:
                lines.append(
                    "%d record%s already correct in Pi-holes"
                    % (count, "s" if count != 1 else ""))
            else:
                lines.append(
                    "%d host%s already correct in Pi-hole"
                    % (count, "s" if count != 1 else ""))
        for result in results:
            if result["ok"] and not result["changed"]:
                continue
            message = result["message"]
            if result["hostname"] not in message:
                message = "%s: %s" % (result["hostname"], message)
            if multi:
                message = "[%s] %s" % (result["pihole"], message)
            lines.append(message)
        return {"ok": ok,
                "message": ("Pi-hole DNS updated." if ok else
                            "Pi-hole DNS update had problems "
                            "(Caddy save was not affected)."),
                "lines": lines,
                "results": results}

    def sync_panel_site(domain, hostname, old_domain):
        """Upsert the managed panel site after homelab save.

        Caddy goes through the safe save pipeline first; Pi-hole
        is applied afterwards and reported separately (decoupled,
        like editor saves).  Returns nothing; flashes each outcome.
        """
        fqdn = homelab.panel_fqdn(hostname, domain) if domain else ""
        try:
            current, _exists = service.read_current()
            plan = panel_site.plan_panel_site(
                current, fqdn, cfg.app_port, cfg.panel_upstream)
        except (SaveError, ParseError) as exc:
            flash(f"Caddyfile not updated: {exc}", "error")
            backup_mod.audit(
                cfg.audit_log, "panel-site-sync-failed",
                f"fqdn={fqdn or '-'} ip={request.remote_addr}")
            return
        if plan.action == "conflict":
            flash(f"Caddyfile not updated: {plan.message}. "
                  "Remove or rename that site, or add the managed "
                  "marker comment above it, then save again.",
                  "warning")
            backup_mod.audit(
                cfg.audit_log, "panel-site-conflict",
                f"fqdn={fqdn} ip={request.remote_addr}")
            return
        if plan.action in ("off", "left-alone"):
            if plan.action == "left-alone":
                flash("Homelab domain cleared: " + plan.message
                      + ". It is no longer updated; delete it in "
                      "the editor if you no longer want it.",
                      "warning")
            elif old_domain:
                flash("Homelab domain cleared; no managed panel "
                      "site was in the Caddyfile, so nothing was "
                      "changed there.", "success")
            return
        candidate = current
        if plan.action in ("created", "updated"):
            try:
                result = service.save(
                    plan.candidate, source="homelab-panel-site")
            except SaveError as exc:
                flash(f"Caddyfile update failed: {exc} "
                      "Homelab settings were saved; fix the "
                      "Caddyfile and save again to retry.",
                      "error")
                backup_mod.audit(
                    cfg.audit_log, "panel-site-sync-failed",
                    f"fqdn={fqdn} ip={request.remote_addr}")
                return
            candidate = plan.candidate
            verb = "created" if plan.action == "created" \
                else "updated"
            flash(f"Caddyfile {verb}: managed panel site {fqdn} "
                  f"reverse-proxies to "
                  f"{panel_site.effective_upstream(cfg.app_port, cfg.panel_upstream)} "
                  + ("and Caddy was reloaded."
                     if result.reloaded else
                     "(saved, but Caddy was not reloaded — "
                     "see warning)."), "success")
            for warning in result.warnings:
                flash(warning["message"]
                      if isinstance(warning, dict) else warning,
                      "warning")
        else:  # unchanged: no save, no backup spam
            flash(f"Caddyfile unchanged: managed panel site "
                  f"{fqdn} already up to date.", "success")
        backup_mod.audit(
            cfg.audit_log, "panel-site-sync",
            f"fqdn={fqdn} action={plan.action} "
            f"ip={request.remote_addr}")
        # Pi-hole afterwards, decoupled: add/update the panel
        # record, clean up the old managed name.  apply_dns only
        # deletes records pointing at the configured record IP.
        dns = apply_dns(candidate, current, [fqdn],
                        plan.old_hostnames)
        detail = "; ".join(
            r["message"] for r in dns.get("results") or [])
        if dns["ok"]:
            flash("Pi-hole: " + (detail or dns["message"]),
                  "success")
        else:
            flash("Pi-hole: " + dns["message"]
                  + (f" {detail}" if detail else "")
                  + " The Caddyfile update was not affected.",
                  "warning")

    # --- auth ---------------------------------------------------------------
    @app.route("/login", methods=["GET", "POST"])
    def login():
        if auth.is_authenticated(store):
            return redirect(url_for("dashboard"))
        if request.method == "POST":
            ip = request.remote_addr or "unknown"
            now = time.time()
            if store.locked_until(ip, now) > now:
                return render_template(
                    "frig-off.html",
                    error="Too many wrong passwords, frig off"), 429
            password = request.form.get("password", "")
            candidate = auth.password_candidate(password)
            if candidate == password and bcrypt.check_password_hash(
                    auth.effective_password_hash(store, password_hash),
                    candidate):
                store.clear_login_state(ip)
                auth.start_session(store, now)
                return redirect(url_for("dashboard"))
            locked = store.record_failure(
                ip, now, auth.MAX_LOGIN_ATTEMPTS,
                auth.LOCKOUT_SECONDS, auth.LOCKOUT_SECONDS)
            if locked:
                return render_template(
                    "frig-off.html",
                    error="Too many wrong passwords, frig off"), 429
            return render_template(
                "login.html", error="Invalid password."), 401
        return render_template("login.html")

    @app.route("/logout", methods=["POST"])
    @login_required
    def logout():
        auth.end_session(store)
        return redirect(url_for("login"))

    # --- pages ----------------------------------------------------------------
    @app.route("/")
    @login_required
    def dashboard():
        text, _exists = service.read_current()
        try:
            document = parse(text) if text.strip() else parse("")
            parse_error = None
        except ParseError as exc:
            document, parse_error = parse(""), str(exc)
        sites = document.sites()
        hostnames = extract_hostnames(
            [site["header"] for site in sites])
        statuses, pihole_info = dns_statuses(hostnames)
        for site in sites:
            site_hosts = extract_hostnames([site["header"]])
            site["dns"] = [statuses[h] for h in site_hosts
                           if h in statuses]
            site.pop("node", None)
        if parse_error:
            flash(f"Caddyfile parse error: {parse_error}", "error")
        status = client.status()
        admin = admin_api_settings()
        status["url_source"] = admin["url_source"]
        status["token_source"] = admin["token_source"]
        return render_template(
            "dashboard.html", status=status,
            file_info=service.file_info(), sites=sites,
            global_options=document.global_options(),
            snippets=document.snippets(),
            backup_count=len(service.list_backups()),
            pihole=pihole_info,
            homelab=homelab_settings(),
            cert=cert_status(),
            password_changed=auth.password_changed_in_panel(store),
            fingerprint=auth.cert_fingerprint(cfg.tls_cert))

    def _editor_context():
        values = pihole_settings()
        home = homelab_settings()
        return {
            "catalog_json": json.dumps(CATALOG),
            "panel_json": json.dumps({
                "pihole_configured": values["configured"],
                "record_ip": values["record_ip"],
                "catalog_counts": catalog_counts(),
                "homelab_domain": home["domain"],
            }),
            "pihole_configured": values["configured"],
            "homelab": home,
        }

    @app.route("/editor")
    @login_required
    def editor():
        text, _exists = service.read_current()
        try:
            model = parse(text).to_dict()
        except ParseError as exc:
            flash(f"Caddyfile parse error: {exc}. "
                  "Fix it in the raw editor.", "error")
            model = parse("").to_dict()
        return render_template(
            "editor.html", model_json=json.dumps(model),
            **_editor_context())

    @app.route("/raw")
    @login_required
    def raw_editor():
        text, _exists = service.read_current()
        return render_template(
            "raw.html", text=text,
            caddyfile_path=cfg.caddyfile_path, **_editor_context())

    @app.route("/history")
    @login_required
    def history():
        return render_template(
            "history.html", backups=service.list_backups(),
            backup_keep=backup_keep_setting())

    @app.route("/history/<name>")
    @login_required
    def backup_view(name):
        try:
            content = service.read_backup(name)
        except SaveError as exc:
            flash(str(exc), "error")
            return redirect(url_for("history"))
        current, _exists = service.read_current()
        # Old -> new: backup is the old side, current the new.
        summary = diff_summary(content, current)
        match = name.split(".", 1)[1].rsplit(".", 1)[0] \
            if name.count(".") >= 2 else ""
        label, relative = format_backup_time(
            match.rsplit(".", 1)[0] + "Z"
            if match and not match.endswith("Z") else match)
        return render_template(
            "backup_view.html", name=name, content=content,
            label=label, relative=relative,
            changes=changes_label(summary["added"],
                                  summary["removed"]),
            diff_lines=summary["diff"].splitlines(),
            summary=summary)

    @app.route("/history/<name>/restore", methods=["POST"])
    @login_required
    def backup_restore(name):
        try:
            result = service.restore(name)
        except SaveError as exc:
            flash(str(exc), "error")
            return redirect(url_for("history"))
        backup_mod.audit(cfg.audit_log, "config-restore",
                         f"backup={name} ip={request.remote_addr}")
        flash(result.message, "success")
        for warning in result.warnings:
            flash(warning["message"]
                  if isinstance(warning, dict) else warning,
                  "warning")
        return redirect(url_for("dashboard"))

    @app.route("/pihole")
    @login_required
    def pihole_page():
        text, _exists = service.read_current()
        try:
            sites = parse(text).sites()
        except ParseError:
            sites = []
        hostnames = extract_hostnames(
            [site["header"] for site in sites])
        # Per-hostname site info so each host card can show what it
        # proxies to, not just its DNS status.
        site_info = {}
        for site in sites:
            for hostname in extract_hostnames([site["header"]]):
                info_for_host = site_info.setdefault(
                    hostname, {"upstreams": [], "directives": []})
                for upstream in site["upstreams"]:
                    if upstream not in info_for_host["upstreams"]:
                        info_for_host["upstreams"].append(upstream)
                for directive in site["directives"]:
                    if directive not in info_for_host["directives"]:
                        info_for_host["directives"].append(directive)
        statuses, info = dns_statuses(hostnames)
        # Local records per Pi-hole: with redundant Pi-holes they
        # can legitimately differ, so each gets its own section.
        sections = []
        made, values = make_piholes()
        try:
            for index, (entry, client, error) in enumerate(made):
                section = {"index": index, "name": entry["name"],
                           "url": entry["url"], "version": None,
                           "error": error, "records": []}
                if client is not None:
                    listed = client.list_all()
                    section["version"] = listed.version
                    if listed.ok:
                        section["records"] = listed.records
                    elif not section["error"]:
                        section["error"] = listed.message
                sections.append(section)
        finally:
            close_piholes(made)
        host_statuses = []
        for hostname in hostnames:
            if hostname not in statuses:
                continue
            item = dict(statuses[hostname])
            item.update(site_info.get(
                hostname, {"upstreams": [], "directives": []}))
            host_statuses.append(item)
        return render_template(
            "pihole.html", pihole=info, sections=sections,
            homelab=homelab_settings(),
            caddy_hostnames=set(hostnames),
            host_statuses=host_statuses)

    def _settings_context(admin_submitted=None,
                          admin_errors=None):
        values = pihole_settings()
        return {
            "pihole": {"entries": [
                        {"name": e["name"], "url": e["url"],
                         "password_set": bool(e["password"])}
                        for e in values["piholes"]],
                    "record_ip": values["record_ip"]},
            "admin_api": admin_api_view(
                submitted=admin_submitted),
            "admin_api_errors": admin_errors or {},
            "homelab": homelab_settings(),
            "panel_site": panel_site_status(),
            "backup_keep": backup_keep_setting(),
            "cert": cert_status(),
            "password_changed":
                auth.password_changed_in_panel(store),
            "config": cfg,
            "fingerprint": auth.cert_fingerprint(cfg.tls_cert),
        }

    @app.route("/settings")
    @login_required
    def settings_page():
        return render_template(
            "settings.html", **_settings_context())

    @app.route("/settings/admin-api", methods=["POST"])
    @login_required
    def settings_admin_api():
        # Blank URL/fingerprint clears the saved value and falls
        # back to the environment; a value identical to the
        # environment also keeps following the environment (so a
        # guard reinstall rotating the fingerprint in the env
        # file is picked up). Blank token keeps the saved one;
        # the clear checkbox removes it (env token, if any, then
        # applies again).
        raw_url = request.form.get("admin_api_url", "").strip()
        raw_token = request.form.get("admin_api_token", "")
        clear_token = bool(request.form.get("clear_admin_token"))
        raw_fingerprint = request.form.get(
            "admin_api_fingerprint", "").strip()
        insecure = bool(request.form.get("admin_api_insecure_tls"))
        errors = {}
        url = ""
        if raw_url:
            try:
                url = normalize_admin_url(raw_url)
            except ValueError as exc:
                errors["url"] = str(exc)
        fingerprint = ""
        if raw_fingerprint:
            try:
                fingerprint = normalize_admin_fingerprint(
                    raw_fingerprint)
            except ValueError as exc:
                errors["fingerprint"] = str(exc)
        if errors:
            # Nothing saved; re-render pointing at the fields,
            # keeping the typed values (never the token).
            return render_template(
                "settings.html",
                **_settings_context(
                    admin_submitted={
                        "url": raw_url,
                        "fingerprint": raw_fingerprint,
                        "insecure_tls": insecure,
                    },
                    admin_errors=errors)), 400
        store.set_setting(
            ADMIN_API_DB_KEYS["url"],
            None if not url or url == cfg.caddy_admin_url
            else url)
        store.set_setting(
            ADMIN_API_DB_KEYS["fingerprint"],
            None if not fingerprint or fingerprint_key(fingerprint)
            == fingerprint_key(cfg.caddy_admin_tls_fingerprint)
            else fingerprint)
        if clear_token:
            store.set_setting(ADMIN_API_DB_KEYS["token"], None)
        elif raw_token.strip():
            store.set_setting(
                ADMIN_API_DB_KEYS["token"], raw_token.strip())
        store.set_setting(
            ADMIN_API_DB_KEYS["insecure_tls"],
            None if insecure == cfg.caddy_admin_insecure_tls
            else ("1" if insecure else "0"))
        values = sync_admin_client()
        backup_mod.audit(
            cfg.audit_log, "admin-api-settings-saved",
            f"url={values['url']} "
            f"token_configured={values['token_configured']} "
            f"ip={request.remote_addr}")
        flash("Caddy admin API settings saved. "
              "They apply immediately.", "success")
        return redirect(url_for("settings_page"))

    @app.route("/settings/pihole", methods=["POST"])
    @login_required
    def settings_pihole():
        # Repeatable rows: name/url/password per Pi-hole. A blank
        # password keeps the stored one for the same URL; the
        # clear checkbox (value = row index) removes it. Rows
        # with a blank URL are dropped, which is also how a
        # Pi-hole is removed.
        names = request.form.getlist("pihole_name")
        urls = request.form.getlist("pihole_url")
        passwords = request.form.getlist("pihole_password")
        clear = set(request.form.getlist("clear_password"))
        stored_passwords = {
            e["url"]: e["password"]
            for e in pihole_settings()["piholes"]}
        entries = []
        for index, url in enumerate(urls):
            url = url.strip()
            if not url:
                continue
            password = passwords[index] \
                if index < len(passwords) else ""
            if str(index) in clear:
                password = ""
            elif not password:
                password = stored_passwords.get(url, "")
            entries.append({
                "name": names[index].strip()
                        if index < len(names) else "",
                "url": url,
                "password": password,
            })
        entries = normalize_piholes(entries)
        store.set_setting("piholes", json.dumps(entries))
        # Legacy single-Pi-hole keys are superseded by the list;
        # clear them so no stale secret lingers.
        store.set_setting("pihole_url", None)
        store.set_setting("pihole_password", None)
        store.set_setting(
            "pihole_record_ip",
            request.form.get("pihole_record_ip", "").strip())
        backup_mod.audit(
            cfg.audit_log, "pihole-settings-saved",
            f"count={len(entries)} ip={request.remote_addr}")
        if entries:
            flash("Pi-hole settings saved (%d configured)."
                  % len(entries), "success")
        else:
            flash("Pi-hole settings saved (none configured).",
                  "success")
        return redirect(url_for("settings_page"))

    @app.route("/settings/password", methods=["POST"])
    @login_required
    def settings_password():
        from flask import session as flask_session
        ip = request.remote_addr or "unknown"
        now = time.time()
        if store.locked_until(ip, now) > now:
            flash("Too many wrong passwords; try again later.",
                  "error")
            return redirect(url_for("settings_page"))
        current = request.form.get("current_password", "")
        new = request.form.get("new_password", "")
        confirm = request.form.get("confirm_password", "")
        candidate = auth.password_candidate(current)
        if candidate != current or not bcrypt.check_password_hash(
                auth.effective_password_hash(store, password_hash),
                candidate):
            # Wrong current password counts toward the login lockout.
            store.record_failure(
                ip, now, auth.MAX_LOGIN_ATTEMPTS,
                auth.LOCKOUT_SECONDS, auth.LOCKOUT_SECONDS)
            backup_mod.audit(cfg.audit_log, "password-change-denied",
                             f"ip={ip}")
            flash("Current password is incorrect.", "error")
            return redirect(url_for("settings_page"))
        error = auth.validate_new_password(current, new, confirm)
        if error:
            flash(error, "error")
            return redirect(url_for("settings_page"))
        was_changed_before = auth.password_changed_in_panel(store)
        store.set_setting(
            auth.PASSWORD_HASH_SETTING,
            bcrypt.generate_password_hash(new).decode("utf-8"))
        store.delete_other_sessions(flask_session.get("sid"))
        store.clear_login_state(ip)
        deleted, legacy_may_remain = \
            auth.delete_initial_password_files(cfg.state_db)
        backup_mod.audit(cfg.audit_log, "password-changed",
                         f"ip={ip}")
        message = ("Password changed. Other sessions were signed "
                   "out. The ADMIN_PASSWORD env value no longer "
                   "works.")
        if deleted:
            message += (" The initial password file was deleted "
                        "automatically.")
        elif legacy_may_remain and not was_changed_before:
            message += (" If /root/INITIAL_ADMIN_PASSWORD still "
                        "exists from install time, delete it: "
                        "sudo rm /root/INITIAL_ADMIN_PASSWORD "
                        "(the installer also removes it on the "
                        "next upgrade).")
        flash(message, "success")
        return redirect(url_for("settings_page"))

    @app.route("/settings/homelab", methods=["POST"])
    @login_required
    def settings_homelab():
        try:
            domain = homelab.normalize_domain(
                request.form.get("homelab_domain", ""))
            hostname = homelab.normalize_hostname(
                request.form.get("panel_hostname", ""))
        except ValueError as exc:
            flash(str(exc), "error")
            return redirect(url_for("settings_page"))
        old_domain = homelab_settings()["domain"]
        store.set_setting("homelab_domain", domain)
        store.set_setting("panel_hostname", hostname)
        backup_mod.audit(cfg.audit_log, "homelab-settings-saved",
                         f"domain={domain or '-'} "
                         f"ip={request.remote_addr}")
        flash("Homelab settings saved.", "success")
        sync_panel_site(
            domain,
            hostname or homelab.default_panel_hostname(),
            old_domain)
        if homelab.cert_diverges(
                cfg.tls_cert, cfg.host_ip,
                hostname or homelab.default_panel_hostname(), domain):
            flash("The panel certificate does not cover the new "
                  "hostname yet — regenerate it below, then restart "
                  "the panel service.", "warning")
        return redirect(url_for("settings_page"))

    @app.route("/settings/backups", methods=["POST"])
    @login_required
    def settings_backups():
        try:
            keep = parse_backup_keep(
                request.form.get("backup_keep", ""))
        except ValueError as exc:
            flash(str(exc), "error")
            return redirect(url_for("settings_page"))
        store.set_setting("backup_keep", keep)
        removed = service.prune_backups()
        backup_mod.audit(
            cfg.audit_log, "backup-keep-saved",
            f"keep={keep} pruned={len(removed)} "
            f"ip={request.remote_addr}")
        message = (f"Backups to keep saved: {keep}. "
                   "Applies to pruning on every save.")
        if removed:
            count = len(removed)
            message += (f" Pruned {count} older "
                        f"backup{'s' if count != 1 else ''} now; "
                        "the most recent backup is always kept.")
        flash(message, "success")
        return redirect(url_for("settings_page"))

    @app.route("/settings/cert/regenerate", methods=["POST"])
    @login_required
    def settings_cert_regenerate():
        if request.form.get("confirm") != "1":
            flash("Certificate regeneration needs explicit "
                  "confirmation.", "error")
            return redirect(url_for("settings_page"))
        values = homelab_settings()
        try:
            sans, _backups = homelab.regenerate_cert(
                cfg.tls_cert, cfg.tls_key, cfg.host_ip,
                values["panel_hostname"], values["domain"])
        except RuntimeError as exc:
            flash(f"Certificate regeneration failed: {exc}. "
                  "The old certificate is untouched.", "error")
            return redirect(url_for("settings_page"))
        backup_mod.audit(cfg.audit_log, "cert-regenerated",
                         f"sans={','.join(sans)} "
                         f"ip={request.remote_addr}")
        flash("New certificate generated for "
              + ", ".join(sans)
              + ". Restart the panel service to use it "
              "(systemctl restart caddy-panel), then verify the new "
              "fingerprint in your browser.", "success")
        return redirect(url_for("settings_page"))

    @app.route("/backup")
    @login_required
    def backup_page():
        values = pihole_settings()
        return render_template(
            "backup.html",
            pihole={"configured": values["configured"],
                    "entries": [
                        {"index": i, "name": e["name"],
                         "url": e["url"]}
                        for i, e in enumerate(values["piholes"])]})

    @app.route("/backup/caddy", methods=["POST"])
    @login_required
    def backup_caddy():
        include_certs = bool(request.form.get("include_certs"))
        data, filename, manifest = backup_mod.build_caddy_archive(
            service, client, cfg.caddy_data_dir,
            include_certs=include_certs)
        backup_mod.audit(
            cfg.audit_log, "backup-caddy-download",
            f"file={filename} include_certs={include_certs} "
            f"private_keys={manifest['contains_private_keys']} "
            f"ip={request.remote_addr}")
        return send_file(
            io.BytesIO(data), mimetype="application/gzip",
            as_attachment=True, download_name=filename)

    @app.route("/backup/pihole", methods=["POST"])
    @login_required
    def backup_pihole():
        values = pihole_settings()
        if not values["piholes"]:
            flash("Pi-hole is not configured; set it up in "
                  "Settings first.", "error")
            return redirect(url_for("backup_page"))
        try:
            index = int(request.form.get("pihole_index", 0))
        except (TypeError, ValueError):
            index = 0
        if not 0 <= index < len(values["piholes"]):
            index = 0
        entry = values["piholes"][index]
        made, _values = make_piholes(
            {"piholes": [entry], "record_ip": values["record_ip"],
             "configured": True})
        _entry, pihole, error = made[0]
        if pihole is None:
            flash(f"Teleporter download failed: invalid Pi-hole "
                  f"URL for {entry['name']}: {error}", "error")
            return redirect(url_for("backup_page"))
        try:
            download = pihole.download_teleporter()
        finally:
            pihole.close()
        if not download.ok or not download.data:
            backup_mod.audit(
                cfg.audit_log, "backup-pihole-failed",
                f"pihole={entry['name']} status={download.status} "
                f"ip={request.remote_addr}")
            flash(f"Teleporter download from {entry['name']} "
                  f"failed: {download.message}", "error")
            return redirect(url_for("backup_page"))
        label = entry["name"] if len(values["piholes"]) > 1 else None
        filename = backup_mod.teleporter_filename(
            download.filename, label=label)
        backup_mod.audit(
            cfg.audit_log, "backup-pihole-download",
            f"pihole={entry['name']} file={filename} "
            f"version={download.version} "
            f"bytes={len(download.data)} ip={request.remote_addr}")
        return send_file(
            io.BytesIO(download.data),
            mimetype=download.content_type or
            "application/octet-stream",
            as_attachment=True, download_name=filename)

    # --- JSON API -------------------------------------------------------------
    def _error_response(exc):
        # Structured locations let the editors highlight the exact
        # line(s) instead of just declaring the error.
        errors = getattr(exc, "errors", None)
        if not errors and isinstance(exc, ParseError):
            errors = [exc.to_dict()]
        return jsonify(ok=False, error=str(exc),
                       errors=errors or [],
                       warnings=getattr(exc, "warnings", [])
                       or []), 400

    def _candidate_from_payload(payload):
        if isinstance(payload.get("text"), str):
            return payload["text"]
        if isinstance(payload.get("model"), dict):
            current, _exists = service.read_current()
            return apply_model(current, payload["model"])
        raise SaveError("request must contain 'text' or 'model'")

    @app.route("/api/validate", methods=["POST"])
    @login_required
    def api_validate():
        payload = request.get_json(silent=True) or {}
        try:
            candidate = _candidate_from_payload(payload)
            adapted = client.adapt(candidate)
        except (SaveError, ParseError, ValidationError) as exc:
            return _error_response(exc)
        count = len(adapted.warnings)
        return jsonify(
            ok=True,
            message="Configuration is valid"
                    + (f" with {count} warning"
                       f"{'s' if count != 1 else ''}"
                       if count else "")
                    + f" ({adapted.method} validation).",
            warnings=adapted.warnings)

    def _save_endpoint(payload):
        try:
            candidate = _candidate_from_payload(payload)
        except (SaveError, ParseError) as exc:
            return _error_response(exc)
        old_text, _exists = service.read_current()
        try:
            result = service.save(candidate)
        except SaveError as exc:
            backup_mod.audit(
                cfg.audit_log, "config-save-failed",
                f"ip={request.remote_addr}")
            return _error_response(exc)
        backup_mod.audit(
            cfg.audit_log, "config-save",
            f"reloaded={result.reloaded} backup={result.backup_name} "
            f"ip={request.remote_addr}")
        dns = apply_dns(candidate, old_text,
                        payload.get("dns_add", False),
                        payload.get("dns_remove", False))
        return jsonify(
            ok=True,
            caddy={"message": result.message,
                   "reloaded": result.reloaded,
                   "backup": result.backup_name,
                   "validation": result.validation_method},
            warnings=result.warnings, dns=dns)

    @app.route("/api/save/raw", methods=["POST"])
    @login_required
    def api_save_raw():
        return _save_endpoint(request.get_json(silent=True) or {})

    @app.route("/api/save/structured", methods=["POST"])
    @login_required
    def api_save_structured():
        return _save_endpoint(request.get_json(silent=True) or {})

    @app.route("/api/pihole/test", methods=["POST"])
    @login_required
    def api_pihole_test():
        payload = request.get_json(silent=True) or {}
        # Settings row test: ad-hoc URL/password from the form.
        # Blank password falls back to the stored one for that URL.
        if payload.get("pihole_url"):
            url = str(payload["pihole_url"]).strip()
            password = str(payload.get("pihole_password") or "")
            if not password:
                password = next(
                    (e["password"]
                     for e in pihole_settings()["piholes"]
                     if e["url"] == url), "")
            entries = normalize_piholes([{
                "name": str(payload.get("pihole_name") or ""),
                "url": url, "password": password}])
        else:
            entries = pihole_settings()["piholes"]
        if not entries:
            return jsonify(
                ok=False,
                error="Pi-hole URL is not configured."), 400
        made, _values = make_piholes(
            {"piholes": entries, "record_ip": "",
             "configured": True})
        results = []
        try:
            for entry, client, error in made:
                if client is None:
                    results.append({
                        "name": entry["name"], "ok": False,
                        "message": "invalid Pi-hole URL: %s" % error,
                        "version": None, "status": "invalid"})
                    continue
                result = client.test_connection()
                results.append({
                    "name": entry["name"], "ok": result.ok,
                    "message": result.message,
                    "version": result.version,
                    "status": result.status})
        finally:
            close_piholes(made)
        ok = all(r["ok"] for r in results)
        if len(results) == 1:
            message = results[0]["message"]
        else:
            message = "\n".join(
                "[%s] %s" % (r["name"], r["message"])
                for r in results)
        return jsonify(
            ok=ok, message=message,
            version=results[0]["version"] if results else None,
            status=results[0]["status"] if results else None,
            results=results), (200 if ok else 502)

    @app.route("/api/admin-api/test", methods=["POST"])
    @login_required
    def api_admin_api_test():
        # Settings card test: current form values, unsaved
        # allowed. Blank URL/fingerprint fall back to the
        # effective settings; blank token uses the effective
        # token, unless "clear saved token" is checked, in which
        # case only the environment token (if any) is sent.
        payload = request.get_json(silent=True) or {}
        effective = admin_api_settings()
        raw_url = str(payload.get("admin_api_url") or "").strip()
        try:
            url = (normalize_admin_url(raw_url) if raw_url
                   else effective["url"])
        except ValueError as exc:
            return jsonify(ok=False, error=str(exc),
                           field="url"), 400
        raw_fingerprint = str(
            payload.get("admin_api_fingerprint") or "").strip()
        # The form is prefilled with the effective fingerprint,
        # so a blank field means "test without a pin" only when
        # the user cleared it; distinguish via explicit flag.
        if payload.get("fingerprint_provided"):
            try:
                fingerprint = normalize_admin_fingerprint(
                    raw_fingerprint)
            except ValueError as exc:
                return jsonify(ok=False, error=str(exc),
                               field="fingerprint"), 400
        else:
            fingerprint = effective["fingerprint"]
        token = str(payload.get("admin_api_token") or "").strip()
        if not token:
            token = (cfg.caddy_admin_token
                     if payload.get("clear_admin_token")
                     else effective["token"])
        insecure = bool(payload.get(
            "admin_api_insecure_tls", effective["insecure_tls"]))
        probe = CaddyClient(
            url, cfg.caddy_bin, timeout=5, admin_token=token,
            tls_fingerprint=fingerprint, insecure_tls=insecure)
        result = probe.test_connection()
        return jsonify(
            ok=result["ok"], message=result["message"],
            status=result["status"],
            version=result["version"]), (
                200 if result["ok"] else 502)

    @app.route("/api/pihole/fix", methods=["POST"])
    @login_required
    def api_pihole_fix():
        payload = request.get_json(silent=True) or {}
        hostname = str(payload.get("hostname", "")).strip()
        values = pihole_settings()
        if not values["piholes"]:
            return jsonify(ok=False,
                           error="Pi-hole is not configured."), 400
        if not values["record_ip"]:
            return jsonify(
                ok=False,
                error="No Pi-hole record IP configured."), 400
        made, _values = make_piholes(values)
        results = []
        try:
            for entry, pihole, error in made:
                if pihole is None:
                    results.append({
                        "name": entry["name"], "ok": False,
                        "message": "invalid Pi-hole URL: %s" % error,
                        "status": "invalid"})
                    continue
                # Fix means: remove conflicting panel-managed
                # records for this hostname, then ensure the
                # right one exists. Done on every Pi-hole.
                listed = pihole.list_all()
                if listed.ok:
                    for record in listed.records:
                        if record.hostname == hostname.lower() and \
                                not record.is_cname and \
                                record.ip != values["record_ip"]:
                            pihole.delete_record(hostname, record.ip)
                result = pihole.ensure_record(
                    hostname, values["record_ip"])
                results.append({
                    "name": entry["name"], "ok": result.ok,
                    "message": result.message,
                    "status": result.status})
        finally:
            close_piholes(made)
        ok = all(r["ok"] for r in results)
        backup_mod.audit(
            cfg.audit_log, "pihole-dns-fix",
            f"host={hostname} ok={ok} "
            f"piholes={len(results)} ip={request.remote_addr}")
        if len(results) == 1:
            message = results[0]["message"]
        else:
            message = "\n".join(
                "[%s] %s" % (r["name"], r["message"])
                for r in results)
        return jsonify(
            ok=ok, message=message,
            status=results[0]["status"] if results else None,
            results=results), (200 if ok else 502)

    def _pihole_targets(payload):
        """Clients for a records add/delete: one index or all."""
        values = pihole_settings()
        entries = values["piholes"]
        index = payload.get("pihole_index")
        if index is not None:
            try:
                index = int(index)
            except (TypeError, ValueError):
                index = -1
            entries = entries[index:index + 1] \
                if 0 <= index < len(entries) else []
        made, _values = make_piholes(
            {"piholes": entries,
             "record_ip": values["record_ip"],
             "configured": bool(entries)})
        return made, values

    def _records_response(results):
        ok = bool(results) and all(r["ok"] for r in results)
        if len(results) == 1:
            message = results[0]["message"]
        else:
            message = "\n".join(
                "[%s] %s" % (r["name"], r["message"])
                for r in results)
        return jsonify(
            ok=ok, message=message,
            status=results[0]["status"] if results else None,
            results=results), (200 if ok else 502)

    @app.route("/api/pihole/records", methods=["POST"])
    @login_required
    def api_pihole_add_record():
        payload = request.get_json(silent=True) or {}
        made, values = _pihole_targets(payload)
        if not made:
            return jsonify(ok=False,
                           error="Pi-hole is not configured."), 400
        results = []
        try:
            for entry, pihole, error in made:
                if pihole is None:
                    results.append({
                        "name": entry["name"], "ok": False,
                        "message": "invalid Pi-hole URL: %s" % error,
                        "status": "invalid"})
                    continue
                if payload.get("kind") == "CNAME":
                    result = pihole.add_cname(
                        str(payload.get("hostname", "")),
                        str(payload.get("target", "")),
                        payload.get("ttl"))
                else:
                    result = pihole.add_record(
                        str(payload.get("hostname", "")),
                        str(payload.get("ip")
                            or values["record_ip"]))
                results.append({
                    "name": entry["name"], "ok": result.ok,
                    "message": result.message,
                    "status": result.status})
        finally:
            close_piholes(made)
        return _records_response(results)

    @app.route("/api/pihole/records/delete", methods=["POST"])
    @login_required
    def api_pihole_delete_record():
        payload = request.get_json(silent=True) or {}
        made, _values = _pihole_targets(payload)
        if not made:
            return jsonify(ok=False,
                           error="Pi-hole is not configured."), 400
        results = []
        try:
            for entry, pihole, error in made:
                if pihole is None:
                    results.append({
                        "name": entry["name"], "ok": False,
                        "message": "invalid Pi-hole URL: %s" % error,
                        "status": "invalid"})
                    continue
                if payload.get("kind") == "CNAME":
                    result = pihole.delete_cname(
                        str(payload.get("hostname", "")),
                        str(payload.get("target", "")) or None)
                else:
                    result = pihole.delete_record(
                        str(payload.get("hostname", "")),
                        str(payload.get("ip", "")))
                results.append({
                    "name": entry["name"], "ok": result.ok,
                    "message": result.message,
                    "status": result.status})
        finally:
            close_piholes(made)
        return _records_response(results)
