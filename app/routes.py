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
from caddy_client import CaddyError, ValidationError
from caddyfile import ParseError, apply_model, parse
from catalog import CATALOG, catalog_counts
from config_service import (SaveError, changes_label,
                            diff_summary, format_backup_time,
                            format_cert_expiry)
from pihole import PiholeClient, extract_hostnames
from settings import parse_backup_keep, resolve_backup_keep


def register(app, cfg, store, bcrypt, password_hash, client, service):
    login_required = auth.login_required(store)

    # --- Pi-hole settings -------------------------------------------------
    def pihole_settings(overrides=None):
        stored = store.get_settings("pihole_")
        values = {
            "url": stored.get("pihole_url", cfg.pihole_url),
            "password": stored.get(
                "pihole_password", cfg.pihole_password),
            "record_ip": stored.get(
                "pihole_record_ip", cfg.pihole_record_ip),
        }
        if overrides:
            values.update(overrides)
        values["configured"] = bool(values["url"])
        values["password_set"] = bool(values["password"])
        return values

    def make_pihole(overrides=None):
        values = pihole_settings(overrides)
        if not values["url"]:
            return None, values
        return PiholeClient(
            values["url"], values["password"],
            timeout=cfg.pihole_timeout), values

    # --- Backup retention ---------------------------------------------------
    def backup_keep_setting():
        """Effective backups-to-keep: DB setting wins, env default."""
        return resolve_backup_keep(
            store.get_setting("backup_keep", None), cfg.backup_keep)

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
        """Per-hostname Pi-hole status; never raises."""
        if not hostnames:
            return {}, {"configured": bool(pihole_settings()["url"])}
        pihole, values = make_pihole()
        info = {"configured": bool(values["url"]),
                "url": values["url"],
                "record_ip": values["record_ip"],
                "version": None, "error": None}
        if pihole is None:
            return ({h: {"hostname": h, "status": "not configured"}
                     for h in hostnames}, info)
        try:
            listed = pihole.list_all()
            info["version"] = listed.version
            if not listed.ok:
                info["error"] = listed.message
                return ({h: {"hostname": h, "status": "unknown"}
                         for h in hostnames}, info)
            statuses = {}
            for hostname in hostnames:
                status = pihole.record_status(
                    hostname, values["record_ip"],
                    records=listed.records)
                current = ", ".join(
                    r.target if r.is_cname else r.ip
                    for r in listed.records
                    if r.hostname == hostname)
                statuses[hostname] = {
                    "hostname": hostname, "status": status,
                    "current": current}
            return statuses, info
        finally:
            pihole.close()

    def apply_dns(candidate_text, old_text, dns_add, dns_remove):
        """Apply Pi-hole changes AFTER a successful Caddy save.

        Decoupled by design: every failure here is reported in the
        returned dict and never rolls back or blocks Caddy.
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
        pihole, values = make_pihole()
        if pihole is None:
            return {"ok": False,
                    "message": "Pi-hole is not configured; DNS "
                               "records were not changed.",
                    "results": []}
        if not values["record_ip"]:
            pihole.close()
            return {"ok": False,
                    "message": "No Pi-hole record IP configured "
                               "(set HOST_IP or PIHOLE_RECORD_IP); "
                               "DNS records were not changed.",
                    "results": []}
        results = []
        ok = True
        try:
            for hostname in add_hosts:
                result = pihole.ensure_record(
                    hostname, values["record_ip"])
                ok = ok and result.ok
                results.append({
                    "hostname": hostname, "ok": result.ok,
                    "changed": result.status in ("added", "deleted"),
                    "message": result.message})
            if remove_hosts:
                listed = pihole.list_all()
                if not listed.ok:
                    ok = False
                    results.append({
                        "hostname": ", ".join(remove_hosts),
                        "ok": False, "changed": False,
                        "message": listed.message})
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
                            results.append({
                                "hostname": hostname, "ok": True,
                                "changed": False,
                                "message": "no panel-managed record "
                                           "to remove"
                                           + (" (record points "
                                              "elsewhere, left alone)"
                                              if others else "")})
                            continue
                        for record in mine:
                            result = pihole.delete_record(
                                hostname, record.ip)
                            ok = ok and result.ok
                            results.append({
                                "hostname": hostname,
                                "ok": result.ok,
                                "changed": result.status in (
                                    "added", "deleted"),
                                "message": result.message})
        finally:
            pihole.close()
        lines = []
        unchanged = [r for r in results
                     if r["ok"] and not r["changed"]]
        if unchanged:
            count = len(unchanged)
            lines.append(
                "%d host%s already correct in Pi-hole"
                % (count, "" if count == 1 else "s"))
        for result in results:
            if result["ok"] and not result["changed"]:
                continue
            message = result["message"]
            if result["hostname"] not in message:
                message = "%s: %s" % (result["hostname"], message)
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
        return render_template(
            "dashboard.html", status=client.status(),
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
        records = []
        pihole, values = make_pihole()
        if pihole is not None:
            try:
                listed = pihole.list_all()
                if listed.ok:
                    records = listed.records
                    info["version"] = listed.version
                elif not info.get("error"):
                    info["error"] = listed.message
            finally:
                pihole.close()
        info["configured"] = bool(values["url"])
        info["url"] = values["url"]
        info["record_ip"] = values["record_ip"]
        host_statuses = []
        for hostname in hostnames:
            if hostname not in statuses:
                continue
            item = dict(statuses[hostname])
            item.update(site_info.get(
                hostname, {"upstreams": [], "directives": []}))
            host_statuses.append(item)
        return render_template(
            "pihole.html", pihole=info, records=records,
            homelab=homelab_settings(),
            caddy_hostnames=set(hostnames),
            host_statuses=host_statuses)

    @app.route("/settings")
    @login_required
    def settings_page():
        values = pihole_settings()
        return render_template(
            "settings.html",
            pihole={"url": values["url"],
                    "record_ip": values["record_ip"],
                    "password_set": values["password_set"]},
            homelab=homelab_settings(),
            panel_site=panel_site_status(),
            backup_keep=backup_keep_setting(),
            cert=cert_status(),
            password_changed=auth.password_changed_in_panel(store),
            config=cfg,
            fingerprint=auth.cert_fingerprint(cfg.tls_cert))

    @app.route("/settings/pihole", methods=["POST"])
    @login_required
    def settings_pihole():
        store.set_setting(
            "pihole_url", request.form.get("pihole_url", "").strip())
        store.set_setting(
            "pihole_record_ip",
            request.form.get("pihole_record_ip", "").strip())
        if request.form.get("clear_password"):
            store.set_setting("pihole_password", "")
        elif request.form.get("pihole_password"):
            store.set_setting(
                "pihole_password", request.form["pihole_password"])
        backup_mod.audit(cfg.audit_log, "pihole-settings-saved",
                         f"ip={request.remote_addr}")
        flash("Pi-hole settings saved.", "success")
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
                    "url": values["url"]})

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
        pihole, values = make_pihole()
        if pihole is None:
            flash("Pi-hole is not configured; set it up in "
                  "Settings first.", "error")
            return redirect(url_for("backup_page"))
        try:
            download = pihole.download_teleporter()
        finally:
            pihole.close()
        if not download.ok or not download.data:
            backup_mod.audit(
                cfg.audit_log, "backup-pihole-failed",
                f"status={download.status} ip={request.remote_addr}")
            flash(f"Teleporter download failed: {download.message}",
                  "error")
            return redirect(url_for("backup_page"))
        filename = backup_mod.teleporter_filename(download.filename)
        backup_mod.audit(
            cfg.audit_log, "backup-pihole-download",
            f"file={filename} version={download.version} "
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
        overrides = {}
        if "pihole_url" in payload:
            overrides["url"] = str(payload["pihole_url"]).strip()
        if payload.get("pihole_password"):
            overrides["password"] = str(payload["pihole_password"])
        if "pihole_record_ip" in payload:
            overrides["record_ip"] = str(
                payload["pihole_record_ip"]).strip()
        pihole, values = make_pihole(overrides or None)
        if pihole is None:
            return jsonify(
                ok=False,
                error="Pi-hole URL is not configured."), 400
        try:
            result = pihole.test_connection()
        finally:
            pihole.close()
        return jsonify(ok=result.ok, message=result.message,
                       version=result.version,
                       status=result.status), \
            (200 if result.ok else 502)

    @app.route("/api/pihole/fix", methods=["POST"])
    @login_required
    def api_pihole_fix():
        payload = request.get_json(silent=True) or {}
        hostname = str(payload.get("hostname", "")).strip()
        pihole, values = make_pihole()
        if pihole is None:
            return jsonify(ok=False,
                           error="Pi-hole is not configured."), 400
        if not values["record_ip"]:
            pihole.close()
            return jsonify(
                ok=False,
                error="No Pi-hole record IP configured."), 400
        try:
            # Fix means: remove conflicting panel-managed records for
            # this hostname, then ensure the right one exists.
            listed = pihole.list_all()
            if listed.ok:
                for record in listed.records:
                    if record.hostname == hostname.lower() and \
                            not record.is_cname and \
                            record.ip != values["record_ip"]:
                        pihole.delete_record(hostname, record.ip)
            result = pihole.ensure_record(
                hostname, values["record_ip"])
        finally:
            pihole.close()
        backup_mod.audit(
            cfg.audit_log, "pihole-dns-fix",
            f"host={hostname} ok={result.ok} "
            f"ip={request.remote_addr}")
        return jsonify(ok=result.ok, message=result.message,
                       status=result.status), \
            (200 if result.ok else 502)

    @app.route("/api/pihole/records", methods=["POST"])
    @login_required
    def api_pihole_add_record():
        payload = request.get_json(silent=True) or {}
        pihole, values = make_pihole()
        if pihole is None:
            return jsonify(ok=False,
                           error="Pi-hole is not configured."), 400
        try:
            if payload.get("kind") == "CNAME":
                result = pihole.add_cname(
                    str(payload.get("hostname", "")),
                    str(payload.get("target", "")),
                    payload.get("ttl"))
            else:
                result = pihole.add_record(
                    str(payload.get("hostname", "")),
                    str(payload.get("ip") or values["record_ip"]))
        finally:
            pihole.close()
        return jsonify(ok=result.ok, message=result.message,
                       status=result.status), \
            (200 if result.ok else 502)

    @app.route("/api/pihole/records/delete", methods=["POST"])
    @login_required
    def api_pihole_delete_record():
        payload = request.get_json(silent=True) or {}
        pihole, _values = make_pihole()
        if pihole is None:
            return jsonify(ok=False,
                           error="Pi-hole is not configured."), 400
        try:
            if payload.get("kind") == "CNAME":
                result = pihole.delete_cname(
                    str(payload.get("hostname", "")),
                    str(payload.get("target", "")) or None)
            else:
                result = pihole.delete_record(
                    str(payload.get("hostname", "")),
                    str(payload.get("ip", "")))
        finally:
            pihole.close()
        return jsonify(ok=result.ok, message=result.message,
                       status=result.status), \
            (200 if result.ok else 502)
