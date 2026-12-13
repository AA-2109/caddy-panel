import io
import json
import tarfile

from conftest import PASSWORD, csrf, login


def test_auth_required_everywhere(panel):
    client = panel["client"]
    for path in ["/", "/editor", "/raw", "/history", "/pihole",
                 "/settings", "/backup"]:
        response = client.get(path)
        assert response.status_code == 302, path
        assert "/login" in response.headers["Location"]
    response = client.post(
        "/api/validate", json={"text": "x.lan {}"},
        headers={"X-CSRF-Token": csrf(client)})
    assert response.status_code == 401


def test_footer_version_github_link_centered(panel):
    import re
    from pathlib import Path

    import version

    client = panel["client"]
    pages = [client.get("/login").get_data(as_text=True)]
    login(panel)
    pages.append(client.get("/").get_data(as_text=True))
    for html in pages:
        footer = re.search(r"<footer>.*?</footer>", html, re.S).group(0)
        assert f"Caddy Panel {version.__version__}" in footer
        assert 'href="https://github.com/AA-2109/caddy-panel"' in footer
        assert 'target="_blank"' in footer
        assert 'rel="noopener noreferrer"' in footer
        assert ">GitHub</a>" in footer
    css = (Path(__file__).resolve().parents[2] / "app" / "static" /
           "styles.css").read_text(encoding="utf-8")
    footer_rule = re.search(r"^footer\{[^}]*\}", css, re.M | re.S).group(0)
    assert "text-align:center" in footer_rule.replace(" ", "")


def test_login_wrong_password_and_lockout(panel):
    client = panel["client"]
    for _ in range(5):
        token = csrf(client)
        response = client.post(
            "/login",
            data={"csrf_token": token, "password": "wrong password"})
    assert response.status_code == 429
    assert b"frig off" in response.data.lower()
    # Even the right password is refused while locked out.
    token = csrf(client)
    response = client.post(
        "/login", data={"csrf_token": token, "password": PASSWORD})
    assert response.status_code == 429


def test_csrf_required(authed):
    client = authed["client"]
    response = client.post("/api/validate", json={"text": "x.lan {}"})
    assert response.status_code == 400
    response = client.post("/logout", data={})
    assert response.status_code == 400


def test_dashboard_shows_sites_and_dns_status(authed):
    html = authed["client"].get("/").get_data(as_text=True)
    assert "app.home.lan" in html
    assert "localhost:8080" in html
    assert "missing" in html  # app.home.lan has no Pi-hole record yet
    assert "existing.home.lan" not in html.split("Sites")[0]


def test_editor_and_raw_list_all_options(authed):
    for path in ["/editor", "/raw"]:
        html = authed["client"].get(path).get_data(as_text=True)
        for name in ["reverse_proxy", "file_server", "acme_ca",
                     "forward_auth", "php_fastcgi", "header_regexp",
                     "on_demand_tls", "trusted_proxies"]:
            assert name in html, (path, name)


def test_raw_save_with_dns_add(authed):
    client = authed["client"]
    token = csrf(client, "/raw")
    text = authed["caddyfile"].read_text() + (
        "\nnew.home.lan {\n\treverse_proxy localhost:7000\n}\n")
    response = client.post(
        "/api/save/raw",
        json={"text": text, "dns_add": True, "dns_remove": False},
        headers={"X-CSRF-Token": token})
    data = response.get_json()
    assert response.status_code == 200, data
    assert data["ok"] and data["caddy"]["reloaded"]
    assert data["dns"]["ok"], data["dns"]
    assert "192.168.1.10 new.home.lan" in \
        authed["state"].pihole_records
    assert "new.home.lan" in authed["caddyfile"].read_text()
    assert authed["state"].loaded  # admin API /load was called


def test_raw_save_validation_failure_keeps_old(authed):
    client = authed["client"]
    token = csrf(client, "/raw")
    before = authed["caddyfile"].read_text()
    response = client.post(
        "/api/save/raw",
        json={"text": "BADCONFIG {\n}\n"},
        headers={"X-CSRF-Token": token})
    assert response.status_code == 400
    assert "BADCONFIG" in response.get_json()["error"]
    assert authed["caddyfile"].read_text() == before


def test_raw_save_reload_rejection_rolls_back(authed):
    client = authed["client"]
    token = csrf(client, "/raw")
    before = authed["caddyfile"].read_text()
    authed["state"].reject_load = True
    response = client.post(
        "/api/save/raw",
        json={"text": "x.home.lan {\n\trespond \"new\"\n}\n"},
        headers={"X-CSRF-Token": token})
    assert response.status_code == 400
    assert "rolled back" in response.get_json()["error"].lower()
    assert authed["caddyfile"].read_text() == before


def test_structured_save_preserves_comments(authed):
    client = authed["client"]
    html = client.get("/editor").get_data(as_text=True)
    import re
    model = json.loads(re.search(
        r'id="model-data"[^>]*>(.*?)</script>', html, re.S).group(1))
    site = next(c for c in model["children"]
                if c["kind"] == "site" and "app." in c["header"])
    proxy = next(c for c in site["children"]
                 if c["name"] == "reverse_proxy")
    proxy["args"] = ["localhost:9999"]
    token = csrf(client, "/editor")
    response = client.post(
        "/api/save/structured",
        json={"model": model, "dns_add": False, "dns_remove": []},
        headers={"X-CSRF-Token": token})
    assert response.status_code == 200, response.get_json()
    text = authed["caddyfile"].read_text()
    assert "localhost:9999" in text
    assert "# main app" in text
    assert "header_up X-Real-IP" in text


def test_pihole_down_does_not_block_caddy_save(authed):
    authed["state"].pihole_down = True
    client = authed["client"]
    token = csrf(client, "/raw")
    text = authed["caddyfile"].read_text() + (
        "\ndown.home.lan {\n\trespond \"ok\"\n}\n")
    response = client.post(
        "/api/save/raw",
        json={"text": text, "dns_add": True},
        headers={"X-CSRF-Token": token})
    data = response.get_json()
    assert response.status_code == 200
    assert data["ok"] and data["caddy"]["reloaded"]
    assert data["dns"]["ok"] is False
    assert "down.home.lan" in authed["caddyfile"].read_text()


def test_history_restore(authed):
    client = authed["client"]
    token = csrf(client, "/raw")
    original = authed["caddyfile"].read_text()
    client.post(
        "/api/save/raw",
        json={"text": "only.home.lan {\n\trespond \"ok\"\n}\n"},
        headers={"X-CSRF-Token": token})
    html = client.get("/history").get_data(as_text=True)
    assert "Restore" in html
    import re
    name = re.search(r"/history/(Caddyfile\.[^\"/]+)", html).group(1)
    view = client.get(f"/history/{name}")
    assert view.status_code == 200
    token = csrf(client, "/history")
    response = client.post(
        f"/history/{name}/restore", data={"csrf_token": token})
    assert response.status_code == 302
    assert authed["caddyfile"].read_text() == original


def test_settings_save_and_test_connection(authed):
    client = authed["client"]
    token = csrf(client, "/settings")
    response = client.post("/settings/pihole", data={
        "csrf_token": token,
        "pihole_url": authed["stub_url"],
        "pihole_password": "",
        "pihole_record_ip": "192.168.1.10",
    })
    assert response.status_code == 302
    html = client.get("/settings").get_data(as_text=True)
    assert "pihole-password" not in html  # never rendered back
    token = csrf(client, "/settings")
    response = client.post(
        "/api/pihole/test", json={},
        headers={"X-CSRF-Token": token})
    data = response.get_json()
    assert data["ok"] and data["version"] == "v6"


def test_pihole_page_and_manual_record(authed):
    client = authed["client"]
    html = client.get("/pihole").get_data(as_text=True)
    assert "existing.home.lan" in html
    token = csrf(client, "/pihole")
    response = client.post(
        "/api/pihole/records",
        json={"hostname": "manual.home.lan", "ip": "192.168.1.10"},
        headers={"X-CSRF-Token": token})
    assert response.get_json()["ok"]
    assert "192.168.1.10 manual.home.lan" in \
        authed["state"].pihole_records
    response = client.post(
        "/api/pihole/fix", json={"hostname": "app.home.lan"},
        headers={"X-CSRF-Token": token})
    assert response.get_json()["ok"]
    assert "192.168.1.10 app.home.lan" in \
        authed["state"].pihole_records


def test_backup_downloads(authed):
    client = authed["client"]
    token = csrf(client, "/backup")
    response = client.post(
        "/backup/caddy", data={"csrf_token": token})
    assert response.status_code == 200
    assert "caddy-config-" in \
        response.headers["Content-Disposition"]
    with tarfile.open(fileobj=io.BytesIO(response.data),
                      mode="r:gz") as tar:
        assert "Caddyfile" in tar.getnames()
        assert "manifest.json" in tar.getnames()
    response = client.post(
        "/backup/pihole", data={"csrf_token": token})
    assert response.status_code == 200
    assert response.data == authed["state"].teleporter
    assert ".zip" in response.headers["Content-Disposition"]
    audit = (authed["tmp"] / "audit.log").read_text()
    assert "backup-caddy-download" in audit
    assert "backup-pihole-download" in audit


def test_backup_pihole_down_is_error_not_archive(authed):
    authed["state"].pihole_down = True
    client = authed["client"]
    token = csrf(client, "/backup")
    response = client.post(
        "/backup/pihole", data={"csrf_token": token})
    assert response.status_code == 302  # back to backup page w/ error
    assert response.data != authed["state"].teleporter


def test_validate_endpoint(authed):
    client = authed["client"]
    token = csrf(client, "/raw")
    ok = client.post(
        "/api/validate",
        json={"text": "x.home.lan {\n\trespond \"ok\"\n}\n"},
        headers={"X-CSRF-Token": token})
    assert ok.get_json()["ok"]
    bad = client.post(
        "/api/validate", json={"text": "BADCONFIG\n"},
        headers={"X-CSRF-Token": token})
    assert bad.status_code == 400


def test_dns_summary_mixed_unchanged_changed_failed(authed):
    # app already correct, files points elsewhere (conflict),
    # new gets added: unchanged summarized, change + failure
    # listed once each, no duplicated hostname, no stutter.
    authed["state"].pihole_records = [
        "192.168.1.10 app.home.lan",
        "192.168.1.99 files.home.lan",
    ]
    client = authed["client"]
    token = csrf(client, "/raw")
    text = authed["caddyfile"].read_text() + (
        "\nnew.home.lan {\n\treverse_proxy localhost:7000\n}\n")
    response = client.post(
        "/api/save/raw",
        json={"text": text, "dns_add": True, "dns_remove": False},
        headers={"X-CSRF-Token": token})
    data = response.get_json()
    assert response.status_code == 200, data
    dns = data["dns"]
    assert dns["ok"] is False  # the conflict
    assert dns["message"].startswith("Pi-hole DNS update")
    assert "Pi-hole: Pi-hole" not in dns["message"]
    assert "1 host already correct in Pi-hole" in dns["lines"]
    assert "Added new.home.lan -> 192.168.1.10" in dns["lines"]
    failures = [line for line in dns["lines"]
                if "files.home.lan" in line]
    assert len(failures) == 1
    assert failures[0].count("files.home.lan") == 1
    assert "not overwriting" in failures[0]
    # Unchanged host is not listed individually.
    assert not any("app.home.lan" in line for line in dns["lines"])
