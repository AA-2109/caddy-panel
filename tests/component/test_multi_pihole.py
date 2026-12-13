"""Several Pi-holes configured at once (redundant DNS pair)."""
import sqlite3

from conftest import csrf


def _save(client, token, text, dns_add=True, dns_remove=False):
    response = client.post(
        "/api/save/raw",
        json={"text": text, "dns_add": dns_add,
              "dns_remove": dns_remove},
        headers={"X-CSRF-Token": token})
    return response.get_json()


def test_dashboard_shows_both_piholes_and_per_pihole_badges(
        authed_two_piholes):
    panel = authed_two_piholes
    # app.home.lan present only in the primary.
    panel["state"].pihole_records.append("192.168.1.10 app.home.lan")
    html = panel["client"].get("/").get_data(as_text=True)
    assert "primary" in html and "secondary" in html
    assert "primary: present" in html
    assert "secondary: missing" in html
    # Aggregate still offers the fix (missing in one = missing).
    assert "Add DNS record" in html


def test_save_adds_records_to_all_piholes(authed_two_piholes):
    panel = authed_two_piholes
    client = panel["client"]
    token = csrf(client, "/editor")
    text = panel["caddyfile"].read_text()
    data = _save(client, token, text)
    assert data["ok"], data
    assert data["dns"]["ok"], data["dns"]
    for state in (panel["state"], panel["state2"]):
        assert "192.168.1.10 app.home.lan" in state.pihole_records
        assert "192.168.1.10 files.home.lan" in state.pihole_records


def test_save_remove_removes_from_all_piholes(authed_two_piholes):
    panel = authed_two_piholes
    for state in (panel["state"], panel["state2"]):
        state.pihole_records.append("192.168.1.10 app.home.lan")
    client = panel["client"]
    token = csrf(client, "/editor")
    text = "files.home.lan {\n\troot * /srv/files\n\tfile_server\n}\n"
    data = _save(client, token, text, dns_add=False,
                 dns_remove=True)
    assert data["ok"], data
    for state in (panel["state"], panel["state2"]):
        assert "192.168.1.10 app.home.lan" not in \
            state.pihole_records
        # Unrelated records are left alone everywhere.
        assert "192.168.1.10 existing.home.lan" in \
            state.pihole_records


def test_one_pihole_down_does_not_block_the_other(
        authed_two_piholes):
    panel = authed_two_piholes
    panel["state2"].pihole_down = True
    client = panel["client"]
    token = csrf(client, "/editor")
    data = _save(client, token, panel["caddyfile"].read_text())
    assert data["ok"], data            # Caddy save unaffected
    assert not data["dns"]["ok"]       # but DNS reports problems
    assert any("[secondary]" in line
               for line in data["dns"]["lines"]), data["dns"]
    # The healthy Pi-hole still got its records.
    assert "192.168.1.10 app.home.lan" in \
        panel["state"].pihole_records


def test_fix_endpoint_fixes_all_piholes(authed_two_piholes):
    panel = authed_two_piholes
    panel["state"].pihole_records.append("192.168.1.10 app.home.lan")
    panel["state2"].pihole_records.append("192.168.1.99 app.home.lan")
    client = panel["client"]
    token = csrf(client, "/")
    response = client.post(
        "/api/pihole/fix", json={"hostname": "app.home.lan"},
        headers={"X-CSRF-Token": token})
    data = response.get_json()
    assert data["ok"], data
    assert len(data["results"]) == 2
    assert "192.168.1.99 app.home.lan" not in \
        panel["state2"].pihole_records
    assert "192.168.1.10 app.home.lan" in \
        panel["state2"].pihole_records


def test_manual_add_all_delete_one(authed_two_piholes):
    panel = authed_two_piholes
    client = panel["client"]
    token = csrf(client, "/pihole")
    response = client.post(
        "/api/pihole/records",
        json={"hostname": "nas.home.lan", "ip": "192.168.1.20"},
        headers={"X-CSRF-Token": token})
    assert response.get_json()["ok"]
    for state in (panel["state"], panel["state2"]):
        assert "192.168.1.20 nas.home.lan" in state.pihole_records
    # Delete targets only the secondary (index 1).
    response = client.post(
        "/api/pihole/records/delete",
        json={"hostname": "nas.home.lan", "ip": "192.168.1.20",
              "pihole_index": 1},
        headers={"X-CSRF-Token": token})
    assert response.get_json()["ok"]
    assert "192.168.1.20 nas.home.lan" in \
        panel["state"].pihole_records
    assert "192.168.1.20 nas.home.lan" not in \
        panel["state2"].pihole_records


def test_test_endpoint_reports_each_pihole(authed_two_piholes):
    panel = authed_two_piholes
    client = panel["client"]
    token = csrf(client, "/pihole")
    data = client.post(
        "/api/pihole/test", json={},
        headers={"X-CSRF-Token": token}).get_json()
    assert data["ok"], data
    assert [r["name"] for r in data["results"]] == [
        "primary", "secondary"]
    panel["state2"].pihole_down = True
    response = client.post(
        "/api/pihole/test", json={},
        headers={"X-CSRF-Token": token})
    data = response.get_json()
    assert not data["ok"]
    assert "[secondary]" in data["message"]


def test_pihole_page_has_section_per_pihole(authed_two_piholes):
    panel = authed_two_piholes
    panel["state2"].pihole_records.append(
        "192.168.1.30 only-secondary.home.lan")
    html = panel["client"].get("/pihole").get_data(as_text=True)
    assert "Local DNS records — primary" in html
    assert "Local DNS records — secondary" in html
    assert "only-secondary" in html
    assert 'data-pihole-index="1"' in html


def test_settings_save_multiple_rows(authed_two_piholes):
    panel = authed_two_piholes
    client = panel["client"]
    token = csrf(client, "/settings")
    response = client.post("/settings/pihole", data={
        "csrf_token": token,
        "pihole_name": ["primary", "secondary"],
        "pihole_url": [panel["stub_url"], panel["stub2_url"]],
        "pihole_password": ["", ""],
        "pihole_record_ip": "192.168.1.10",
    })
    assert response.status_code == 302
    html = client.get("/settings").get_data(as_text=True)
    assert panel["stub_url"] in html
    assert panel["stub2_url"] in html
    assert "Pi-hole 2" in html
    # Passwords never rendered back.
    assert "pihole-password" not in html


def test_settings_blank_password_keeps_stored(authed_two_piholes):
    panel = authed_two_piholes
    client = panel["client"]
    token = csrf(client, "/settings")
    # Store a wrong password for the secondary; the stub rejects
    # "wrong" at /api/auth, so a later blank-password save keeping
    # it is observable through the test endpoint.
    client.post("/settings/pihole", data={
        "csrf_token": token,
        "pihole_name": ["primary", "secondary"],
        "pihole_url": [panel["stub_url"], panel["stub2_url"]],
        "pihole_password": ["", "wrong"],
        "pihole_record_ip": "192.168.1.10",
    })
    token = csrf(client, "/settings")
    client.post("/settings/pihole", data={
        "csrf_token": token,
        "pihole_name": ["primary", "secondary"],
        "pihole_url": [panel["stub_url"], panel["stub2_url"]],
        "pihole_password": ["", ""],
        "pihole_record_ip": "192.168.1.10",
    })
    token = csrf(client, "/settings")
    data = client.post(
        "/api/pihole/test",
        json={"pihole_url": panel["stub2_url"],
              "pihole_password": ""},
        headers={"X-CSRF-Token": token}).get_json()
    assert not data["ok"], data  # stored "wrong" was kept
    # Clearing row 1's password makes it work again.
    client.post("/settings/pihole", data={
        "csrf_token": token,
        "pihole_name": ["primary", "secondary"],
        "pihole_url": [panel["stub_url"], panel["stub2_url"]],
        "pihole_password": ["", ""],
        "clear_password": ["1"],
        "pihole_record_ip": "192.168.1.10",
    })
    token = csrf(client, "/settings")
    data = client.post(
        "/api/pihole/test",
        json={"pihole_url": panel["stub2_url"],
              "pihole_password": ""},
        headers={"X-CSRF-Token": token}).get_json()
    assert data["ok"], data


def test_settings_remove_all_means_not_configured(authed):
    client = authed["client"]
    token = csrf(client, "/settings")
    client.post("/settings/pihole", data={
        "csrf_token": token,
        "pihole_name": [""],
        "pihole_url": [""],
        "pihole_password": [""],
        "pihole_record_ip": "",
    })
    html = client.get("/").get_data(as_text=True)
    assert "Not configured" in html
    # The env-configured Pi-hole stays off: saved empty list wins.
    html = client.get("/pihole").get_data(as_text=True)
    assert "not configured yet" in html


def test_legacy_single_pihole_settings_migrate(authed):
    panel = authed
    db = sqlite3.connect(panel["tmp"] / "state.sqlite3")
    db.execute(
        "INSERT OR REPLACE INTO app_settings VALUES (?, ?)",
        ("pihole_url", "http://192.168.1.99"))
    db.execute(
        "INSERT OR REPLACE INTO app_settings VALUES (?, ?)",
        ("pihole_password", "legacy-secret"))
    db.commit()
    db.close()
    client = panel["client"]
    html = client.get("/settings").get_data(as_text=True)
    assert "http://192.168.1.99" in html
    assert "legacy-secret" not in html
    # Saving writes the list form and deletes the legacy keys.
    token = csrf(client, "/settings")
    client.post("/settings/pihole", data={
        "csrf_token": token,
        "pihole_name": [""],
        "pihole_url": ["http://192.168.1.99"],
        "pihole_password": [""],
        "pihole_record_ip": "192.168.1.10",
    })
    db = sqlite3.connect(panel["tmp"] / "state.sqlite3")
    rows = dict(db.execute(
        "SELECT key, value FROM app_settings "
        "WHERE key LIKE 'pihole%'").fetchall())
    db.close()
    assert "pihole_url" not in rows
    assert "pihole_password" not in rows
    assert "192.168.1.99" in rows["piholes"]
    # Blank password kept the legacy secret through migration.
    assert "legacy-secret" in rows["piholes"]


def test_teleporter_download_per_pihole(authed_two_piholes):
    panel = authed_two_piholes
    client = panel["client"]
    token = csrf(client, "/backup")
    for index, name in ((0, "primary"), (1, "secondary")):
        response = client.post(
            "/backup/pihole",
            data={"csrf_token": token, "pihole_index": str(index)})
        assert response.status_code == 200
        disposition = response.headers["Content-Disposition"]
        assert "pihole-teleporter-%s-" % name in disposition


def test_settings_test_result_lives_inside_each_pihole_row(
        authed_two_piholes):
    # Regression: the per-row "Test connection" result used to
    # render in a section-level banner under "Save Pi-hole
    # settings" — under the whole panel, not under the Pi-hole
    # that was tested. Each row now carries its own result div
    # inside its fieldset, after the Test/Remove buttons.
    import re
    panel = authed_two_piholes
    client = panel["client"]
    html = client.get("/settings").get_data(as_text=True)
    rows = re.findall(
        r'<fieldset class="pihole-row">(.*?)</fieldset>',
        html, re.S)
    assert len(rows) == 2
    for row in rows:
        assert row.count("pihole-test-result") == 1
        # Result sits under this row's buttons, inside the card.
        assert row.index("pihole-test-btn") \
            < row.index("pihole-test-result")
        assert row.index("pihole-remove-btn") \
            < row.index("pihole-test-result")
    # No section-level result banner left on Settings.
    assert 'id="result"' not in html
    # The row test handler writes into its own row's result,
    # never the global result element.
    js = client.get("/static/app.js").get_data(as_text=True)
    handler = js[js.index('row.querySelector(".pihole-test-btn")'):]
    handler = handler[:handler.index('row.querySelector(".pihole-remove-btn")')]
    assert 'row.querySelector(".pihole-test-result")' in handler
    assert "resultElement()" not in handler
    # Cloned/cleared rows start with an empty result.
    assert "clearRowResult(clone)" in js
    assert "clearRowResult(row)" in js
    # showResult must not wipe the marker class on first use.
    assert "const keep = Array.from(el.classList)" in js
