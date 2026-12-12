"""Component tests: saving homelab settings upserts the managed
panel site in the Caddyfile (+ Pi-hole record), via the safe save
pipeline."""
from conftest import csrf

MARKER = "Managed by Caddy Panel"


def _save(client, domain="home.arpa", hostname="caddy-panel"):
    token = csrf(client, "/settings")
    response = client.post("/settings/homelab", data={
        "csrf_token": token, "homelab_domain": domain,
        "panel_hostname": hostname})
    assert response.status_code == 302
    return client.get("/settings").get_data(as_text=True)


def _backups(panel):
    backup_dir = panel["tmp"] / "backups"
    return sorted(p.name for p in backup_dir.glob("*.bak")) \
        if backup_dir.exists() else []


def test_save_creates_panel_site_and_dns_record(authed):
    html = _save(authed["client"])
    text = authed["caddyfile"].read_text()
    assert MARKER in text
    assert "caddy-panel.home.arpa {" in text
    assert "reverse_proxy https://127.0.0.1:8443 {" in text
    assert "tls_insecure_skip_verify" in text
    # Existing sites preserved.
    assert "app.home.lan" in text
    assert "files.home.lan" in text
    # Went through the pipeline: backup made, Caddy reloaded.
    assert len(_backups(authed)) == 1
    assert authed["state"].loaded
    # Pi-hole record added, reported separately.
    assert "192.168.1.10 caddy-panel.home.arpa" in \
        authed["state"].pihole_records
    assert "Caddyfile created: managed panel site " \
        "caddy-panel.home.arpa" in html
    assert "Pi-hole:" in html
    # Status on the homelab card.
    assert "Panel site present" in html


def test_save_again_unchanged_no_backup_spam(authed):
    _save(authed["client"])
    before = authed["caddyfile"].read_text()
    backups = _backups(authed)
    html = _save(authed["client"])
    assert authed["caddyfile"].read_text() == before
    assert _backups(authed) == backups
    assert "Caddyfile unchanged" in html
    records = [r for r in authed["state"].pihole_records
               if "caddy-panel.home.arpa" in r]
    assert records == ["192.168.1.10 caddy-panel.home.arpa"]


def test_hostname_change_replaces_site_and_dns(authed):
    _save(authed["client"])
    html = _save(authed["client"], hostname="panel")
    text = authed["caddyfile"].read_text()
    assert "panel.home.arpa {" in text
    assert "caddy-panel.home.arpa" not in text
    assert text.count(MARKER) == 1
    assert "192.168.1.10 panel.home.arpa" in \
        authed["state"].pihole_records
    assert not any("caddy-panel.home.arpa" in r
                   for r in authed["state"].pihole_records)
    assert "Caddyfile updated: managed panel site " \
        "panel.home.arpa" in html


def test_domain_change_replaces_site_and_dns(authed):
    _save(authed["client"])
    _save(authed["client"], domain="lan")
    text = authed["caddyfile"].read_text()
    assert "caddy-panel.lan {" in text
    assert "caddy-panel.home.arpa" not in text
    assert "192.168.1.10 caddy-panel.lan" in \
        authed["state"].pihole_records
    assert not any("caddy-panel.home.arpa" in r
                   for r in authed["state"].pihole_records)


def test_unmanaged_site_conflict_not_modified(authed):
    original = authed["caddyfile"].read_text() + (
        "\ncaddy-panel.home.arpa {\n"
        "\treverse_proxy localhost:9000\n}\n")
    authed["caddyfile"].write_text(original)
    html = _save(authed["client"])
    assert authed["caddyfile"].read_text() == original
    assert "Caddyfile not updated" in html
    assert "without the managed marker" in html
    assert "Panel site conflict" in html
    assert not any("caddy-panel.home.arpa" in r
                   for r in authed["state"].pihole_records)


def test_clearing_domain_leaves_site_and_tells_user(authed):
    _save(authed["client"])
    before = authed["caddyfile"].read_text()
    html = _save(authed["client"], domain="")
    assert authed["caddyfile"].read_text() == before
    assert "left in the Caddyfile" in html
    assert "Panel site left in place" in html


def test_validation_failure_reports_and_changes_nothing(authed):
    original = authed["caddyfile"].read_text() + (
        "\nbroken.home.arpa {\n\tBADCONFIG\n}\n")
    authed["caddyfile"].write_text(original)
    html = _save(authed["client"])
    assert authed["caddyfile"].read_text() == original
    assert "Caddyfile update failed" in html
    assert "BADCONFIG" in html
    assert not any("caddy-panel.home.arpa" in r
                   for r in authed["state"].pihole_records)


def test_reload_rejection_rolls_back(authed):
    original = authed["caddyfile"].read_text()
    authed["state"].reject_load = True
    html = _save(authed["client"])
    assert authed["caddyfile"].read_text() == original
    assert "Caddyfile update failed" in html
    assert "rolled back" in html.lower()
    assert not any("caddy-panel.home.arpa" in r
                   for r in authed["state"].pihole_records)


def test_pihole_down_does_not_block_caddy(authed):
    authed["state"].pihole_down = True
    html = _save(authed["client"])
    text = authed["caddyfile"].read_text()
    assert "caddy-panel.home.arpa {" in text
    assert "Caddyfile created" in html
    assert "Pi-hole:" in html
    assert "not affected" in html


def test_status_missing_before_first_save(authed):
    # Domain set via a save that conflicted would show conflict;
    # here simulate env-configured domain by saving with a broken
    # Caddyfile, then fixing it: card must say missing.
    original = authed["caddyfile"].read_text()
    authed["caddyfile"].write_text(original + "\nbroken {\n\tBADCONFIG\n}\n")
    _save(authed["client"])
    authed["caddyfile"].write_text(original)
    html = authed["client"].get("/settings").get_data(as_text=True)
    assert "Panel site missing" in html
    assert "Saving homelab settings adds" in html
