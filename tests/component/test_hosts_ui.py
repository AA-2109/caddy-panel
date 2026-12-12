"""Component tests: host/site list tables on dashboard + Pi-hole page.

The sample Caddyfile has app.home.lan (reverse_proxy localhost:8080)
and files.home.lan (file_server); the stub Pi-hole starts with only
existing.home.lan, so both Caddy hosts are DNS-missing until a test
adds records.
"""
from conftest import csrf


def test_pihole_hosts_are_list_rows_with_upstream_and_actions(authed):
    html = authed["client"].get("/pihole").get_data(as_text=True)
    assert "Caddy hosts" in html
    assert html.count('<tr class="status-missing">') == 2
    # Aligned columns with headers; status pill in its own column.
    assert "<th>Hostname</th><th>Proxies to</th><th>Pi-hole DNS</th>" in html
    # Prominent short name, muted suffix (no homelab domain set:
    # split at the first dot).
    assert "<strong>app</strong>" in html
    assert ".home.lan" in html
    # Upstream + what Add will create + actions, status in its column.
    assert "Proxies to" in html
    assert "localhost:8080" in html
    assert "DNS missing" in html
    assert "app.home.lan → 192.168.1.10" in html
    assert 'class="small dns-fix" data-hostname="app.home.lan"' in html
    assert "Add DNS record" in html
    assert 'href="https://app.home.lan"' in html
    assert 'data-copy="app.home.lan"' in html
    assert "2 hosts" in html and "2 missing" in html
    # files.home.lan has no upstream: directives shown instead.
    assert "file_server" in html


def test_pihole_host_present_and_elsewhere_states(authed):
    authed["state"].pihole_records = [
        "192.168.1.10 app.home.lan",
        "192.168.1.99 files.home.lan",
    ]
    html = authed["client"].get("/pihole").get_data(as_text=True)
    assert '<tr class="status-present">' in html
    assert "DNS present" in html
    assert "Pi-hole record" in html and "192.168.1.10" in html
    assert '<tr class="status-elsewhere">' in html
    assert "points elsewhere" in html
    assert "192.168.1.99" in html  # current (wrong) target
    assert "expected" in html
    assert 'data-hostname="files.home.lan"' in html
    assert "Fix DNS record" in html
    assert "1 in Pi-hole" in html
    assert "1 pointing elsewhere" in html


def test_pihole_records_are_list_rows_with_delete_contract(authed):
    authed["state"].pihole_records.append("192.168.1.10 app.home.lan")
    html = authed["client"].get("/pihole").get_data(as_text=True)
    assert "Local DNS records" in html
    assert "<th>Hostname</th><th>IP / target</th><th>Type</th>" in html
    assert html.count('class="host-cell"') == 4  # 2 hosts + 2 records
    assert "Caddy host" in html  # app.home.lan badge, not existing.*
    # Delete button contract the JS relies on; styled red (danger),
    # not muted ghost — user preference.
    assert 'class="small danger dns-delete"' in html
    assert 'data-hostname="existing.home.lan"' in html
    assert 'data-ip="192.168.1.10"' in html
    assert 'data-kind="A"' in html


def test_dashboard_sites_are_list_rows(authed):
    html = authed["client"].get("/").get_data(as_text=True)
    assert html.count('<tr class="status-missing">') == 2
    # Aligned columns with headers; status pill in its own column.
    assert "<th>Hostname</th><th>Proxies to</th><th>Pi-hole DNS</th>" in html
    assert "<strong>app</strong>" in html
    assert "Proxies to" in html and "localhost:8080" in html
    # reverse_proxy chip is redundant next to "Proxies to"; other
    # directives still chip.
    assert 'class="chip">reverse_proxy<' not in html
    assert 'class="chip">file_server<' in html
    assert "DNS missing" in html
    assert 'class="small dns-fix" data-hostname="app.home.lan"' in html
    assert 'href="https://files.home.lan"' in html
    assert 'data-copy="files.home.lan"' in html
    assert "Edit site" in html
    # Sites is a list/table (user: "keep the list, cards are bad"),
    # not a card grid.
    sites = html.split("<h2>Sites</h2>")[1].split("Global options")[0]
    assert 'class="host-table"' in sites
    assert "host-card" not in sites and "host-grid" not in sites


def test_homelab_suffix_split_in_host_lists(authed):
    client = authed["client"]
    token = csrf(client, "/settings")
    client.post("/settings/homelab", data={
        "csrf_token": token, "homelab_domain": "home.lan",
        "panel_hostname": "caddy-panel"})
    for path in ("/", "/pihole"):
        html = client.get(path).get_data(as_text=True)
        assert "<strong>app</strong>" in html, path
        assert '<span class="host-suffix">.home.lan</span>' in html, path
        # Full hostname still copyable / actionable.
        assert 'data-copy="app.home.lan"' in html, path


def test_status_pill_in_own_column_and_delete_is_red(authed):
    """User preferences: DNS status pill in its own aligned table
    column ("put present into separate column"), delete actions
    visibly red, never muted ghost."""
    import re
    for path in ("/", "/pihole"):
        html = authed["client"].get(path).get_data(as_text=True)
        # Every host row: hostname cell, upstream cell, DNS cell with
        # the pill, actions cell — in that column order.
        rows = re.findall(r'<tr class="status-[^"]*">(.*?)</tr>',
                          html, re.S)
        assert rows, path
        for row in rows:
            assert row.index('class="host-cell"') < \
                row.index('class="mono-cell"') < \
                row.index('class="dns-cell"') < \
                row.index('class="actions-cell"'), row
            dns = row.split('class="dns-cell"')[1]
            assert 'class="badge' in dns, row
        assert "ghost dns-delete" not in html, path
        assert "host-card" not in html, path
    css = authed["client"].get(
        "/static/styles.css").get_data(as_text=True)
    assert "button.danger" in css and ".icon-btn.danger" in css
    assert ".host-table" in css and "table-layout:fixed" in css
    editor_js = authed["client"].get(
        "/static/editor.js").get_data(as_text=True)
    assert '" danger"' in editor_js  # delete icon gets red class
    assert "danger-hover" not in editor_js
    assert '"danger small"' in editor_js  # Remove block is red
