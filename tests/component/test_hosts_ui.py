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
    assert "Add creates" in html and "192.168.1.10" in html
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
    # Detail sub-line is just the target IP; the column header and
    # pill already say it's the Pi-hole record.
    assert "Pi-hole record →" not in html
    assert "192.168.1.10" in html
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


def test_row_actions_are_consistent_buttons(authed):
    # Open/Copy/Edit site/Add-Fix all render as bordered buttons,
    # never plain ghost text links.
    for path in ("/", "/pihole"):
        html = authed["client"].get(path).get_data(as_text=True)
        assert "btn small ghost" not in html, path
        assert "small ghost" not in html, path
        assert "btn small secondary" in html, path


def test_four_action_buttons_stay_on_one_aligned_line(authed):
    # Rows with Add/Fix have 4 buttons; they must not wrap Copy onto
    # a second line or shift Open/Edit/Copy out of alignment.
    css = authed["client"].get(
        "/static/styles.css").get_data(as_text=True)
    assert ".row-actions{display:flex" in css
    assert "flex-wrap:nowrap;justify-content:flex-end" in css
    assert ".row-actions>*{flex:none}" in css
    assert ".host-table{min-width:960px" in css
    assert ".host-table th:nth-child(4){width:37%}" in css
    assert "white-space:nowrap" in css
    # Same button order on both pages so the right-aligned group
    # lines up: Add/Fix, Open, Edit site, Copy.
    for path in ("/", "/pihole"):
        html = authed["client"].get(path).get_data(as_text=True)
        row = html.split('class="row-actions"')[1]
        assert row.index("Add DNS record") < row.index("Open ↗") < \
            row.index("Edit site") < row.index("Copy"), path


def test_history_buttons_view_and_yellow_restore(authed):
    # Seed a backup so history rows render.
    backup_dir = authed["tmp"] / "backups"
    backup_dir.mkdir(exist_ok=True)
    (backup_dir / "Caddyfile.20261212T100000.000000Z.bak").write_text(
        "x.lan {\n}\n")
    html = authed["client"].get("/history").get_data(as_text=True)
    assert 'class="btn secondary small"' in html
    assert "View diff" in html
    assert 'class="warning small"' in html
    assert "Restore" in html


def test_record_type_badges_have_tooltips(authed):
    authed["state"].pihole_records = [
        "192.168.1.10 app.home.lan",
        "2001:db8::1 v6.home.lan",
    ]
    authed["state"].pihole_cnames = ["alias.home.lan,app.home.lan"]
    html = authed["client"].get("/pihole").get_data(as_text=True)
    assert 'data-tip="A record — maps the hostname to an IPv4 address"' in html
    assert 'data-tip="AAAA record — maps the hostname to an IPv6 address"' in html
    assert "CNAME record — alias" in html
    assert 'data-tip="This record matches a site in your Caddyfile"' in html
    assert 'tabindex="0"' in html


def test_editor_no_silent_noop_buttons(authed):
    editor_js = authed["client"].get(
        "/static/editor.js").get_data(as_text=True)
    # Add block creates the empty block immediately and focuses the
    # subdirective dropdown; empty block is visibly rendered.
    assert "Empty block" in editor_js
    assert ".add-select" in editor_js and "select.focus()" in editor_js
    # Remove block confirms when subdirectives would be lost.
    assert "subdirective(s)? The directive line is kept" in editor_js
    assert '"Remove block { }"' in editor_js
    # Move arrows disabled at boundaries, not dead clicks.
    assert "Already first" in editor_js
    assert "Already last" in editor_js
    assert "up.disabled" in editor_js and "down.disabled" in editor_js
    # Optional fields have red clear buttons; descriptions tooltip.
    assert "field-clear" in editor_js
    assert "desc.dataset.tip" in editor_js
    css = authed["client"].get(
        "/static/styles.css").get_data(as_text=True)
    assert "appearance:none" in css  # select chevron inside field
    assert "button.warning" in css


def test_dashboard_version_short_with_full_title(authed):
    # Fake caddy reports "v2.10.2 fake": dashboard shows the short
    # version, full build string only in the tooltip.
    html = authed["client"].get("/").get_data(as_text=True)
    assert '<span title="v2.10.2 fake">v2.10.2</span>' in html


def test_responsive_tables_stack_instead_of_scrolling(authed):
    css = authed["client"].get(
        "/static/styles.css").get_data(as_text=True)
    # No table forces a minimum width wider than a phone; list
    # tables stack into labelled rows on narrow screens.
    assert "table{width:100%;border-collapse" in css
    assert "@media (max-width:1024px)" in css
    assert "attr(data-label)" in css
    assert ".host-table{min-width:800px}" not in css
    # Nav wraps instead of scrolling sideways.
    assert "nav{order:3;width:100%;flex-wrap:wrap}" in css
    html = authed["client"].get("/").get_data(as_text=True)
    assert 'data-label="Proxies to"' in html
    assert 'data-label="Pi-hole DNS"' in html
