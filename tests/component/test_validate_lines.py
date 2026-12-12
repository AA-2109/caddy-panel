"""Component tests: validate/save endpoints return structured error
locations and the raw editor renders gutter/highlight hooks."""
from conftest import csrf


def _post(client, path, payload):
    return client.post(path, json=payload,
                       headers={"X-CSRF-Token": csrf(client, "/raw")})


def test_validate_returns_error_line(authed):
    response = _post(authed["client"], "/api/validate",
                     {"text": "plex.home.arpa\n}\n"})
    assert response.status_code == 400
    data = response.get_json()
    assert data["ok"] is False
    assert "line 2" in data["error"]
    assert data["errors"] == [{
        "line": 2, "column": 1,
        "message": "unmatched closing brace '}'"}]


def test_validate_unclosed_block_line(authed):
    response = _post(authed["client"], "/api/validate",
                     {"text": "a.lan {\n\trespond \"ok\"\n"})
    data = response.get_json()
    assert data["errors"][0]["line"] == 1
    assert "unclosed block" in data["errors"][0]["message"]


def test_save_raw_returns_error_line_and_keeps_file(authed):
    before = authed["caddyfile"].read_text()
    response = _post(authed["client"], "/api/save/raw",
                     {"text": "a.lan {\n}\n}\n"})
    assert response.status_code == 400
    data = response.get_json()
    assert data["errors"][0]["line"] == 3
    assert authed["caddyfile"].read_text() == before


def test_raw_editor_renders_gutter_and_highlight_hooks(authed):
    html = authed["client"].get("/raw").get_data(as_text=True)
    assert 'id="code-editor"' in html
    assert 'id="code-gutter"' in html
    assert 'id="code-backdrop"' in html
    assert 'id="raw-text"' in html
    raw_js = authed["client"].get(
        "/static/raw.js").get_data(as_text=True)
    assert "errorLines" in raw_js
    assert "jumpToLine" in raw_js
    assert "showErrorList" in raw_js
    app_js = authed["client"].get(
        "/static/app.js").get_data(as_text=True)
    assert "function showErrorList" in app_js
    assert '"Line " + entry.line' in app_js


def test_structured_editor_maps_errors_to_blocks(authed):
    editor_js = authed["client"].get(
        "/static/editor.js").get_data(as_text=True)
    assert "card.dataset.line" in editor_js
    assert "nodeForLine" in editor_js
    assert "node-error" in editor_js
    # Model nodes carry source lines for the mapping.
    html = authed["client"].get("/editor").get_data(as_text=True)
    assert '"line":' in html


DETACHED = ("{\n\tlocal_certs\n}\n\n"
            "# Pi-hole Web Admin (Running locally on port 8080)\n"
            "dns.home.arpa {\n"
            "\treverse_proxy 127.0.0.1 :8080\n}\n")


def test_validate_detached_port_warns_but_valid(authed):
    response = _post(authed["client"], "/api/validate",
                     {"text": DETACHED})
    assert response.status_code == 200
    data = response.get_json()
    assert data["ok"] is True
    assert "valid with 1 warning" in data["message"]
    assert len(data["warnings"]) == 1
    warning = data["warnings"][0]
    assert warning["line"] == 7
    assert "port :8080 looks detached from 127.0.0.1" in \
        warning["message"]
    assert warning["fix"]["joined"] == "127.0.0.1:8080"


def test_validate_invalid_ipv4_warns_but_valid(authed):
    response = _post(
        authed["client"], "/api/validate",
        {"text": "a.lan {\n\treverse_proxy 127.0.0.257:8080\n}\n"})
    data = response.get_json()
    assert data["ok"] is True
    assert "valid with 1 warning" in data["message"]
    assert "127.0.0.257 is not a valid IPv4 address" in \
        data["warnings"][0]["message"]
    assert data["warnings"][0]["line"] == 2


def test_save_with_warnings_succeeds_and_reports(authed):
    response = _post(authed["client"], "/api/save/raw",
                     {"text": DETACHED})
    assert response.status_code == 200
    data = response.get_json()
    assert data["ok"] is True
    assert len(data["warnings"]) == 1
    assert "detached" in data["warnings"][0]["message"]
    # Saved as written -- warnings never silently rewrite or block.
    assert "127.0.0.1 :8080" in authed["caddyfile"].read_text()


def test_validate_error_still_carries_warnings(authed):
    response = _post(
        authed["client"], "/api/validate",
        {"text": "a.lan {\n\treverse_proxy 127.0.0.1 :8080\n"
                 "\tBADCONFIG\n}\n"})
    assert response.status_code == 400
    data = response.get_json()
    assert data["errors"] or data["error"]
    assert any("detached" in w["message"]
               for w in data["warnings"])


def test_warning_ui_hooks(authed):
    raw_js = authed["client"].get(
        "/static/raw.js").get_data(as_text=True)
    assert "warningLines" in raw_js
    assert "showWarnings" in raw_js
    assert "applyFix" in raw_js
    editor_js = authed["client"].get(
        "/static/editor.js").get_data(as_text=True)
    assert "showEditorWarnings" in editor_js
    assert "node-warning" in editor_js
    app_js = authed["client"].get(
        "/static/app.js").get_data(as_text=True)
    assert "function showWarningList" in app_js
    css = authed["client"].get(
        "/static/styles.css").get_data(as_text=True)
    assert "span.warning-line" in css
    assert ".node.node-warning" in css


def test_validate_double_close_brace_line_4(authed):
    # His config: global block closed with `}}` on line 4.
    response = _post(authed["client"], "/api/validate", {
        "text": "{\n\tlocal_certs\n\t# comment\n}}\n"})
    assert response.status_code == 400
    data = response.get_json()
    assert data["errors"] == [{
        "line": 4, "column": 2,
        "message": "unmatched closing brace '}'"}]
