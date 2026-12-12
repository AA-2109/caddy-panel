"""Component tests: change password flow + history page labels."""
from conftest import PASSWORD, SECRET, csrf

NEW_PASSWORD = "brand-new-password-1"


def _change(client, current, new, confirm=None):
    token = csrf(client, "/settings")
    return client.post("/settings/password", data={
        "csrf_token": token, "current_password": current,
        "new_password": new,
        "confirm_password": new if confirm is None else confirm})


def _logout(client):
    token = csrf(client, "/settings")
    return client.post("/logout", data={"csrf_token": token})


def _try_login(client, password):
    token = csrf(client, "/login")
    return client.post("/login", data={
        "csrf_token": token, "password": password})


def test_change_password_flow(authed):
    client = authed["client"]
    # Wrong current, weak new, mismatched confirm, same-as-current.
    for current, new, confirm, needle in [
            ("wrong-password-1", NEW_PASSWORD, None, "incorrect"),
            (PASSWORD, "short", None, "12"),
            (PASSWORD, NEW_PASSWORD, "different-password", "match"),
            (PASSWORD, PASSWORD, None, "differ")]:
        _change(client, current, new, confirm)
        html = client.get("/settings").get_data(as_text=True)
        assert needle in html, needle
    # Env password still works (no change happened yet).
    _logout(client)
    assert _try_login(client, PASSWORD).status_code == 302

    _change(client, PASSWORD, NEW_PASSWORD)
    html = client.get("/settings").get_data(as_text=True)
    assert "Password changed" in html
    assert "INITIAL_ADMIN_PASSWORD" in html
    # Old env password no longer logs in; new one does.
    _logout(client)
    assert _try_login(client, PASSWORD).status_code == 401
    assert _try_login(client, NEW_PASSWORD).status_code == 302


def test_change_password_invalidates_other_sessions(authed):
    app = authed["app"]
    other = app.test_client()
    token = csrf(other, "/login")
    assert other.post("/login", data={
        "csrf_token": token, "password": PASSWORD}).status_code == 302
    assert other.get("/").status_code == 200
    _change(authed["client"], PASSWORD, NEW_PASSWORD)
    # Current session survives, the other is signed out.
    assert authed["client"].get("/").status_code == 200
    response = other.get("/")
    assert response.status_code == 302
    assert "/login" in response.headers["Location"]


def test_reset_admin_password_flag(authed, tmp_path):
    client = authed["client"]
    _change(client, PASSWORD, NEW_PASSWORD)
    _logout(client)
    assert _try_login(client, PASSWORD).status_code == 401
    # Simulate restart with RESET_ADMIN_PASSWORD=1 against same DB.
    from app import create_app
    app2 = create_app({
        "admin_password": PASSWORD,
        "secret_key": SECRET,
        "host_ip": "192.168.1.10",
        "caddyfile_path": str(authed["caddyfile"]),
        "caddy_admin_url": authed["stub_url"],
        "backup_dir": str(tmp_path / "backups2"),
        "state_db": str(tmp_path / "state.sqlite3"),
        "tls_cert": str(tmp_path / "cert.pem"),
        "tls_key": str(tmp_path / "key.pem"),
        "audit_log": str(tmp_path / "audit.log"),
        "reset_admin_password": True,
    })
    client2 = app2.test_client()
    token = csrf(client2, "/login")
    assert client2.post("/login", data={
        "csrf_token": token, "password": PASSWORD}).status_code == 302


def test_history_page_human_labels(authed):
    client = authed["client"]
    # Make a save so a backup exists.
    token = csrf(client, "/raw")
    text = authed["caddyfile"].read_text() + \
        "\nextra.home.lan {\n\trespond \"ok\"\n}\n"
    response = client.post(
        "/api/save/raw", json={"text": text, "dns_add": False},
        headers={"X-CSRF-Token": token})
    assert response.status_code == 200, response.get_json()
    html = client.get("/history").get_data(as_text=True)
    assert "just now" in html
    assert "vs current" in html
    assert "View diff" in html
    # Raw filename is secondary (muted small), date is primary.
    assert 'class="muted small mono"' in html
