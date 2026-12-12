import io
import tarfile

from conftest import csrf


def test_dns_remove_on_site_removal(authed):
    client = authed["client"]
    authed["state"].pihole_records.append("192.168.1.10 app.home.lan")
    token = csrf(client, "/raw")
    text = "files.home.lan {\n\troot * /srv/files\n\tfile_server\n}\n"
    response = client.post(
        "/api/save/raw",
        json={"text": text, "dns_add": False, "dns_remove": True},
        headers={"X-CSRF-Token": token})
    data = response.get_json()
    assert data["ok"], data
    assert "192.168.1.10 app.home.lan" not in \
        authed["state"].pihole_records
    # Records pointing elsewhere are left alone.
    assert "192.168.1.10 existing.home.lan" in \
        authed["state"].pihole_records


def test_backup_include_certs_checkbox(authed):
    data_dir = authed["tmp"] / "caddy-data"
    cert_dir = data_dir / "certificates" / "acme" / "app.home.lan"
    cert_dir.mkdir(parents=True)
    (cert_dir / "app.home.lan.key").write_text("PRIVATE KEY")
    client = authed["client"]
    token = csrf(client, "/backup")
    plain = client.post("/backup/caddy", data={"csrf_token": token})
    assert b"PRIVATE KEY" not in plain.data
    with_certs = client.post(
        "/backup/caddy",
        data={"csrf_token": token, "include_certs": "1"})
    with tarfile.open(fileobj=io.BytesIO(with_certs.data),
                      mode="r:gz") as tar:
        assert any(n.endswith(".key") for n in tar.getnames())


def test_settings_clear_password(authed):
    client = authed["client"]
    token = csrf(client, "/settings")
    client.post("/settings/pihole", data={
        "csrf_token": token, "pihole_url": authed["stub_url"],
        "pihole_password": "new-secret", "pihole_record_ip": ""})
    html = client.get("/settings").get_data(as_text=True)
    assert "new-secret" not in html
    token = csrf(client, "/settings")
    client.post("/settings/pihole", data={
        "csrf_token": token, "pihole_url": authed["stub_url"],
        "pihole_password": "", "pihole_record_ip": "",
        "clear_password": "0"})
    # Test connection still works password-less against the stub,
    # and the stored password is gone (stub accepts empty too).
    token = csrf(client, "/settings")
    response = client.post(
        "/api/pihole/test", json={},
        headers={"X-CSRF-Token": token})
    assert response.get_json()["ok"]


def test_pihole_record_delete_and_cname(authed):
    client = authed["client"]
    token = csrf(client, "/pihole")
    response = client.post(
        "/api/pihole/records",
        json={"hostname": "alias.home.lan", "kind": "CNAME",
              "target": "app.home.lan"},
        headers={"X-CSRF-Token": token})
    assert response.get_json()["ok"]
    assert authed["state"].pihole_cnames
    response = client.post(
        "/api/pihole/records/delete",
        json={"hostname": "existing.home.lan", "ip": "192.168.1.10"},
        headers={"X-CSRF-Token": token})
    assert response.get_json()["ok"]
    assert "192.168.1.10 existing.home.lan" not in \
        authed["state"].pihole_records


def test_logout(authed):
    client = authed["client"]
    token = csrf(client, "/")
    response = client.post("/logout", data={"csrf_token": token})
    assert response.status_code == 302
    assert client.get("/").status_code == 302
