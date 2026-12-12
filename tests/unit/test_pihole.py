import json

from pihole import PiholeClient, extract_hostnames


def test_extract_hostnames():
    assert extract_hostnames(
        ["app.home.lan, www.home.lan", "https://api.home.lan:8443/x",
         "192.168.1.5", "localhost", "*.home.lan",
         "{$HOST}", ":8080", "app.home.lan"]) == [
        "app.home.lan", "www.home.lan", "api.home.lan"]


def test_v6_flow_with_stub(stub):
    state, url = stub
    client = PiholeClient(url, "pihole-password")
    result = client.test_connection()
    assert result.ok and result.version == "v6"
    assert client.record_status("existing.home.lan", "192.168.1.10") \
        == "present"
    assert client.record_status("new.home.lan", "192.168.1.10") \
        == "missing"
    assert client.record_status("existing.home.lan", "10.0.0.1") \
        == "elsewhere"
    added = client.ensure_record("new.home.lan", "192.168.1.10")
    assert added.ok and added.status == "added"
    again = client.ensure_record("new.home.lan", "192.168.1.10")
    assert again.ok and again.status == "present"
    conflict = client.ensure_record("new.home.lan", "10.0.0.9")
    assert not conflict.ok and conflict.status == "conflict"
    deleted = client.delete_record("new.home.lan", "192.168.1.10")
    assert deleted.ok
    client.close()


def test_v6_wrong_password(stub):
    _state, url = stub
    client = PiholeClient(url, "wrong")
    result = client.list_records()
    assert not result.ok
    assert result.status == "auth_error"
    assert "wrong" not in result.message


def test_unreachable():
    client = PiholeClient("http://127.0.0.1:9", "pw", timeout=1)
    result = client.list_records()
    assert not result.ok
    assert result.status == "unreachable"


def test_teleporter_v6(stub):
    state, url = stub
    client = PiholeClient(url, "pihole-password")
    download = client.download_teleporter()
    assert download.ok
    assert download.data == state.teleporter
    assert download.filename.endswith(".zip")
    client.close()


def test_teleporter_down(stub):
    state, url = stub
    state.pihole_down = True
    client = PiholeClient(url, "pihole-password")
    download = client.download_teleporter()
    assert not download.ok
    assert download.data == b""


def test_invalid_input_no_request(stub):
    _state, url = stub
    client = PiholeClient(url, "pw")
    result = client.add_record("bad host!", "999.1.1.1")
    assert not result.ok and result.status == "invalid"


def test_v5_fallback_with_fake_transport():
    requests = []

    class Response:
        def __init__(self, status, body):
            self.status = status
            self._body = body
            self.headers = {}

        def read(self):
            return self._body

        def close(self):
            pass

    def opener(request, timeout=None):
        requests.append(request.full_url)
        if "/api/" in request.full_url:
            return Response(404, b'{"error":"not found"}')
        if "customdns" in request.full_url and "action=get" in \
                request.full_url:
            return Response(200, json.dumps(
                {"data": [["old.home.lan", "192.168.1.10"]]}).encode())
        if "teleporter.php" in request.full_url:
            resp = Response(200, b"\x1f\x8bgzipdata")
            resp.headers = {
                "Content-Disposition":
                    'attachment; filename="teleporter.tar.gz"',
                "Content-Type": "application/gzip"}
            return resp
        return Response(200, b'{"success":true}')

    client = PiholeClient("http://pihole.lan", "v5token",
                          opener=opener)
    result = client.list_records()
    assert result.ok and result.version == "v5"
    assert result.records[0].hostname == "old.home.lan"
    download = client.download_teleporter()
    assert download.ok and download.version == "v5"
    assert download.filename == "teleporter.tar.gz"
    assert all("v5token" not in (r.split("?")[0]) for r in requests)
