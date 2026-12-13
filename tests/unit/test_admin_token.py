"""caddy-admin-guard token support: Authorization header on admin
API calls, fingerprint normalization, status boolean, env config.
The token must never appear in status output or errors."""
import io

from caddy_client import CaddyClient, _normalize_fingerprint
from settings import AppConfig

TOKEN = "guard-token-secret-value"


class FakeResponse(io.BytesIO):
    status = 200

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()


def capturing_urlopen(seen):
    def fake(request, timeout=None):
        seen.append(request)
        return FakeResponse(b"{}")
    return fake


def test_token_header_sent_when_configured():
    seen = []
    client = CaddyClient(
        "https://192.168.1.10:2020", "",
        urlopen=capturing_urlopen(seen), admin_token=TOKEN)
    client._request("GET", "/config/")
    client._request("POST", "/load", body=b"{}",
                    content_type="application/json")
    assert len(seen) == 2
    for request in seen:
        assert request.get_header("Authorization") == f"Bearer {TOKEN}"


def test_no_token_header_by_default():
    seen = []
    client = CaddyClient(
        "http://127.0.0.1:2019", "", urlopen=capturing_urlopen(seen))
    client._request("GET", "/config/")
    assert seen[0].get_header("Authorization") is None


def test_status_reports_token_boolean_not_value():
    seen = []
    client = CaddyClient(
        "https://192.168.1.10:2020", "",
        urlopen=capturing_urlopen(seen), admin_token=TOKEN)
    status = client.status()
    assert status["token_configured"] is True
    assert TOKEN not in repr(status)


def test_fingerprint_normalization():
    assert _normalize_fingerprint("AA:BB:cc") == "aabbcc"
    assert _normalize_fingerprint("") == ""
    assert _normalize_fingerprint(None) == ""


def test_env_config(monkeypatch):
    monkeypatch.setenv("CADDY_ADMIN_URL", "https://192.168.1.10:2020")
    monkeypatch.setenv("CADDY_ADMIN_TOKEN", TOKEN)
    monkeypatch.setenv("CADDY_ADMIN_TLS_FINGERPRINT", "AA:BB")
    monkeypatch.setenv("CADDY_ADMIN_INSECURE_TLS", "1")
    cfg = AppConfig.from_env()
    assert cfg.caddy_admin_token == TOKEN
    assert cfg.caddy_admin_tls_fingerprint == "AA:BB"
    assert cfg.caddy_admin_insecure_tls is True
