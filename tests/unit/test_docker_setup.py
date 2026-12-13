"""Docker setup: panel-only image, entrypoint, compose, README.

The image contains only the panel; it manages an existing Caddy
through a shared config volume and the admin API on a private
Docker network. These tests pin the safety properties: no Caddy
server or binary bundled (validation must match the real
server), no secrets baked in, the unauthenticated admin API port
never published, generated secrets persisted in the state
volume, and an existing Caddyfile never overwritten.
"""
import subprocess
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
DOCKERFILE = REPO_ROOT / "Dockerfile"
COMPOSE = REPO_ROOT / "docker-compose.yml"
ENTRYPOINT = REPO_ROOT / "docker" / "entrypoint.sh"
DOCKERIGNORE = REPO_ROOT / ".dockerignore"
README = REPO_ROOT / "README.md"


def _read(path):
    return path.read_text(encoding="utf-8")


def test_entrypoint_parses():
    result = subprocess.run(["bash", "-n", str(ENTRYPOINT)],
                            capture_output=True, text=True)
    assert result.returncode == 0, result.stderr


def test_image_is_panel_only_no_caddy_bundled():
    text = _read(DOCKERFILE)
    # No Caddy server, no Caddy binary: people already run Caddy,
    # and a bundled binary could validate differently from the
    # real server (version/plugins).
    assert "caddy:2" not in text
    assert "/usr/bin/caddy" not in text
    # Empty CADDY_BIN = validate via the admin API only.
    assert "CADDY_BIN= \\\n" in text
    # Only the panel port is exposed; sites stay on the user's
    # Caddy, and 2019 is never published.
    expose = [line for line in text.splitlines()
              if line.startswith("EXPOSE")]
    assert expose == ["EXPOSE 8443"]


def test_dockerfile_bakes_no_secrets():
    text = _read(DOCKERFILE)
    assert "ADMIN_PASSWORD=" not in text
    assert "SECRET_KEY=" not in text


def test_dockerfile_layout_and_user():
    text = _read(DOCKERFILE)
    assert "useradd --system" in text and "caddypanel" in text
    assert "gosu" in text
    assert "CADDYFILE_PATH=/etc/caddy/Caddyfile" in text
    assert "STATE_DB=/var/lib/caddy-panel/state.sqlite3" in text
    assert 'VOLUME ["/etc/caddy", "/var/lib/caddy-panel"]' in text
    assert "HEALTHCHECK" in text


def test_compose_has_only_the_panel_service():
    text = _read(COMPOSE)
    assert "caddy-panel:" in text
    # No Caddy service: the user's existing Caddy is managed,
    # not replaced.
    assert "image: caddy:" not in text
    assert "image: caddy\n" not in text
    # Host networking: UI binds host 8443 directly, no port map.
    assert "network_mode: host" in text
    assert '"8443:8443"' not in text
    # Admin API on host loopback; Caddy container publishes it as
    # 127.0.0.1:2019:2019 (documented in the header comment).
    assert 'CADDY_ADMIN_URL: "http://127.0.0.1:2019"' in text
    assert "127.0.0.1:2019:2019" in text
    assert "admin 0.0.0.0" not in text
    # Managed panel site proxies to the panel on host loopback.
    assert 'PANEL_UPSTREAM: "https://127.0.0.1:8443"' in text
    assert "restart: unless-stopped" in text
    # Shared config volume + own state volume.
    assert "caddy_config:/etc/caddy" in text
    assert "panel_state:/var/lib/caddy-panel" in text


def test_entrypoint_seeds_caddyfile_only_when_missing():
    text = _read(ENTRYPOINT)
    assert 'if [[ ! -f "$CADDY_DIR/Caddyfile" ]]; then' in text
    # Panel only: the entrypoint must not start a Caddy server.
    assert "caddy run" not in text
    assert 'exec "${RUN_AS[@]}" bash "$APP_DIR/starting_script.sh"' \
        in text


def test_entrypoint_generates_and_persists_secrets():
    text = _read(ENTRYPOINT)
    assert 'if [[ -z "${ADMIN_PASSWORD:-}" ]]; then' in text
    assert 'if [[ -z "${SECRET_KEY:-}" ]]; then' in text
    assert 'SECRETS_FILE="$STATE_DIR/docker-secrets.env"' in text
    assert 'chmod 600 "$SECRETS_FILE"' in text
    assert "Generated initial admin password:" in text
    assert 'INITIAL_PASSWORD_FILE="$STATE_DIR/INITIAL_ADMIN_PASSWORD"' \
        in text


def test_dockerignore_keeps_image_lean():
    text = _read(DOCKERIGNORE)
    for entry in ("tests", "docs", "lxc", ".git"):
        assert entry in text.splitlines()


def test_readme_documents_docker_setup():
    text = _read(README)
    assert "## Run with Docker" in text
    assert "only the panel" in text
    assert "127.0.0.1:2019:2019" in text
    assert "admin 0.0.0.0" not in text
    assert "host networking" in text
    assert "docker compose logs caddy-panel" in text
    assert "`PANEL_UPSTREAM`" in text
