# Caddy Panel only. This image does NOT contain Caddy: it manages
# the Caddy you already run, wherever that is. It needs two things
# from your existing setup:
#
#   1. Write access to your Caddyfile's directory (mount it at
#      /etc/caddy, the same volume/bind mount your Caddy uses).
#   2. Reachability of Caddy's admin API (CADDY_ADMIN_URL) on
#      host loopback. The admin API has no authentication: it
#      must stay on loopback. With host networking (see
#      docker-compose.yml) this container reaches it at
#      http://127.0.0.1:2019; a Dockerised Caddy publishes it
#      as 127.0.0.1:2019:2019. See the README.
#
# Validation goes through your Caddy's admin API (plugins
# included); there is deliberately no bundled Caddy binary whose
# version could disagree with your server.
#
#   docker build -t caddy-panel .

FROM python:3.12-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        openssl ca-certificates gosu \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system caddypanel \
    && useradd --system --gid caddypanel \
        --home-dir /var/lib/caddy-panel \
        --shell /usr/sbin/nologin caddypanel

WORKDIR /opt/caddy-panel
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt
COPY app ./app
COPY VERSION LICENSE README.md ./
COPY docker/entrypoint.sh /usr/local/bin/caddy-panel-entrypoint
RUN chmod +x /usr/local/bin/caddy-panel-entrypoint \
        app/starting_script.sh \
    && mkdir -p /etc/caddy /var/lib/caddy-panel \
    && chown -R caddypanel:caddypanel \
        /etc/caddy /var/lib/caddy-panel /opt/caddy-panel

# ADMIN_PASSWORD and SECRET_KEY are deliberately not set here:
# provide them, or the entrypoint generates and persists them
# in the state volume on first start. CADDY_ADMIN_URL defaults
# to localhost (host networking); docker-compose.yml points it
# at the Caddy container instead.
ENV CADDYFILE_PATH=/etc/caddy/Caddyfile \
    CADDY_ADMIN_URL=http://127.0.0.1:2019 \
    CADDY_BIN= \
    BACKUP_DIR=/var/lib/caddy-panel/backups \
    STATE_DB=/var/lib/caddy-panel/state.sqlite3 \
    TLS_CERT=/var/lib/caddy-panel/certs/cert.pem \
    TLS_KEY=/var/lib/caddy-panel/certs/key.pem \
    AUDIT_LOG=/var/lib/caddy-panel/audit.log \
    CADDY_DATA_DIR=/caddy-data/caddy \
    CONTAINER_PORT=8443 \
    PYTHONUNBUFFERED=1

# /etc/caddy is your existing Caddy's config directory, shared.
# /var/lib/caddy-panel is the panel's own state.
VOLUME ["/etc/caddy", "/var/lib/caddy-panel"]

# Panel UI only (HTTPS, self-signed). Your sites stay on your
# Caddy's 80/443; the admin API port is never published here.
EXPOSE 8443

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s \
    --retries=3 \
    CMD python3 -c "import ssl, urllib.request; urllib.request.urlopen('https://127.0.0.1:8443/login', context=ssl._create_unverified_context(), timeout=4)" || exit 1

ENTRYPOINT ["/usr/local/bin/caddy-panel-entrypoint"]
