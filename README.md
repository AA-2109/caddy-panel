# Caddy Panel

[![Tests](https://github.com/AA-2109/caddy-panel/actions/workflows/tests.yml/badge.svg)](https://github.com/AA-2109/caddy-panel/actions/workflows/tests.yml) [![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE) ![Python 3.12](https://img.shields.io/badge/python-3.12-blue.svg) [![Last commit](https://img.shields.io/github/last-commit/AA-2109/caddy-panel)](https://github.com/AA-2109/caddy-panel/commits/main)

A small web admin UI for a [Caddy](https://caddyserver.com) reverse
proxy. It runs next to the Caddy you already have: in the same LXC
container, or as a small panel-only Docker container. It
shows the current configuration, lets you edit it — structured form
editor with **every** Caddyfile option listed, or raw text with a
searchable directive reference — and saves safely: validate first,
back up, atomic replace, reload via Caddy's admin API, roll back on
any rejection.

It can also manage **Pi-hole local DNS records** for your site
hostnames (so `app.home.lan` resolves on your LAN), and download
**backups**: a Caddy configuration archive and Pi-hole's Teleporter
export, as two separate files.

Current version: **1.1.2** (see [`VERSION`](VERSION) and
[`CHANGELOG.md`](CHANGELOG.md); the running
version is also shown in the panel footer). This is a homelab
tool: issues and pull requests are welcome, but there is no
support SLA. Caddy Panel is an independent project and is not
affiliated with or endorsed by the Caddy or Pi-hole projects.

## Screenshots

**Dashboard** — Caddy status, sites with upstreams and per-host
Pi-hole DNS status, panel certificate fingerprint.

![Dashboard](docs/screenshots/dashboard.png)

**Structured editor** — every Caddy option listed in the add-menus
and the reference panel; comments stand out, unknown directives are
preserved verbatim.

![Structured editor](docs/screenshots/editor.png)

**Catalog click inserts** — clicking a subdirective in the
reference (e.g. `health_method`) inserts it into its parent
directive, with a chooser when several parents exist.

![Catalog click inserts a subdirective](docs/screenshots/editor-insert.png)

**Raw editor with lint warnings** — validation errors and lint
warnings (detached port, invalid IPv4) point at the exact line,
with one-click fixes where possible.

![Raw editor lint warnings](docs/screenshots/raw-lint-warnings.png)

**Pi-hole DNS** — Caddy hosts with DNS status in its own column,
one-click add/fix, and local DNS records management.

![Pi-hole DNS](docs/screenshots/pihole.png)

**Configuration history** — timestamped backups with human-readable
dates, change summaries, colored diff view, yellow Restore.

![Configuration history](docs/screenshots/history.png)

**Settings** — Pi-hole connection, panel & Caddy paths, backups to
keep, change password, certificate regeneration.

![Settings](docs/screenshots/settings.png)

**Homelab domain** — set the suffix once (`home.arpa`); new sites
and Pi-hole records use the full name, and saving upserts the
panel's own site in the Caddyfile automatically.

![Homelab domain settings](docs/screenshots/settings-homelab.png)

## Features

- **Dashboard** — parsed site blocks (addresses, directives,
  upstreams), global options, snippets, Caddy status/version via the
  admin API, Caddyfile path/mtime, backup count, per-host Pi-hole
  DNS status with one-click add/fix, panel TLS fingerprint.
- **Structured editor** — add/remove/reorder site blocks, snippets,
  global options, directives, subdirectives, and matchers. Every
  option comes from a built-in catalog (464 entries: 31 global
  options, 39 site directives, 15 matchers, 379 nested
  subdirectives) with a one-line description and argument fields, so
  you never have to guess what exists. Unknown directives, comments,
  and formatting the editor doesn't understand are preserved
  verbatim — unchanged nodes keep their exact original source text.
- **Raw editor** — full Caddyfile text with the same catalog as a
  grouped, searchable, click-to-insert reference panel, plus a
  Validate button.
- **Safe save pipeline** — see below. History page lists timestamped
  backups with diff summaries; restore goes through the same
  pipeline.
- **Pi-hole integration** — Pi-hole v6 REST API (session auth) with
  v5 API-token fallback. Configure **several Pi-holes** if you run
  redundant DNS: records are created, fixed, and removed on all of
  them, and a host counts as present only when it is in every
  Pi-hole (per-Pi-hole status badges show where it is missing).
  Adding/editing a site offers a checked-by-default "Add to Pi-hole
  local DNS" option; removing a site can remove its record; the
  Pi-hole page lists each Pi-hole's records with manual add/delete
  and a test-connection button. Caddy saves never fail because a
  Pi-hole is down — DNS is applied after Caddy and reported
  separately, per Pi-hole.
- **Backup downloads** — two separate archives:
  - *Caddy configuration* (`caddy-config-YYYYMMDD-HHMMSS.tar.gz`):
    current Caddyfile, backup history, adapted JSON config, and a
    manifest. TLS certificates/private keys and ACME account data
    are included **only** if you tick the explicit checkbox — the
    archive then contains private keys, treat it accordingly.
  - *Pi-hole Teleporter* export, fetched from your Pi-hole
    (v6 `GET /api/teleporter`, v5 `teleporter.php`), saved with a
    timestamped filename preserving Pi-hole's format. It contains
    your Pi-hole configuration, which can include sensitive
    settings (password hash, upstreams) — store it safely.
- **Homelab domain** — optional suffix (e.g. `home.arpa`, Settings
  page or `HOMELAB_DOMAIN`): typing `plex` as a new site address
  saves `plex.home.arpa` and creates the Pi-hole record under the
  full name. Already-suffixed and other dotted names are kept as
  typed; existing sites are never rewritten. The panel's own
  certificate covers `<PANEL_HOSTNAME>.<domain>` too, and saving
  homelab settings automatically upserts a managed Caddy site for
  the panel itself plus its Pi-hole record (see below).
- **Auth** — single admin password (env bootstrap, changeable in
  Settings; DB hash then takes precedence), login
  lockout (5 failures → 15 minutes per IP), server-side sessions in
  SQLite, CSRF on every POST, security headers/CSP, HTTPS with a
  self-signed certificate generated on first start.

## Install in an LXC container

You need a Debian/Ubuntu container with systemd and `git` (install
it with `apt-get update && apt-get install -y git` if needed).
Caddy should already run in it (Caddyfile at
`/etc/caddy/Caddyfile`, admin API on the default
`http://127.0.0.1:2019`); if it doesn't, pass `--with-caddy` and
the installer adds Caddy from its official apt repository.

```bash
# inside the container, as root:
git clone https://github.com/AA-2109/caddy-panel.git
cd caddy-panel
bash lxc/install.sh              # Caddy already installed
bash lxc/install.sh --with-caddy # also install Caddy
```

The installer is idempotent: re-running upgrades the app and keeps
secrets, state, backups, and your Caddyfile. It creates a
`caddypanel` system user, a venv under `/opt/caddy-panel`, state
under `/var/lib/caddy-panel`, a generated-secrets env file at
`/etc/caddy-panel/caddy-panel.env`, and a hardened systemd unit. It
prints the URL and the initial admin password (also saved to
`/var/lib/caddy-panel/INITIAL_ADMIN_PASSWORD`, mode 600).

Open `https://<container-ip>:8443`, accept the self-signed
certificate warning (verify the SHA-256 fingerprint shown on the
dashboard after login, and printed in the service log), and log in.

### Updating

```bash
cd caddy-panel
git pull
bash lxc/install.sh
```

The installer is idempotent: updating preserves the env file and
secrets, panel settings and changed password, state, backups,
certificates, and your Caddyfile. Check the version in the panel
footer after updating and include it in bug reports.

### Uninstalling

`bash lxc/uninstall.sh` removes the app and systemd unit but keeps
config, state, backups, certificates, the `caddypanel` user, and
the Caddyfile permissions, so reinstalling picks up where you left
off.

`bash lxc/uninstall.sh --purge` also deletes config/state/backups
and uses the installer's recorded pre-install marker
(`/etc/caddy-panel/installer-state`, written on first install) to
restore the original Caddyfile and Caddy-directory owner, group,
and mode; remove `caddypanel` from the `caddy` group if the
installer added it; and delete the `caddypanel` user/group only if
the installer created them. If the installer created the
Caddyfile or its directory, their contents are kept and ownership
is returned to root (group `caddy` for the file when present).
Older installs without a marker are not guessed at: purge deletes
panel config/state/backups but leaves the user/group membership
and Caddyfile/directory metadata unchanged and says so. The Caddy
service and Caddyfile contents are never touched.

### Permission model

The panel replaces the Caddyfile atomically (temp file + rename in
the same directory), so its user needs write access to the
Caddyfile's directory. The installer makes `/etc/caddy`
group-writable by `caddypanel` (mode 2775), the Caddyfile owned by
`caddypanel` (group `caddy` when present, mode 664), and adds
`caddypanel` to the `caddy` group so the optional
certificate-inclusive backup can read Caddy's data directory. The
systemd unit additionally restricts writes to `/etc/caddy` and
`/var/lib/caddy-panel` via `ReadWritePaths` + `ProtectSystem=strict`.

> **Admin API assumption:** the panel talks to Caddy's admin API at
> `http://127.0.0.1:2019` by default. That API has **no
> authentication** — it must stay bound to localhost (Caddy's
> default). Never expose it on the LAN; the panel is the
> authenticated front door. If you moved the admin endpoint, set
> `CADDY_ADMIN_URL` in the env file — or use **Settings → Caddy
> admin API**, which shows the effective URL/token/fingerprint
> with their source and can override the environment per field
> (saved values apply immediately, no restart). If the panel runs
> on a **different host** than Caddy, put
> [caddy-admin-guard](https://github.com/AA-2109/caddy-admin-guard)
> next to Caddy and point the panel at it:
> `CADDY_ADMIN_URL=https://<caddy-host>:2020`,
> `CADDY_ADMIN_TOKEN=<token>`, and
> `CADDY_ADMIN_TLS_FINGERPRINT=<fingerprint the guard printed>`.
> If the guard is installed on the **same host** as the panel, its
> installer does this for you: it writes all three vars into
> `/etc/caddy-panel/caddy-panel.env` automatically (and restarts
> the panel only if they changed), so no token copying is needed.
> Those env values then show up in **Settings → Caddy admin API**
> as "from environment"; the card's Test connection button
> distinguishes unreachable, fingerprint mismatch, and the guard
> rejecting the token (401).
> The token is sent as a bearer header, never logged or shown
> (dashboard shows only "token configured").

## Run with Docker

The Docker image contains **only the panel** — it manages the
Caddy you already run and does not replace it. The panel needs
two things from your existing setup:

1. **Write access to your Caddyfile's directory**, mounted at
   `/etc/caddy` in the panel container: the same volume or bind
   mount your Caddy container uses.
2. **Reachability of Caddy's admin API** on host loopback.
   Caddy's admin API stays bound to localhost, unchanged — no
   Caddyfile edit. If Caddy runs in Docker, publish its admin
   port on the host's loopback only, in your Caddy service:

   ```yaml
   ports:
     - "127.0.0.1:2019:2019"
   ```

   The `127.0.0.1:` prefix is essential. The admin API has
   **no authentication**; without the prefix Docker would expose
   it on your whole LAN, with it only processes on the host can
   reach it. The panel container uses host networking, so it
   talks to `http://127.0.0.1:2019` exactly like a non-Docker
   install, and binds its UI on the host's port 8443. (Host
   networking is Linux-only; on Docker Desktop, use the
   LXC/native install instead. The same loopback publish also
   works when the panel runs outside Docker, e.g. in an LXC
   container on the same host.)

[`docker-compose.yml`](docker-compose.yml) contains just the
panel service. Either add it to your existing Caddy compose
project (then the config volume name already lines up), or keep
it standalone and set the external volume name in the file to
your Caddy project's real one (`docker volume ls`). Then:

```bash
git clone https://github.com/AA-2109/caddy-panel.git
cd caddy-panel
docker compose up -d --build
docker compose logs caddy-panel   # initial admin password
```

Open `https://<host>:8443`, accept the self-signed certificate
warning (verify the SHA-256 fingerprint shown on the dashboard
after login, and printed in the container log), and log in with
the generated initial admin password. Change it in Settings;
the initial-password file is then deleted automatically. If you
prefer your own secrets, set `ADMIN_PASSWORD` and `SECRET_KEY`
in `docker-compose.yml` before the first start — provided
values always win over generated ones. All other variables from
the [Configuration](#configuration) table work the same way;
set `HOST_IP` to the Docker host's LAN IP so the panel
certificate and Pi-hole DNS records point at the right address.

Notes:

- Validation goes through your Caddy's admin API, so it checks
  against your server's real version and plugins. There is no
  bundled Caddy binary. The dashboard Caddy version shows
  "unknown" in this mode (the admin API does not report it).
- The managed panel site (Settings → Homelab domain)
  reverse-proxies to `PANEL_UPSTREAM`, preset in the compose
  file to `https://caddy-panel:8443`.
- Panel state, backups, and its TLS certificate live in the
  `panel_state` volume. Your Caddyfile is never overwritten by
  the entrypoint; a minimal one is seeded only if the shared
  directory has none.
- For the certificate-inclusive backup archive, optionally
  mount your Caddy data volume read-only at `/caddy-data` (see
  the commented lines in `docker-compose.yml`).
- To update: `git pull`, then `docker compose up -d --build`.
  Volumes, secrets, settings, and your Caddyfile are preserved.

## How editing, saving, and rollback work

1. You edit in the structured or raw editor and press Save.
2. The candidate config is validated **before** anything is touched:
   `caddy adapt --config <tmp> --adapter caddyfile` when the Caddy
   binary is available; otherwise the admin API's `POST /adapt`;
   otherwise the panel's own parser, with a clear warning in the UI.
   A validation failure shows Caddy's exact error and changes
   nothing. On top of Caddy's own validation, a small lint layer
   warns (amber, non-blocking, clickable line jump, one-click fix
   in the raw editor) about configs Caddy accepts but that almost
   certainly don't mean what you intended: a detached port
   (`reverse_proxy 127.0.0.1 :8080` — that's two upstreams), an
   invalid IPv4 address (`127.0.0.257` — treated as a hostname),
   a leading-zero octet (`010.0.0.1`), an out-of-range port
   (`:0`, `:99999`), and duplicate site addresses. Saving with
   warnings proceeds, but the warnings are always shown.
3. On success the current Caddyfile is copied to a timestamped
   backup (the last *Backups to keep* are retained — Settings page,
   default 20 from `BACKUP_KEEP`, range 1–500; saving a smaller
   number prunes immediately, and the most recent backup is never
   deleted), the new file
   is written atomically, and Caddy is reloaded via the admin API
   (`POST /load` with the adapted JSON). If the admin API is
   unreachable, it falls back to `caddy reload --config …`. If Caddy
   is not running at all, the file is still saved and the UI warns
   clearly that it was **not** reloaded.
4. If Caddy rejects the reload, the previous file is restored and
   reloaded, and the exact rejection error is shown.
5. Pi-hole DNS changes (if requested) are applied only after the
   Caddy save succeeds, and reported separately. A Pi-hole outage
   never blocks or rolls back a Caddy save.

## Pi-hole setup

Set it up on the panel's **Settings** page (stored in the state DB)
or via environment variables. You need, per Pi-hole:

- Pi-hole URL, e.g. `http://192.168.1.2` or `https://pi.hole`
- Pi-hole v6 admin password or app password (for v5, its API
  token). With an app password, config writes need
  `webserver.api.app_sudo=true` on the Pi-hole, or use the main
  admin password — the panel tells you this if it gets a 403.
- Optionally a display name (defaults to the URL host); it labels
  the per-Pi-hole status badges and messages.

Plus the IP records should point to (default: the container's
`HOST_IP`), shared by all Pi-holes.

**Several Pi-holes (redundant DNS):** use **Add another Pi-hole**
on the Settings page, or the numbered environment variables
`PIHOLE_2_URL` / `PIHOLE_2_PASSWORD` / `PIHOLE_2_NAME` (up to
`PIHOLE_8_*`). Every record change is applied to all configured
Pi-holes; one being down is reported but does not stop the others
or the Caddy save. A host shows as present only when its record
exists in every Pi-hole. The Teleporter download on the Backup
page is per Pi-hole, with the Pi-hole's name in the filename.

Use **Test connection** on the Settings or Pi-hole page to verify.
Passwords are never rendered back into pages. Settings saved in
the panel override the environment; clearing every Pi-hole row
and saving disables Pi-hole even if the env has one.

## Homelab domain & panel certificate

Set a homelab domain (e.g. `home.arpa`) and panel hostname on the
**Settings** page or via `HOMELAB_DOMAIN` / `PANEL_HOSTNAME`:

- New sites: a single label (`plex`) is saved as `plex.home.arpa`
  with a live preview in the editor; `plex.home.arpa` stays as is
  (no double suffix); other dotted names (`example.com`) are kept
  exactly as typed. Existing Caddyfile addresses are never
  rewritten when the setting changes.
- Pi-hole records are created for the full hostname.
- **Panel site, automatically:** saving homelab settings upserts a
  managed site in the Caddyfile so the panel is reachable as
  `https://caddy-panel.home.arpa` through Caddy (with
  `local_certs`, a name-matched internal-CA certificate instead of
  the self-signed warning on port 8443):

  ```
  # Managed by Caddy Panel — panel address (updated from
  # Settings → Homelab domain; edits here are overwritten)
  caddy-panel.home.arpa {
      reverse_proxy https://127.0.0.1:8443 {
          transport http {
              tls_insecure_skip_verify
          }
      }
  }
  ```

  It goes through the same validate → backup → atomic write →
  reload → rollback pipeline as editor saves, and the Pi-hole
  record for the panel hostname is added/updated afterwards
  (reported separately; a Pi-hole outage never blocks Caddy).
  Changing the panel hostname or domain replaces the managed
  site's address and cleans up the old Pi-hole record. A site you
  wrote yourself with the same address (no managed marker) is
  never modified — saving reports a conflict instead. Clearing
  the domain leaves the managed site in place and says so; delete
  it in the editor if you no longer want it. The homelab card on
  Settings shows the managed site's status (present / missing /
  conflict). `tls_insecure_skip_verify` only skips verification
  for the loopback hop to the panel's self-signed certificate.
- The panel certificate's SANs include `localhost`, the panel
  hostname, `<panel-hostname>.<domain>` (e.g.
  `caddy-panel.home.arpa`) and `HOST_IP`, so
  `https://caddy-panel.home.arpa:8443` is name-matched. It is still
  self-signed, so browsers warn until you trust it — verify the
  SHA-256 fingerprint on the dashboard (names, expiry and a copy
  button are shown there) before accepting.
- If the domain/hostname changes, the dashboard and Settings page
  warn that the certificate does not cover the new name and offer
  **Regenerate certificate** (explicit confirmation; old files kept
  as `.bak`; restart the panel service afterwards). A certificate
  you supplied yourself is never overwritten silently.

## Admin password

The initial password comes from `ADMIN_PASSWORD` (the installer
generates one and prints it / saves it to
`/var/lib/caddy-panel/INITIAL_ADMIN_PASSWORD`). Change it any time in
**Settings → Admin password**: the new bcrypt hash is stored in the
panel database and takes precedence — the env/initial password
stops working, other sessions are signed out, and the initial
password file is deleted automatically. (Older installs saved it
to `/root/INITIAL_ADMIN_PASSWORD`; the installer removes that stale
copy on the next upgrade once the password has been changed.)

Forgotten the changed password? Edit the env file
(`/etc/caddy-panel/caddy-panel.env`), set `ADMIN_PASSWORD` to a new
password and add `RESET_ADMIN_PASSWORD=1`, restart the service once
(`systemctl restart caddy-panel`), log in with the new env password,
then remove `RESET_ADMIN_PASSWORD` from the env file. This clears
the stored hash and signs out all sessions.

## Configuration

Environment variables (in `/etc/caddy-panel/caddy-panel.env` when
installed via `lxc/install.sh`):

| Variable | Default | Meaning |
|---|---|---|
| `ADMIN_PASSWORD` | — (required) | Panel admin password, ≥12 chars |
| `SECRET_KEY` | — (required) | Session/CSRF secret, ≥16 chars |
| `HOST_IP` | detected | Container IP; TLS SAN + default DNS record IP |
| `CONTAINER_PORT` / `APP_PORT` | `8443` | HTTPS port the panel listens on (`APP_PORT` wins if both are set) |
| `CADDYFILE_PATH` | `/etc/caddy/Caddyfile` | Caddyfile to manage |
| `CADDY_ADMIN_URL` | `http://127.0.0.1:2019` | Caddy admin API (keep it on loopback — never publish it; or a caddy-admin-guard `https://…:2020` URL); initial default — Settings → Caddy admin API overrides it once saved |
| `CADDY_ADMIN_TOKEN` | — | Bearer token for caddy-admin-guard; sent on every admin API call, never logged/shown; initial default — a token saved in Settings overrides it |
| `CADDY_ADMIN_TLS_FINGERPRINT` | — | SHA-256 fingerprint pin for the guard's self-signed certificate; initial default — Settings overrides it once saved |
| `CADDY_ADMIN_INSECURE_TLS` | off | Skip admin API TLS verification (prefer fingerprint pinning); initial default — Settings overrides it once saved |
| `CADDY_BIN` | `caddy` | Caddy binary for adapt/reload fallback; empty = no local binary, validate via the admin API only (Docker image default) |
| `BACKUP_DIR` | `<project>/data/backups` | Timestamped Caddyfile backups |
| `BACKUP_KEEP` | `20` | Backups to retain (1–500); initial default — the Settings → Backups to keep value overrides it once saved |
| `STATE_DB` | `<project>/data/state.sqlite3` | Sessions/lockouts/settings |
| `TLS_CERT` / `TLS_KEY` | `<project>/data/certs/…` | Panel HTTPS cert (generated if missing) |
| `CADDY_DATA_DIR` | `/var/lib/caddy/.local/share/caddy` | For cert-inclusive backup |
| `AUDIT_LOG` | `<project>/data/audit.log` | Save/backup/settings audit log |
| `PIHOLE_URL` | — | Pi-hole base URL |
| `PIHOLE_PASSWORD` | — | Pi-hole v6 password/app-password or v5 API token |
| `PIHOLE_NAME` | URL host | Display name for status badges/messages |
| `PIHOLE_2_URL` … `PIHOLE_8_URL` | — | Additional Pi-holes (redundant DNS), each with matching `PIHOLE_n_PASSWORD` / `PIHOLE_n_NAME` |
| `PIHOLE_RECORD_IP` | `HOST_IP` | IP that DNS records point to |
| `PIHOLE_TIMEOUT` | `5` | Pi-hole API timeout, seconds |
| `HOMELAB_DOMAIN` | — (off) | Homelab suffix, e.g. `home.arpa`; also in Settings |
| `PANEL_HOSTNAME` | container hostname | Panel hostname label for cert SAN/FQDN |
| `PANEL_UPSTREAM` | `https://127.0.0.1:<panel port>` | Upstream the managed panel site reverse-proxies to; set when Caddy runs elsewhere (e.g. `https://caddy-panel:8443` in Docker) |
| `RESET_ADMIN_PASSWORD` | — | One-shot recovery: `1` clears the panel-changed password (see below) |

Pi-hole settings saved on the Settings page override the env values.

## Running locally (development)

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
ADMIN_PASSWORD='a long password' SECRET_KEY='0123456789abcdef' \
  CADDYFILE_PATH=/path/to/Caddyfile \
  .venv/bin/python app/app.py   # HTTPS on :8443
```

## Tests

```bash
.venv/bin/pip install pytest pytest-cov
.venv/bin/python -m pytest
```

Unit (parser round-trips, catalog completeness, save/rollback,
Pi-hole client, archive building), component (Flask test client with
stub Caddy admin API + stub Pi-hole), and e2e against a real Caddy
binary when one is available at `/tmp/caddy` or `$CADDY_E2E_BIN`.
See [tests/README.md](tests/README.md).

## Limitations

- One Caddyfile, one admin user — this is a homelab tool, not a
  multi-tenant control plane.
- The structured editor preserves unknown directives/comments
  verbatim, but a bare site address without braces (single-site
  Caddyfile shorthand) is shown as a directive, not a site block.
- Pi-hole v6 integration was verified against a live Pi-hole on
  2026-12-12 (connection, record status, add/remove) and is also
  covered by API-stub tests. Pi-hole v5 support is best-effort via
  the legacy API-token endpoints — especially Teleporter export,
  which historically expects a web session — so verify v5 with
  **Test connection** on your instance.
- The panel's own TLS certificate is self-signed; put the panel
  behind your Caddy with a real hostname if you want a trusted cert
  (and keep the panel port firewalled to your LAN either way).

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) and
[docs/SECURITY.md](docs/SECURITY.md).

## Related

- [caddy-admin-guard](https://github.com/AA-2109/caddy-admin-guard)
  — authenticated proxy for Caddy's admin API (bearer tokens,
  endpoint allowlist, TLS, audit log). Use it when the panel runs
  on a different host than Caddy; the panel supports it natively
  via `CADDY_ADMIN_TOKEN` and TLS fingerprint pinning, and its
  installer auto-configures the panel on the same host.
