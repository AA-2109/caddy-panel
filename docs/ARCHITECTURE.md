# Architecture

Caddy Panel is a small Flask app (vanilla JS frontend, no build
step) that manages one Caddyfile on disk and reloads Caddy through
its admin API. It runs next to Caddy: in the same LXC container,
or as a panel-only Docker container sharing Caddy's config volume
and reaching the admin API on host loopback. It can also run on a
different host than Caddy when the admin API is fronted by
caddy-admin-guard (`CADDY_ADMIN_URL=https://…:2020` +
`CADDY_ADMIN_TOKEN` bearer header + optional
`CADDY_ADMIN_TLS_FINGERPRINT` certificate pinning in
`caddy_client.py`; the token is never logged or rendered). Those
env vars are initial defaults: **Settings → Caddy admin API**
overrides them per field from the DB (`admin_api_*` keys;
resolution in `settings.resolve_admin_api_settings`), and routes
reconfigure the shared `CaddyClient` per request when the
effective values change, so saves apply without a restart.
Clearing a saved value — or saving a value identical to the
environment — falls back to following the environment, which
keeps guard-installer env updates (e.g. fingerprint rotation)
effective. The card's test button probes `GET /config/` with the
form values via a throwaway client and reports unreachable /
fingerprint mismatch / 401 distinctly.

## Modules (`app/`)

| Module | Responsibility |
|---|---|
| `app.py` | App factory, lazy WSGI proxy for `gunicorn app:app` |
| `routes.py` | Pages + JSON API; Pi-hole settings resolution; save/DNS orchestration |
| `settings.py` | `AppConfig.from_env()` — all configuration |
| `state.py` | SQLite (WAL): sessions, login failures/lockouts, panel settings |
| `auth.py` | Secret validation, login lockout, server-side sessions, CSRF, security headers, cert fingerprint |
| `caddyfile.py` | Lossless-enough Caddyfile parser/serializer + structured-model apply |
| `catalog.py` | Directive catalog data (464 entries) driving both editors |
| `caddy_client.py` | Caddy binary (`adapt`/`reload`/`version`) + admin API (`/config/`, `/load`, `/adapt`) |
| `lint.py` | Non-blocking lint warnings over the parsed config: detached ports, duplicate site addresses, invalid/leading-zero IPv4, out-of-range ports. Structured `{line, column, message, fix}`; rides along on adapt success and failure, never blocks a save |
| `config_service.py` | Safe save pipeline: validate → backup → atomic write → reload → rollback; history |
| `pihole.py` | Pi-hole v6/v5 local-DNS + Teleporter client (stdlib `urllib` only) |
| `backup.py` | Caddy archive building, Teleporter filename, audit log |
| `homelab.py` | Homelab domain suffix rules, panel FQDN, cert SANs/divergence/regeneration |
| `panel_site.py` | Managed panel site in the Caddyfile: render/plan upsert (create/update/unchanged/conflict/left-alone) + Settings status; routes run it through the safe save pipeline, then Pi-hole decoupled |
| `version.py` | Panel version (`__version__`, synced with repo `VERSION`, shown in footer) |
| `starting_script.sh` | Generates panel TLS cert if missing; single source of gunicorn flags |

## Parser and round-trip safety

Every parsed node (global options, snippet, site, directive,
matcher, trivia/comment) keeps its exact raw source text. The
structured editor edits a JSON model of that tree; when applying,
nodes whose signature, children, order, and depth are unchanged
serialize from raw text verbatim. Only changed nodes (and their
ancestors' header lines) are regenerated with tab indentation.
Unknown/plugin directives, comments, blank lines, env placeholders
(`{$VAR}`), quoted/backtick args, heredocs, and line continuations
therefore survive a structured save untouched. This is unit-tested
with realistic Caddyfiles, including a full unchanged-model
round-trip that must be byte-identical.

## Directive catalog

`catalog.py` is pure data: each entry has name, scope (`global`,
`site`, `matcher`, or dotted subdirective scopes like
`site.reverse_proxy.transport`), group, one-line description,
argument specs (required/placeholder/help/repeatable),
subdirectives, and a template/example. The structured editor's
add-menus and argument fields and the raw editor's reference panel
are both rendered from it — one source of truth. A `CHECKLIST` in
the same file is asserted complete by unit tests, so removing a
directive from the catalog fails the suite.

## Save pipeline

`ConfigService.save()` runs under a thread lock + `flock`:

1. Reject empty candidates; ensure trailing newline.
2. Validate/adapt first (`caddy adapt` → admin `POST /adapt` →
   own parser with warning). Failure touches nothing.
3. No-change saves return without reloading.
4. Timestamped backup of the current file; prune to the effective
   retention (Settings → Backups to keep in the DB, 1–500,
   overriding the `BACKUP_KEEP` env default; resolved per prune,
   most recent backup never deleted; lowering it in Settings
   prunes immediately under the same lock).
5. Atomic write (temp file in the Caddyfile directory, fsync,
   preserve mode, `os.replace`, fsync directory).
6. Reload via admin API `POST /load` (adapted JSON, or Caddyfile
   text when no JSON); on unreachable API, `caddy reload`; if both
   are unavailable, save succeeds with an explicit "NOT reloaded"
   warning.
7. On reload rejection: restore the previous file, reload it, and
   raise with Caddy's exact error plus the rollback outcome.

Restore from History calls the same `save()`.

Pi-hole changes are deliberately outside this pipeline: routes
apply Caddy first, then DNS, and report both outcomes separately.

Several Pi-holes may be configured (redundant DNS). Resolution
order: the list saved in Settings (DB key `piholes`, JSON) wins,
then legacy single-Pi-hole DB keys, then the environment
(`PIHOLE_URL` + numbered `PIHOLE_2_URL` … `PIHOLE_8_URL`).
Routes fan every DNS change out to all configured Pi-holes and
aggregate per-host status (`present` only when the record is in
every Pi-hole); one Pi-hole being down neither blocks the others
nor the Caddy save. Teleporter downloads stay per-Pi-hole.

## Pi-hole client

`PiholeClient` detects v6 vs v5 by probing (v5 fallback only on a
v6 404, so a wrong v6 password is never masked). v6 uses
`POST /api/auth` session auth (`X-FTL-SID`/`sid` headers, one
re-auth retry on 401) and config-array endpoints for
`dns.hosts`/`dns.cnameRecords`; v5 uses
`/admin/api.php?customdns/customcname` with the API token.
Teleporter export: v6 `GET /api/teleporter`, v5
`teleporter.php`. All public methods return result objects with
human messages scrubbed of secrets; empty/HTML/JSON error bodies
are never returned as a successful archive. Transport is injectable
for tests.

## Backup archives

`backup.build_caddy_archive()` builds a `.tar.gz` in memory:
`Caddyfile`, `backups/<name>` history, `adapted.json` when
obtainable, `manifest.json` (timestamp, Caddy version, file list,
private-key flag, warnings). Certificates/ACME data under
`CADDY_DATA_DIR` are walked only when explicitly requested, stored
mode 0600. Downloads are POST+CSRF and audit-logged.

## Deployment

`lxc/install.sh` (idempotent) installs into `/opt/caddy-panel`
(venv + app), state in `/var/lib/caddy-panel`, secrets in
`/etc/caddy-panel/caddy-panel.env`, hardened systemd unit
(`ProtectSystem=strict`, `ReadWritePaths=/etc/caddy
/var/lib/caddy-panel`). Caddy itself is installed only with
`--with-caddy`, from Caddy's official apt repository.

The Docker image (`Dockerfile`, `docker/entrypoint.sh`,
`docker-compose.yml`) is panel-only: it manages an existing
Caddy through a shared config volume (Caddyfile directory,
write access for atomic replace) and the admin API on host
loopback — the panel container uses host networking and the
Caddy container publishes its admin port as
`127.0.0.1:2019:2019`, so the unauthenticated API never leaves
loopback and Caddy's own config needs no change. There is no
bundled Caddy
binary (`CADDY_BIN` empty): validation goes through the real
server's admin API so version/plugins always match, and the
managed panel site upstream is configurable via
`PANEL_UPSTREAM` (default `https://127.0.0.1:<port>` for the
co-located LXC case). The entrypoint seeds a minimal Caddyfile
only into an empty shared directory, generates and persists
`ADMIN_PASSWORD`/`SECRET_KEY` in the state volume when they are
not provided, and execs the panel as the `caddypanel` user.

The installer records pre-install user/group and Caddyfile
metadata once in `/etc/caddy-panel/installer-state`.
`lxc/uninstall.sh --purge` uses that marker to restore metadata
and remove only installer-created user/group/membership; without a
marker (older installs) it leaves those items unchanged rather
than guessing. GitHub Actions runs pytest and ShellCheck on pushes
and pull requests; Dependabot checks pip and GitHub Actions weekly.
