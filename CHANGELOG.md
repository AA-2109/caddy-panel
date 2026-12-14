# Changelog

## 1.1.2 — 2026-12-14

- Settings → Caddy admin API card: the effective admin API URL,
  caddy-admin-guard token state, TLS fingerprint pin, and
  insecure-TLS flag are now visible with their source
  (environment vs saved in panel) and editable in the panel.
  Saved values override the `CADDY_ADMIN_*` env vars per field
  and apply immediately; clearing them falls back to the
  environment. Includes a Test connection button that reports
  unreachable, fingerprint mismatch, and guard-rejected token
  (401) distinctly, with the result inside the card. Dashboard
  shows the URL/token source next to the admin URL.
- Responsive layout: no horizontal scrollbars on narrow screens.
  Site/record/history tables stack into labelled rows below
  1024px, the servers table fits its card, the nav wraps, and
  the dashboard shows the short Caddy version (full build string
  in the tooltip).

## 1.1.1 — 2026-12-13

- Footer: centered, correct version label, GitHub link.
- Pi-hole connection-test results appear inside that Pi-hole's
  card instead of under the whole settings panel.

## 1.1.0 — 2026-12-13

- Multiple Pi-holes: configure up to eight Pi-hole instances
  (Settings), with per-instance connection tests; DNS status and
  record sync cover every configured instance.
- Panel-only Docker image and compose setup for managing an
  existing Caddy, using host networking and Caddy's admin API
  published on host loopback only (`127.0.0.1:2019:2019`) — no
  Caddyfile change and no `0.0.0.0` admin bind.
- caddy-admin-guard support: `CADDY_ADMIN_TOKEN` bearer token on
  admin API calls and `CADDY_ADMIN_TLS_FINGERPRINT` certificate
  pinning, so the panel can run on a different host than Caddy.
  The guard installer auto-populates these variables same-host.
- Dependencies: gunicorn 27.

## 1.0.0 — 2026-12-12

Initial public release.

- Dashboard of sites, upstreams, Pi-hole DNS status and the panel
  certificate fingerprint.
- Structured Caddyfile editor listing every Caddy option (464-entry
  directive catalog) plus a raw editor with searchable reference,
  line-located validation errors and semantic lint warnings.
- Safe save pipeline: validate, timestamped backup, atomic replace,
  admin-API reload, rollback on rejection; history with diffs and
  restore.
- Pi-hole local DNS integration (v6 REST, v5 fallback): per-host
  status, add/fix records, manual record management.
- Backup downloads: Pi-hole Teleporter archive and Caddy
  configuration archive (private keys opt-in only).
- Homelab domain setting with managed panel site, change-password,
  backups-to-keep setting.
- LXC installer (idempotent, hardened systemd unit), CI and
  Dependabot.
