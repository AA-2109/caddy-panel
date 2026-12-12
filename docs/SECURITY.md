# Security model

Caddy Panel can rewrite your reverse-proxy configuration, so treat
it like root access to that container's web traffic. Keep it on
your LAN only; never port-forward it.

## Authentication and sessions

- Single admin password, supplied only via the `ADMIN_PASSWORD`
  environment variable (≥12 chars, ≤72 bytes for bcrypt). The app
  refuses to start with a weak/missing password or `SECRET_KEY`
  (≥16 chars). Secrets are never stored in the repo or rendered
  into pages.
- Login lockout: 5 failures → 15-minute lockout per source IP,
  tracked server-side in SQLite (dropping cookies doesn't reset it).
- Server-side sessions in SQLite with a 30-minute inactivity
  timeout; session IDs rotate on login and are deleted on logout.
  Cookies are `Secure`, `HttpOnly`, `SameSite=Lax`.
- CSRF tokens on every POST (form field or `X-CSRF-Token` header).
- Security headers: HSTS, `nosniff`, frame denial, referrer
  policy, and a restrictive CSP (no inline scripts, no external
  resources).

## Transport

The panel serves HTTPS with a self-signed certificate generated on
first start (SAN from `HOST_IP`), stored mode 0600. Verify the
SHA-256 fingerprint shown on the dashboard / in the service log
before trusting it on a new device. If you front the panel with
Caddy itself for a real certificate, firewall the panel's own port
to localhost/LAN so the self-signed endpoint isn't reachable
directly.

## Caddy admin API — localhost only

The panel reloads Caddy via its admin API
(`CADDY_ADMIN_URL`, default `http://127.0.0.1:2019`). **That API
has no authentication.** Anyone who can reach it owns your Caddy
configuration. Keep it bound to localhost (Caddy's default); do
not add an `admin` global option that exposes it, and do not
port-forward 2019. The panel never proxies or exposes the admin
API — it only talks to it from inside the container.

## Filesystem permissions

- The panel runs as the unprivileged `caddypanel` user under a
  hardened systemd unit (`ProtectSystem=strict`,
  `NoNewPrivileges`, capability bounding set empty, write access
  limited to `/etc/caddy` and `/var/lib/caddy-panel`).
- It owns the Caddyfile (mode 664, group `caddy`) and `/etc/caddy`
  is group-writable by `caddypanel` (2775) for atomic replaces.
  Anyone with panel access can therefore change what Caddy serves —
  that's the point of the tool, and why the password matters.
- The state DB (sessions, lockouts, Pi-hole password if saved via
  Settings) is mode 0600. The env file is root:`caddypanel` 0640.
- Config backups and the audit log live in
  `/var/lib/caddy-panel`, owned by `caddypanel`.

## Pi-hole credentials

The Pi-hole password/app-password (or v5 API token) is stored in
the env file or, if saved via Settings, in the state DB (0600). It
is never rendered back into pages, never logged, and scrubbed from
error messages. The panel sends it only to the configured Pi-hole
URL — use an app password scoped to what you need, and note that
config writes with an app password require
`webserver.api.app_sudo=true` on the Pi-hole (or the main admin
password). The Pi-hole API itself is a LAN service; anyone on the
LAN who obtains the password can change DNS — protect it like the
panel password.

## Backup archives contain secrets

- The **Caddy archive** normally contains only configuration. If
  you tick "include TLS certificates", it also contains
  **private keys** and ACME account data — anyone with that file
  can impersonate your sites. Store it encrypted, never share it.
- The **Pi-hole Teleporter archive** contains your Pi-hole
  configuration, which can include the admin password hash,
  upstream resolvers, and local records. Treat it as sensitive.
- Both downloads require login, are POST+CSRF, and are recorded in
  the audit log (`AUDIT_LOG`).

## What the panel does not protect against

- A compromised container or root account.
- LAN attackers who can reach the panel and guess/steal the admin
  password (lockout slows guessing; use a long password).
- Malicious Caddyfile content you paste yourself — validation
  checks syntax, not intent. A config can still proxy to internal
  services or serve files; review what you save.
