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

## Admin password

`ADMIN_PASSWORD` from the environment is only the bootstrap
password. Changing it in Settings stores a bcrypt hash in the state
DB (mode 0600) which takes precedence; the env value stops
working and the initial password file
(`/var/lib/caddy-panel/INITIAL_ADMIN_PASSWORD`, mode 600,
service-user-owned — no more exposure than the env file the
service already reads) is deleted automatically. The legacy
`/root/INITIAL_ADMIN_PASSWORD` from older installs is removed by
the installer on upgrade once the password has been changed. A change signs out all other sessions, is audit-logged,
and wrong current-password attempts count toward the login lockout.
Recovery if forgotten: set `ADMIN_PASSWORD` to a new value plus
`RESET_ADMIN_PASSWORD=1` in the env file and restart once — the
stored hash is cleared, all sessions are signed out, and the env
password works again. Remove the flag afterwards; anyone with root
in the container could do this anyway, which is the trust boundary.

## Transport

The panel serves HTTPS with a self-signed certificate generated on
first start, stored mode 0600. Its SANs cover `localhost`, the
panel hostname, `<PANEL_HOSTNAME>.<HOMELAB_DOMAIN>` (when a homelab
domain is set, e.g. `caddy-panel.home.arpa`) and `HOST_IP`, so the
name matches — but self-signed still warns in browsers until you
trust it. Verify the SHA-256 fingerprint shown on the dashboard
(names and expiry are listed there too) / in the service log before
trusting it on a new device, then import the certificate into your
devices' trust stores if you want the warning gone. Changing the
homelab domain or panel hostname does not silently replace the
certificate: the panel warns that the cert does not cover the new
name and regenerates only on an explicit, confirmed button press
(old files kept as `.bak`, service restart required). A
user-supplied certificate is never overwritten without that press. If you front the panel with
Caddy itself for a real certificate, firewall the panel's own port
to localhost/LAN so the self-signed endpoint isn't reachable
directly. Saving homelab settings does exactly that fronting
automatically: it upserts a managed site
(`<PANEL_HOSTNAME>.<HOMELAB_DOMAIN>`, marked with a
`Managed by Caddy Panel` comment) reverse-proxying to
`https://127.0.0.1:<panel-port>` with `tls_insecure_skip_verify`
for that loopback hop only. The panel login/lockout still applies;
the site is only as exposed as your Caddy listener already is.
An unmanaged site with the same address is never modified
(conflict is reported), and clearing the domain leaves the
managed site in place rather than silently deleting config.

## Caddy admin API — localhost only

The panel reloads Caddy via its admin API
(`CADDY_ADMIN_URL`, default `http://127.0.0.1:2019`). **That API
has no authentication.** Anyone who can reach it owns your Caddy
configuration. Keep it bound to localhost (Caddy's default); do
not add an `admin` global option that exposes it, and do not
port-forward 2019. The panel never proxies or exposes the admin
API — it only talks to it from inside the container.

The one supported exception is
[caddy-admin-guard](https://github.com/AA-2109/caddy-admin-guard):
a TLS + bearer-token proxy running next to Caddy, for panels on a
different host. Set `CADDY_ADMIN_URL=https://<caddy-host>:2020`,
`CADDY_ADMIN_TOKEN`, and pin the guard certificate with
`CADDY_ADMIN_TLS_FINGERPRINT` (`CADDY_ADMIN_INSECURE_TLS=1` skips
verification and is not recommended — a LAN man-in-the-middle
could steal the token). The token is sent only as an
`Authorization: Bearer` header to the configured admin URL, is
never logged, and the UI shows only a "token configured" badge.

**Settings → Caddy admin API** shows the effective URL, token
state, fingerprint, and insecure-TLS flag with their source, and
can override the environment per field. A token saved there is
stored plaintext in the panel state database (mode 0600, like
Pi-hole passwords) because the panel must send it; it is never
rendered back into HTML. Clearing a saved value falls back to
the environment. Saved changes apply immediately, and the card's
Test connection reports unreachable / fingerprint mismatch /
guard-rejected-token (401) distinctly. Anyone with panel access
can repoint the admin URL — the same trust level as editing the
Caddyfile itself — so the panel login remains the front door.

## Filesystem permissions

- The panel runs as the unprivileged `caddypanel` user under a
  hardened systemd unit (`ProtectSystem=strict`,
  `NoNewPrivileges`, capability bounding set empty, write access
  limited to `/etc/caddy` and `/var/lib/caddy-panel`).
- It owns the Caddyfile (mode 664, group `caddy`) and `/etc/caddy`
  is group-writable by `caddypanel` (2775) for atomic replaces.
  Anyone with panel access can therefore change what Caddy serves —
  that's the point of the tool, and why the password matters.
- The state DB (sessions, lockouts, Pi-hole passwords if saved
  via Settings) is mode 0600. The env file is root:`caddypanel`
  0640.
- Config backups and the audit log live in
  `/var/lib/caddy-panel`, owned by `caddypanel`.

## Pi-hole credentials

Each configured Pi-hole's password/app-password (or v5 API
token) is stored in the env file or, if saved via Settings, in the
state DB (0600). Passwords are never rendered back into pages,
never logged, and scrubbed from error messages. The panel sends
each password only to that Pi-hole's configured URL — use an app
password scoped to what you need, and note that config writes
with an app password require `webserver.api.app_sudo=true` on the
Pi-hole (or the main admin password). The Pi-hole API itself is a
LAN service; anyone on the LAN who obtains a password can change
DNS — protect them like the panel password.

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

## Reporting a vulnerability

Please report security issues privately through GitHub's private
vulnerability reporting for this repository (**Security** tab →
**Report a vulnerability**), not in a public issue. Include the
panel version (footer or `VERSION`), install method, affected
page/endpoint, reproduction steps, and impact; redact passwords,
tokens, private keys, and backup archives. This is a homelab
project maintained without a support SLA, but security reports
will be reviewed as promptly as possible and credited if you wish.
