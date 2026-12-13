# Tests — 348 tests (251 unit / 96 component / 1 e2e)

```bash
.venv/bin/pip install pytest pytest-cov
.venv/bin/python -m pytest                 # everything
.venv/bin/python -m pytest tests/unit      # one layer
.venv/bin/python -m pytest --cov=app --cov-report=term-missing
```

## Layers

- **Unit** (`tests/unit/`) — Caddyfile parser/serializer
  round-trips on realistic configs (comments, snippets, matchers,
  env placeholders, unknown directives, heredocs), catalog
  completeness against its checklist, save/backup/rollback logic
  with a fake Caddy client, fake `caddy` binary adapt, Pi-hole
  client v6/v5 against a stub server and fake transports
  (including Teleporter), archive building/manifest/cert
  inclusion-exclusion, auth/session/lockout/settings.
- **Component** (`tests/component/`) — Flask test client wired to
  a stub Caddy admin API and stub Pi-hole (same HTTP stub server):
  login + lockout, CSRF, auth on all routes, dashboard DNS status,
  structured/raw save, validation failure + lint warnings
  (detached port / invalid IPv4 warn but save), reload-rejection
  rollback, history restore, Pi-hole-down-doesn't-block-Caddy-save,
  settings save/test-connection, manual DNS records, both backup
  downloads (archive extracted and verified), Teleporter-down
  error path.
- **E2E** (`tests/e2e/`) — real Caddy binary (from `$CADDY_E2E_BIN`
  or `/tmp/caddy`; skipped when absent): runs Caddy reverse-proxying
  a local backend, adds a site through the panel's save pipeline,
  verifies Caddy serves it, then submits a broken config and
  verifies rejection + untouched running config.

The LXC installer was additionally verified manually in a
debootstrapped Debian 12 rootfs (install → login → idempotent
reinstall → uninstall keep/purge); live systemd start is not
testable in that environment, so the unit is checked with
`systemd-analyze verify` and ShellCheck instead.

Pi-hole behavior is mocked from the documented v6/v5 APIs in the
automated suite. The v6 integration was additionally verified
against a live Pi-hole on 2026-12-12; v5 remains best-effort.
GitHub Actions runs this suite and ShellCheck on pushes and pull
requests (`.github/workflows/tests.yml`).
