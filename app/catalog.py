"""Caddyfile directive catalog: the single source of truth for the panel.

This module is pure data plus small lookup helpers. It drives both the
structured editor (which needs to know, per directive, its arguments and
allowed subdirectives) and the raw reference panel (which needs a one-line
description and an example for everything). Keeping both views fed from
this one structure means they can never drift apart.

Entry shape (every entry, at every depth, is a plain JSON-serializable
dict with exactly these keys)::

    {
        "name":            "reverse_proxy",
        "scope":           "site",            # see "Scopes" below
        "group":           "Handlers",        # UI grouping label
        "description":     "Proxy requests to one or more upstreams.",
        "args": [                             # positional arguments
            {"name": "upstreams", "required": True,
             "placeholder": "<host:port>", "help": "...",
             "repeatable": True},
        ],
        "subdirectives":   [ ...entry dicts... ],
        "contains_scope":  None,              # or "site"/"matcher": the
                                              # block holds entries of
                                              # that scope (handle, route,
                                              # not, snippet, ...)
        "template":        "reverse_proxy <host:port> { ... }",
        "example":         same as template unless a fuller example exists,
        "block_allowed":   True,
        "block_required":  False,
        "pseudo":          False,             # True for editor constructs
                                              # that are not literal
                                              # Caddyfile directives
                                              # (snippet/matcher defs, ...)
    }

Scopes
------
Top-level scopes are ``"global"`` (global options block), ``"site"``
(directives inside a site block) and ``"matcher"`` (request matchers).
Subdirectives carry a dotted scope naming their parent chain, e.g.
``"site.reverse_proxy"`` for ``lb_policy`` and
``"site.reverse_proxy.transport"`` for the HTTP transport options.
Lookups accept a bare parent name too: ``find_entry("reverse_proxy",
"lb_policy")`` and ``entries_for_scope("transport")`` resolve by suffix.
Note that a bare name shared by two parents (``"log"`` exists under both
global and site) matches both; pass the full dotted scope
(``"global.log"`` / ``"site.log"``) to disambiguate.

``CHECKLIST`` lists, per scope, the names that must exist; the test suite
asserts every checklist name resolves via :func:`find_entry`, so removing
or renaming an entry breaks a test instead of silently shrinking the UI.

No imports beyond the standard library (in fact, none at all).
"""

__all__ = [
    "CATALOG",
    "CATALOG_BY_SCOPE",
    "CHECKLIST",
    "SCOPES",
    "GROUPS",
    "catalog_counts",
    "find_entry",
    "entries_for_scope",
    "template_for",
]


# ---------------------------------------------------------------------------
# Construction helpers (private; the data below is built with these so each
# entry stays a one-liner while the resulting dicts are fully explicit).
#
# Argument specs are strings or tuples:
#   "email"                    required argument
#   "matcher?"                 optional argument
#   "upstreams*"               required, repeatable
#   "args?*"                   optional, repeatable
#   ("duration", "30s")        with placeholder/example text
#   ("mode", "off", "help")    with placeholder and help text
# ---------------------------------------------------------------------------

def _arg(spec):
    if isinstance(spec, tuple):
        name = spec[0]
        placeholder = spec[1] if len(spec) > 1 else ""
        help_text = spec[2] if len(spec) > 2 else ""
    else:
        name, placeholder, help_text = spec, "", ""
    repeatable = name.endswith("*")
    if repeatable:
        name = name[:-1]
    required = not name.endswith("?")
    if not required:
        name = name[:-1]
    return {
        "name": name,
        "required": required,
        "placeholder": placeholder or "<%s>" % name,
        "help": help_text,
        "repeatable": repeatable,
    }


def _args_line(args):
    parts = []
    for arg in args:
        text = arg["placeholder"]
        if arg["repeatable"]:
            text += " ..."
        if not arg["required"]:
            text = "[%s]" % text
        parts.append(text)
    return " ".join(parts)


def _e(name, scope, group, description, args=(), subs=(), template=None,
       example=None, block=None, contains=None, pseudo=False):
    """Build one catalog entry dict.

    ``block`` is True (block allowed), False (no block), "required", or
    None to infer: allowed iff the entry has subdirectives or contains a
    scope; required iff it contains a scope and takes no inline form.
    """
    arg_dicts = [_arg(spec) for spec in args]
    sub_dicts = list(subs)
    if block == "required":
        block_allowed, block_required = True, True
    elif block is None:
        block_allowed = bool(sub_dicts or contains)
        block_required = bool(contains)
    else:
        block_allowed, block_required = bool(block), False
    if template is None:
        head = name
        line = _args_line(arg_dicts)
        if line:
            head = "%s %s" % (name, line)
        if sub_dicts:
            inner = sub_dicts[0]["template"].replace("\n", "\n\t")
            template = "%s {\n\t%s\n}" % (head, inner)
        elif contains:
            template = "%s {\n\t# %s directives\n}" % (head, contains)
        else:
            template = head
    return {
        "name": name,
        "scope": scope,
        "group": group,
        "description": description,
        "args": arg_dicts,
        "subdirectives": sub_dicts,
        "contains_scope": contains,
        "template": template,
        "example": example if example is not None else template,
        "block_allowed": block_allowed,
        "block_required": block_required,
        "pseudo": pseudo,
    }


# Shared subdirective builders ------------------------------------------------

def _log_subs(scope):
    """Subdirectives of a ``log`` block (global and site share most)."""
    output = _e(
        "output", scope, "Logging",
        "Where log entries are written (stderr, stdout, discard, file, net).",
        args=[("module", "stderr|stdout|discard|file|net")],
        subs=[
            _e("file", scope + ".output", "Logging",
               "Write to a file, with optional rolling (use as: output file <path>).",
               args=[("filename", "/var/log/caddy/access.log")],
               subs=[
                   _e("roll_size", scope + ".output.file", "Logging",
                      "Roll the log file when it reaches this size.",
                      args=[("size", "100MiB")]),
                   _e("roll_interval", scope + ".output.file", "Logging",
                      "Roll the log file at this interval.",
                      args=[("duration", "24h")]),
                   _e("roll_at", scope + ".output.file", "Logging",
                      "Roll the log file at these times of day.",
                      args=[("times*", "00:00")]),
                   _e("roll_keep", scope + ".output.file", "Logging",
                      "Number of rolled log files to keep.",
                      args=[("count", "10")]),
                   _e("roll_keep_for", scope + ".output.file", "Logging",
                      "How long to keep rolled log files.",
                      args=[("duration", "720h")]),
                   _e("roll_local_time", scope + ".output.file", "Logging",
                      "Use local time in rolled file names instead of UTC."),
                   _e("roll_compression", scope + ".output.file", "Logging",
                      "Compression for rolled files (gzip or none).",
                      args=[("format?", "gzip")]),
                   _e("mode", scope + ".output.file", "Logging",
                      "File mode for the log file, in octal.",
                      args=[("mode", "0644")]),
                   _e("backup_time_format", scope + ".output.file", "Logging",
                      "Time format used in rolled file names.",
                      args=[("format", "2006-01-02T15-04-05.000")]),
               ]),
            _e("net", scope + ".output", "Logging",
               "Write to a network socket (use as: output net <address>).",
               args=[("address", "tcp/localhost:9000")],
               subs=[
                   _e("dial_timeout", scope + ".output.net", "Logging",
                      "Timeout for connecting to the log socket.",
                      args=[("duration", "3s")]),
                   _e("soft_start", scope + ".output.net", "Logging",
                      "Do not fail startup if the log socket is unreachable."),
                   _e("keepalive", scope + ".output.net", "Logging",
                      "Keepalive interval for the log socket connection.",
                      args=[("duration", "30s")]),
               ]),
        ],
        template="output stderr",
        example="output file /var/log/caddy/access.log {\n\troll_size 100MiB\n\troll_keep 10\n}",
    )
    fmt = _e(
        "format", scope, "Logging",
        "Log entry format (json, console, common_log, single_field, filter, append).",
        args=[("module", "json|console|common_log|filter")],
        subs=[
            _e("wrap", scope + ".format", "Logging",
               "Base format a filter wraps (json or console).",
               args=[("module", "json")]),
            _e("fields", scope + ".format", "Logging",
               "Per-field filter operations, one per line: <field> <operation> [args].",
               args=[("field?", "request>headers>Authorization"),
                     ("operation?", "delete|rename|replace|append|ip_mask")],
               block=True,
               template="fields {\n\t<field> delete\n}",
               example="fields {\n\trequest>headers>Authorization delete\n}"),
            _e("time_format", scope + ".format", "Logging",
               "Timestamp format (iso8601, rfc3339, unix_seconds, wall, ...).",
               args=[("format", "iso8601")]),
            _e("time_local", scope + ".format", "Logging",
               "Log timestamps in local time instead of UTC."),
            _e("duration_format", scope + ".format", "Logging",
               "Duration format (seconds, ms, ns, string).",
               args=[("format", "seconds")]),
            _e("level_format", scope + ".format", "Logging",
               "Level format (lower, upper, color).",
               args=[("format", "lower")]),
            _e("name_format", scope + ".format", "Logging",
               "Logger name format (short, full).",
               args=[("format", "short")]),
            _e("common_log", scope + ".format", "Logging",
               "Emit the Apache common log format field (single_field use)."),
        ],
        template="format json",
        example="format filter {\n\twrap json\n\tfields {\n\t\trequest>headers>Authorization delete\n\t}\n}",
    )
    return [
        output,
        fmt,
        _e("level", scope, "Logging",
           "Minimum log level (DEBUG, INFO, WARN, ERROR, PANIC, FATAL).",
           args=[("level", "INFO")]),
        _e("include", scope, "Logging",
           "Only include loggers with these names/prefixes.",
           args=[("names*", "http.log.access")]),
        _e("exclude", scope, "Logging",
           "Exclude loggers with these names/prefixes.",
           args=[("names*", "http.log.access")]),
        _e("sampling", scope, "Logging",
           "Sample (drop) repetitive log entries after the first few per interval.",
           subs=[
               _e("interval", scope + ".sampling", "Logging",
                  "Sampling interval.", args=[("duration", "1s")]),
               _e("first", scope + ".sampling", "Logging",
                  "Entries per interval always kept.",
                  args=[("count", "100")]),
               _e("thereafter", scope + ".sampling", "Logging",
                  "Keep every Nth entry after the first ones.",
                  args=[("count", "100")]),
           ]),
    ]


def _timeouts_subs(scope):
    return [
        _e("read_body", scope, "Timeouts",
           "How long to wait reading the request body (0 = no timeout).",
           args=[("duration", "30s")]),
        _e("read_header", scope, "Timeouts",
           "How long to wait reading request headers.",
           args=[("duration", "10s")]),
        _e("write", scope, "Timeouts",
           "How long to wait writing the response.",
           args=[("duration", "30s")]),
        _e("idle", scope, "Timeouts",
           "How long idle keep-alive connections stay open.",
           args=[("duration", "2m")]),
    ]


def _trusted_proxies_subs(scope):
    """trusted_proxies / trusted_proxies_strict / client_ip_headers trio."""
    return [
        _e("trusted_proxies", scope, "Client IP",
           "Ranges trusted to supply client-IP headers (static ranges or private_ranges).",
           args=[("module", "static|private_ranges"),
                 ("ranges?*", "192.168.0.0/16",
                  "CIDR ranges, for the static module")],
           subs=[
               _e("static", scope + ".trusted_proxies", "Client IP",
                  "Static list of trusted CIDR ranges.",
                  args=[("ranges*", "192.168.0.0/16")]),
               _e("private_ranges", scope + ".trusted_proxies", "Client IP",
                  "Trust all private (RFC 1918 / loopback / link-local) ranges."),
           ],
           template="trusted_proxies static <ranges...>",
           example="trusted_proxies static 192.168.0.0/16 10.0.0.0/8"),
        _e("trusted_proxies_strict", scope, "Client IP",
           "Only trust client-IP headers if every hop in the chain is trusted."),
        _e("client_ip_headers", scope, "Client IP",
           "Headers read (in order) for the real client IP from trusted proxies.",
           args=[("headers*", "X-Forwarded-For")]),
    ]


def _response_matcher_entry(scope):
    """Pseudo-entry for an @name response matcher definition block."""
    return _e(
        "response_matcher", scope, "Response matching",
        "Define a named response matcher (@name { status ...; header ... }) "
        "for handle_response / intercept.",
        args=[("name", "@name")],
        subs=[
            _e("status", scope + ".response_matcher", "Response matching",
               "Match these response status codes (exact or e.g. 5xx).",
               args=[("codes*", "200|5xx")]),
            _e("header", scope + ".response_matcher", "Response matching",
               "Match a response header value (exact, * wildcard, or empty).",
               args=[("field", "Content-Type"), ("values?*", "text/html")]),
        ],
        template="@<name> {\n\tstatus <code>\n}",
        example="@ok {\n\tstatus 2xx\n}",
        pseudo=True,
    )


# ---------------------------------------------------------------------------
# Global options (the leading { ... } block)
# ---------------------------------------------------------------------------

_GLOBAL = [
    _e("global_block", "global", "Definitions",
       "The global options block itself; must be the first block in the file.",
       contains="global", pseudo=True,
       template="{\n\t# global options\n}"),
    _e("debug", "global", "General",
       "Enable debug logging (verbose; not for production)."),
    _e("email", "global", "ACME & TLS",
       "Email address for the ACME account (certificate expiry notices).",
       args=[("email", "you@example.com")]),
    _e("acme_ca", "global", "ACME & TLS",
       "ACME CA directory URL (default: Let's Encrypt production).",
       args=[("url", "https://acme-staging-v02.api.letsencrypt.org/directory")]),
    _e("acme_ca_root", "global", "ACME & TLS",
       "PEM file with the root CA cert used to verify the ACME CA endpoint.",
       args=[("path", "/path/to/ca-root.pem")]),
    _e("acme_eab", "global", "ACME & TLS",
       "External Account Binding credentials for the ACME account.",
       subs=[
           _e("key_id", "global.acme_eab", "ACME & TLS",
              "EAB key identifier.", args=[("key_id", "<key-id>")]),
           _e("mac_key", "global.acme_eab", "ACME & TLS",
              "EAB MAC key (base64url).", args=[("mac_key", "<mac-key>")]),
       ]),
    _e("acme_dns", "global", "ACME & TLS",
       "DNS provider module for DNS-01 challenges (plugin-provided).",
       args=[("provider", "cloudflare"), ("credentials?*", "<api-token>")]),
    _e("cert_issuer", "global", "ACME & TLS",
       "Certificate issuer module (acme, zerossl, internal, or a plugin).",
       args=[("issuer", "acme|zerossl|internal")],
       subs=[
           _e("ca", "global.cert_issuer", "ACME & TLS",
              "ACME CA directory URL for this issuer.",
              args=[("url", "https://acme-v02.api.letsencrypt.org/directory")]),
           _e("ca_root", "global.cert_issuer", "ACME & TLS",
              "PEM root CA file for verifying the ACME endpoint.",
              args=[("path", "/path/to/ca-root.pem")]),
           _e("email", "global.cert_issuer", "ACME & TLS",
              "ACME account email for this issuer.",
              args=[("email", "you@example.com")]),
           _e("acme_eab", "global.cert_issuer", "ACME & TLS",
              "External Account Binding for this issuer (key_id / mac_key).",
              subs=[
                  _e("key_id", "global.cert_issuer.acme_eab", "ACME & TLS",
                     "EAB key identifier.", args=[("key_id", "<key-id>")]),
                  _e("mac_key", "global.cert_issuer.acme_eab", "ACME & TLS",
                     "EAB MAC key (base64url).",
                     args=[("mac_key", "<mac-key>")]),
              ]),
           _e("dns", "global.cert_issuer", "ACME & TLS",
              "DNS provider for DNS-01 challenges with this issuer.",
              args=[("provider", "cloudflare"),
                    ("credentials?*", "<api-token>")]),
           _e("propagation_timeout", "global.cert_issuer", "ACME & TLS",
              "How long to wait for DNS challenge propagation.",
              args=[("duration", "2m")]),
           _e("propagation_delay", "global.cert_issuer", "ACME & TLS",
              "Delay before checking DNS challenge propagation.",
              args=[("duration", "30s")]),
           _e("resolvers", "global.cert_issuer", "ACME & TLS",
              "DNS resolvers used for propagation checks.",
              args=[("resolvers*", "1.1.1.1")]),
           _e("dns_ttl", "global.cert_issuer", "ACME & TLS",
              "TTL for DNS challenge records.", args=[("duration", "60s")]),
           _e("trusted_roots", "global.cert_issuer", "ACME & TLS",
              "PEM files of root CAs trusted for this issuer (internal).",
              args=[("paths*", "/path/to/root.pem")]),
           _e("lifetime", "global.cert_issuer", "ACME & TLS",
              "Certificate lifetime (internal issuer).",
              args=[("duration", "12h")]),
           _e("sign_with_root", "global.cert_issuer", "ACME & TLS",
              "Sign leaf certs directly with the root (internal issuer)."),
       ]),
    _e("key_type", "global", "ACME & TLS",
       "Private key type for certificates (ed25519, p256, p384, rsa2048, rsa4096).",
       args=[("type", "p256")]),
    _e("auto_https", "global", "ACME & TLS",
       "Automatic HTTPS mode: off, disable_redirects, disable_certs, ignore_loaded_certs.",
       args=[("mode", "off|disable_redirects|disable_certs|ignore_loaded_certs")]),
    _e("admin", "global", "Admin & Storage",
       "Admin API endpoint (default localhost:2019); 'off' disables it.",
       args=[("listen?", "localhost:2019|off")],
       subs=[
           _e("origins", "global.admin", "Admin & Storage",
              "Allowed Origin header values for admin API requests.",
              args=[("origins*", "localhost:2019")]),
           _e("enforce_origin", "global.admin", "Admin & Storage",
              "Reject admin requests whose Origin is not in origins."),
           _e("config", "global.admin", "Admin & Storage",
              "Admin config handling options.",
              subs=[
                  _e("persist", "global.admin.config", "Admin & Storage",
                     "Persist the running config to storage (on/off).",
                     args=[("value?", "on|off")]),
              ]),
           _e("identity", "global.admin", "Admin & Storage",
              "Admin identity (client certificate) requirements.",
              subs=[
                  _e("identifiers", "global.admin.identity", "Admin & Storage",
                     "Accepted client-certificate identifiers.",
                     args=[("identifiers*", "<identifier>")]),
                  _e("issuers", "global.admin.identity", "Admin & Storage",
                     "Accepted client-certificate issuers.",
                     args=[("issuers*", "<issuer>")]),
              ]),
       ],
       template="admin [<listen>]",
       example="admin localhost:2019 {\n\torigins localhost:2019\n\tenforce_origin\n}"),
    _e("persist_config", "global", "Admin & Storage",
       "Persist the running config to storage; 'off' disables (default on).",
       args=[("value?", "off")]),
    _e("storage", "global", "Admin & Storage",
       "Storage module for certificates and state (default: file_system).",
       args=[("module", "file_system")],
       subs=[
           _e("file_system", "global.storage", "Admin & Storage",
              "Local filesystem storage (use as: storage file_system { root ... }).",
              subs=[
                  _e("root", "global.storage.file_system", "Admin & Storage",
                     "Root directory for stored data.",
                     args=[("path", "/var/lib/caddy")]),
              ]),
           _e("root", "global.storage", "Admin & Storage",
              "Root directory (shortcut when using file_system storage).",
              args=[("path", "/var/lib/caddy")]),
       ],
       template="storage file_system {\n\troot <path>\n}",
       example="storage file_system {\n\troot /var/lib/caddy\n}"),
    _e("servers", "global", "Servers & Networking",
       "HTTP server options, optionally for one listener address only.",
       args=[("listener_address?", ":443")],
       subs=[
           _e("listener_wrappers", "global.servers", "Servers & Networking",
              "Listener wrapper modules, applied in order (http_redirect, proxy_protocol, tls).",
              subs=[
                  _e("http_redirect", "global.servers.listener_wrappers",
                     "Servers & Networking",
                     "Redirect plain HTTP to HTTPS before TLS (for combined listeners)."),
                  _e("proxy_protocol", "global.servers.listener_wrappers",
                     "Servers & Networking",
                     "Accept the PROXY protocol from a load balancer.",
                     subs=[
                         _e("timeout", "global.servers.listener_wrappers.proxy_protocol",
                            "Servers & Networking",
                            "Timeout reading the PROXY header.",
                            args=[("duration", "5s")]),
                         _e("allow", "global.servers.listener_wrappers.proxy_protocol",
                            "Servers & Networking",
                            "CIDR ranges allowed to send PROXY headers.",
                            args=[("ranges*", "10.0.0.0/8")]),
                     ]),
                  _e("tls", "global.servers.listener_wrappers",
                     "Servers & Networking",
                     "TLS listener wrapper (terminates TLS)."),
              ]),
           _e("timeouts", "global.servers", "Servers & Networking",
              "Server timeouts for this listener.",
              subs=_timeouts_subs("global.servers.timeouts")),
           _e("max_header_size", "global.servers", "Servers & Networking",
              "Maximum request header size.",
              args=[("size", "1MB")]),
           _e("enable_full_duplex", "global.servers", "Servers & Networking",
              "Allow reading the request body while writing the response (HTTP/1)."),
           _e("log_credentials", "global.servers", "Servers & Networking",
              "Do not redact credentials (Authorization etc.) in access logs."),
           _e("protocols", "global.servers", "Servers & Networking",
              "Enabled HTTP versions (h1, h2, h2c, h3).",
              args=[("protocols*", "h1|h2|h3")]),
           _e("strict_sni_host", "global.servers", "Servers & Networking",
              "Require the TLS SNI to match the Host header / site address."),
           _e("keepalive_interval", "global.servers", "Servers & Networking",
              "TCP keepalive interval for client connections.",
              args=[("duration", "15s")]),
       ] + _trusted_proxies_subs("global.servers")),
    _e("grace_period", "global", "Servers & Networking",
       "How long to wait for connections to drain on shutdown/reload.",
       args=[("duration", "30s")]),
    _e("on_demand_tls", "global", "ACME & TLS",
       "On-demand TLS: obtain certificates during the TLS handshake.",
       subs=[
           _e("ask", "global.on_demand_tls", "ACME & TLS",
              "URL asked (GET ?domain=) whether a certificate may be issued.",
              args=[("url", "http://localhost:9123/ask")]),
           _e("interval", "global.on_demand_tls", "ACME & TLS",
              "Rate-limit interval for on-demand issuance.",
              args=[("duration", "2m")]),
           _e("burst", "global.on_demand_tls", "ACME & TLS",
              "Max certificates issued per interval.",
              args=[("count", "5")]),
       ]),
    _e("local_certs", "global", "ACME & TLS",
       "Use locally-trusted certificates (internal CA) for all sites."),
    _e("skip_install_trust", "global", "ACME & TLS",
       "Do not install the local CA root into the system trust store."),
    _e("ocsp_stapling", "global", "ACME & TLS",
       "OCSP stapling; 'off' disables it.",
       args=[("value?", "off")]),
    _e("preferred_chains", "global", "ACME & TLS",
       "Preferred certificate chain selection from the CA.",
       subs=[
           _e("smallest", "global.preferred_chains", "ACME & TLS",
              "Prefer the smallest chain."),
           _e("root_common_name", "global.preferred_chains", "ACME & TLS",
              "Prefer chains whose root has one of these common names.",
              args=[("names*", "ISRG Root X1")]),
           _e("any_common_name", "global.preferred_chains", "ACME & TLS",
              "Prefer chains where any cert has one of these common names.",
              args=[("names*", "<common-name>")]),
       ]),
    _e("renew_interval", "global", "ACME & TLS",
       "How often to check certificates for renewal.",
       args=[("duration", "10m")]),
    _e("default_bind", "global", "Servers & Networking",
       "Default bind addresses for sites without an explicit bind.",
       args=[("addresses*", "0.0.0.0")]),
    _e("order", "global", "Ordering & Cache",
       "Reorder a directive relative to another (first/last/before/after).",
       args=[("directive", "reverse_proxy"),
             ("position", "first|last|before|after"),
             ("reference?", "file_server")],
       example="order cache before rewrite"),
    _e("log", "global", "Logging & Observability",
       "Configure a logger; optionally named (default logger if unnamed).",
       args=[("name?", "default")],
       subs=_log_subs("global.log"),
       template="log {\n\toutput stderr\n\tformat json\n}",
       example="log {\n\toutput file /var/log/caddy/caddy.log\n\tlevel INFO\n}"),
    _e("metrics", "global", "Logging & Observability",
       "Prometheus metrics options.",
       subs=[
           _e("per_host", "global.metrics", "Logging & Observability",
              "Label metrics per host (can explode cardinality)."),
           _e("observe_catchall", "global.metrics", "Logging & Observability",
              "Observe requests that match no site in metrics."),
       ],
       template="metrics {\n\tper_host\n}"),
    _e("pki", "global", "PKI & Events",
       "Internal PKI: certificate authorities for local/internal TLS.",
       subs=[
           _e("ca", "global.pki", "PKI & Events",
              "Define a CA; optional ID (default: local).",
              args=[("id?", "local")],
              subs=[
                  _e("name", "global.pki.ca", "PKI & Events",
                     "Human-readable CA name.",
                     args=[("name", "My Local CA")]),
                  _e("root_common_name", "global.pki.ca", "PKI & Events",
                     "Common name for the root certificate.",
                     args=[("name", "My Root CA")]),
                  _e("intermediate_common_name", "global.pki.ca", "PKI & Events",
                     "Common name for the intermediate certificate.",
                     args=[("name", "My Intermediate CA")]),
                  _e("root", "global.pki.ca", "PKI & Events",
                     "Bring your own root certificate and key.",
                     subs=[
                         _e("cert", "global.pki.ca.root", "PKI & Events",
                            "Root certificate file (PEM).",
                            args=[("path", "/path/to/root.crt")]),
                         _e("key", "global.pki.ca.root", "PKI & Events",
                            "Root private key file (PEM).",
                            args=[("path", "/path/to/root.key")]),
                         _e("format", "global.pki.ca.root", "PKI & Events",
                            "Certificate/key format (pem).",
                            args=[("format", "pem")]),
                     ]),
                  _e("intermediate", "global.pki.ca", "PKI & Events",
                     "Bring your own intermediate certificate and key.",
                     subs=[
                         _e("cert", "global.pki.ca.intermediate", "PKI & Events",
                            "Intermediate certificate file (PEM).",
                            args=[("path", "/path/to/intermediate.crt")]),
                         _e("key", "global.pki.ca.intermediate", "PKI & Events",
                            "Intermediate private key file (PEM).",
                            args=[("path", "/path/to/intermediate.key")]),
                         _e("format", "global.pki.ca.intermediate", "PKI & Events",
                            "Certificate/key format (pem).",
                            args=[("format", "pem")]),
                     ]),
                  _e("install_trust", "global.pki.ca", "PKI & Events",
                     "Install the root into the system trust store (true/false).",
                     args=[("value?", "true|false")]),
              ]),
       ]),
    _e("events", "global", "PKI & Events",
       "Event handlers: run a handler module when an event fires.",
       subs=[
           _e("on", "global.events", "PKI & Events",
              "Handle an event (e.g. cert_obtained, tls_handshake) with a handler module.",
              args=[("event", "cert_obtained"), ("handler", "exec"),
                    ("handler_args?*", "<args>")],
              block=True,
              template="on <event> <handler> [<args...>]",
              example="on cert_obtained exec /usr/local/bin/notify.sh"),
       ]),
    _e("cache", "global", "Ordering & Cache",
       "HTTP response cache (plugin-provided, e.g. Souin/caddy-cache, if installed).",
       subs=[
           _e("ttl", "global.cache", "Ordering & Cache",
              "Default cache TTL.", args=[("duration", "120s")]),
           _e("stale", "global.cache", "Ordering & Cache",
              "How long stale responses may be served.",
              args=[("duration", "60s")]),
           _e("mode", "global.cache", "Ordering & Cache",
              "Cache mode (bypass, strict, ...; plugin-specific).",
              args=[("mode", "strict")]),
           _e("default_cache_control", "global.cache", "Ordering & Cache",
              "Default Cache-Control header applied to cached responses.",
              args=[("value", "public, max-age=120")]),
           _e("allowed_http_verbs", "global.cache", "Ordering & Cache",
              "HTTP methods eligible for caching.",
              args=[("verbs*", "GET")]),
           _e("api", "global.cache", "Ordering & Cache",
              "Cache management API options (plugin-specific).",
              subs=[
                  _e("souin", "global.cache.api", "Ordering & Cache",
                     "Enable the Souin cache API.",
                     subs=[
                         _e("basepath", "global.cache.api.souin",
                            "Ordering & Cache",
                            "Base path of the cache API.",
                            args=[("path", "/souin-api")]),
                     ]),
              ]),
           _e("key", "global.cache", "Ordering & Cache",
              "Cache key template (plugin-specific).",
              subs=[
                  _e("template", "global.cache.key", "Ordering & Cache",
                     "Template used to build cache keys.",
                     args=[("template", "{http.request.host}{http.request.uri}")]),
              ]),
           _e("log_level", "global.cache", "Ordering & Cache",
              "Cache plugin log level.", args=[("level", "INFO")]),
           _e("prometheus", "global.cache", "Ordering & Cache",
              "Expose cache metrics to Prometheus (plugin-specific)."),
       ]),
    _e("http_port", "global", "Servers & Networking",
       "Port for HTTP (redirect / ACME challenge) listeners.",
       args=[("port", "80")]),
    _e("https_port", "global", "Servers & Networking",
       "Port for HTTPS listeners.", args=[("port", "443")]),
    _e("default_sni", "global", "Servers & Networking",
       "Default SNI name when a client sends none.",
       args=[("name", "example.com")]),
]


# ---------------------------------------------------------------------------
# Site directives (inside a site block; most accept an optional matcher as
# first argument, written @name, which the args list calls "matcher")
# ---------------------------------------------------------------------------

def _transport_http_subs():
    scope = "site.reverse_proxy.transport"
    return [
        _e("dial_timeout", scope, "Transport (HTTP)",
           "Timeout for connecting to the upstream.",
           args=[("duration", "30s")]),
        _e("dial_fallback_delay", scope, "Transport (HTTP)",
           "Delay before trying the next address family (Happy Eyeballs).",
           args=[("duration", "300ms")]),
        _e("response_header_timeout", scope, "Transport (HTTP)",
           "Timeout waiting for upstream response headers.",
           args=[("duration", "30s")]),
        _e("expect_continue_timeout", scope, "Transport (HTTP)",
           "Timeout waiting for 100 Continue from the upstream.",
           args=[("duration", "1s")]),
        _e("max_conns_per_host", scope, "Transport (HTTP)",
           "Maximum simultaneous connections per upstream host (0 = unlimited).",
           args=[("count", "0")]),
        _e("tls", scope, "Transport (HTTP)",
           "Enable TLS to the upstream (implied by https:// upstreams)."),
        _e("tls_insecure_skip_verify", scope, "Transport (HTTP)",
           "Do not verify the upstream TLS certificate (insecure)."),
        _e("tls_trusted_ca_certs", scope, "Transport (HTTP)",
           "PEM files of CAs trusted for upstream certificates.",
           args=[("paths*", "/path/to/ca.pem")]),
        _e("tls_client_auth", scope, "Transport (HTTP)",
           "Client certificate presented to the upstream (mTLS).",
           args=[("cert_file?", "/path/to/client.crt"),
                 ("key_file?", "/path/to/client.key")],
           subs=[
               _e("cert", scope + ".tls_client_auth", "Transport (HTTP)",
                  "Client certificate file (PEM).",
                  args=[("path", "/path/to/client.crt")]),
               _e("key", scope + ".tls_client_auth", "Transport (HTTP)",
                  "Client private key file (PEM).",
                  args=[("path", "/path/to/client.key")]),
           ]),
        _e("tls_renegotiation", scope, "Transport (HTTP)",
           "TLS renegotiation level (never, once, freely).",
           args=[("level", "never|once|freely")]),
        _e("tls_except_ports", scope, "Transport (HTTP)",
           "Ports exempt from upstream TLS even for https upstreams.",
           args=[("ports*", "80")]),
        _e("tls_curves", scope, "Transport (HTTP)",
           "TLS curves offered to the upstream, in preference order.",
           args=[("curves*", "x25519|p256|p384|p521")]),
        _e("tls_timeout", scope, "Transport (HTTP)",
           "Timeout for the upstream TLS handshake.",
           args=[("duration", "10s")]),
        _e("tls_server_name", scope, "Transport (HTTP)",
           "Server name (SNI) sent to the upstream.",
           args=[("name", "upstream.example.com")]),
        _e("keepalive", scope, "Transport (HTTP)",
           "Keepalive duration for upstream connections; 'off' disables.",
           args=[("duration", "2m|off")]),
        _e("keepalive_idle_conns", scope, "Transport (HTTP)",
           "Max idle keepalive connections across all upstreams.",
           args=[("count", "0")]),
        _e("keepalive_idle_conns_per_host", scope, "Transport (HTTP)",
           "Max idle keepalive connections per upstream host.",
           args=[("count", "2")]),
        _e("keepalive_interval", scope, "Transport (HTTP)",
           "TCP keepalive probe interval for upstream connections.",
           args=[("duration", "30s")]),
        _e("compression", scope, "Transport (HTTP)",
           "Request compression from the upstream; 'off' disables.",
           args=[("value?", "off")]),
        _e("max_idle_conns", scope, "Transport (HTTP)",
           "Maximum idle connections across all upstreams.",
           args=[("count", "0")]),
        _e("max_idle_conns_per_host", scope, "Transport (HTTP)",
           "Maximum idle connections per upstream host.",
           args=[("count", "2")]),
        _e("idle_timeout", scope, "Transport (HTTP)",
           "How long idle upstream connections are kept.",
           args=[("duration", "90s")]),
        _e("read_buffer", scope, "Transport (HTTP)",
           "Read buffer size for upstream connections.",
           args=[("size", "4KB")]),
        _e("write_buffer", scope, "Transport (HTTP)",
           "Write buffer size for upstream connections.",
           args=[("size", "4KB")]),
        _e("read_timeout", scope, "Transport (HTTP)",
           "Timeout reading from the upstream.",
           args=[("duration", "30s")]),
        _e("write_timeout", scope, "Transport (HTTP)",
           "Timeout writing to the upstream.",
           args=[("duration", "30s")]),
        _e("local_address", scope, "Transport (HTTP)",
           "Local address to bind when dialing upstreams.",
           args=[("address", "192.168.1.10")]),
        _e("resolver", scope, "Transport (HTTP)",
           "Custom DNS resolver for upstream hostnames.",
           subs=[
               _e("addresses", scope + ".resolver", "Transport (HTTP)",
                  "Resolver addresses.", args=[("addresses*", "1.1.1.1")]),
               _e("dial_timeout", scope + ".resolver", "Transport (HTTP)",
                  "Timeout dialing the resolver.",
                  args=[("duration", "5s")]),
               _e("dial_fallback_delay", scope + ".resolver",
                  "Transport (HTTP)",
                  "Happy Eyeballs fallback delay for the resolver.",
                  args=[("duration", "300ms")]),
           ]),
        _e("proxy", scope, "Transport (HTTP)",
           "Forward proxy URL used to reach upstreams.",
           args=[("url", "http://proxy.example.com:8080")]),
        _e("versions", scope, "Transport (HTTP)",
           "HTTP versions offered to the upstream (1.1, 2, h2c).",
           args=[("versions*", "1.1|2|h2c")]),
        _e("network_proxy", scope, "Transport (HTTP)",
           "Network proxy module for dialing upstreams (plugin-provided).",
           args=[("module", "<module>")], block=True),
    ]


def _reverse_proxy_entry():
    scope = "site.reverse_proxy"
    transport = _e(
        "transport", scope, "Reverse proxy",
        "Transport to the upstream (http by default, or fastcgi).",
        args=[("protocol?", "http|fastcgi")],
        subs=_transport_http_subs() + [
            _e("fastcgi", scope + ".transport", "Transport (FastCGI)",
               "FastCGI transport options (use as: transport fastcgi { ... }).",
               subs=[
                   _e("root", scope + ".transport.fastcgi",
                      "Transport (FastCGI)",
                      "Document root passed to the FastCGI upstream.",
                      args=[("path", "/var/www/html")]),
                   _e("split", scope + ".transport.fastcgi",
                      "Transport (FastCGI)",
                      "Split path into script + path info at this substring.",
                      args=[("split", ".php")]),
                   _e("env", scope + ".transport.fastcgi",
                      "Transport (FastCGI)",
                      "Extra FastCGI environment variable.",
                      args=[("name", "KEY"), ("value", "value")]),
                   _e("dial_timeout", scope + ".transport.fastcgi",
                      "Transport (FastCGI)",
                      "Timeout connecting to the FastCGI upstream.",
                      args=[("duration", "3s")]),
                   _e("read_timeout", scope + ".transport.fastcgi",
                      "Transport (FastCGI)",
                      "Timeout reading from the FastCGI upstream.",
                      args=[("duration", "30s")]),
                   _e("write_timeout", scope + ".transport.fastcgi",
                      "Transport (FastCGI)",
                      "Timeout writing to the FastCGI upstream.",
                      args=[("duration", "30s")]),
                   _e("capture_stderr", scope + ".transport.fastcgi",
                      "Transport (FastCGI)",
                      "Capture FastCGI stderr into the log."),
                   _e("resolve_root_symlink", scope + ".transport.fastcgi",
                      "Transport (FastCGI)",
                      "Resolve symlinks in the document root."),
               ]),
        ],
        template="transport http {\n\tdial_timeout <duration>\n}",
        example="transport http {\n\ttls_insecure_skip_verify\n\tdial_timeout 5s\n}",
    )
    dynamic = _e(
        "dynamic", scope, "Reverse proxy",
        "Dynamic upstreams discovered at runtime (DNS A/AAAA or SRV).",
        args=[("source", "a|srv")],
        subs=[
            _e("a", scope + ".dynamic", "Reverse proxy",
               "Upstreams from DNS A/AAAA records (use as: dynamic a <name> <port>).",
               args=[("name?", "backend.example.com"), ("port?", "8080")],
               subs=[
                   _e("name", scope + ".dynamic.a", "Reverse proxy",
                      "Hostname to resolve.", args=[("name", "backend.example.com")]),
                   _e("port", scope + ".dynamic.a", "Reverse proxy",
                      "Port for resolved upstreams.", args=[("port", "8080")]),
                   _e("refresh", scope + ".dynamic.a", "Reverse proxy",
                      "How often to re-resolve.", args=[("duration", "1m")]),
                   _e("versions", scope + ".dynamic.a", "Reverse proxy",
                      "IP versions to use (ipv4, ipv6).",
                      args=[("versions*", "ipv4|ipv6")]),
                   _e("dial_timeout", scope + ".dynamic.a", "Reverse proxy",
                      "DNS dial timeout.", args=[("duration", "5s")]),
                   _e("dial_fallback_delay", scope + ".dynamic.a",
                      "Reverse proxy", "DNS Happy Eyeballs fallback delay.",
                      args=[("duration", "300ms")]),
                   _e("fallback", scope + ".dynamic.a", "Reverse proxy",
                      "Fallback upstream source if resolution fails.",
                      args=[("source", "a|srv")], block=True),
               ]),
            _e("srv", scope + ".dynamic", "Reverse proxy",
               "Upstreams from DNS SRV records (use as: dynamic srv <name>).",
               args=[("name?", "_http._tcp.example.com")],
               subs=[
                   _e("name", scope + ".dynamic.srv", "Reverse proxy",
                      "SRV record name to resolve.",
                      args=[("name", "_http._tcp.example.com")]),
                   _e("refresh", scope + ".dynamic.srv", "Reverse proxy",
                      "How often to re-resolve.", args=[("duration", "1m")]),
                   _e("dial_timeout", scope + ".dynamic.srv", "Reverse proxy",
                      "DNS dial timeout.", args=[("duration", "5s")]),
                   _e("dial_fallback_delay", scope + ".dynamic.srv",
                      "Reverse proxy", "DNS Happy Eyeballs fallback delay.",
                      args=[("duration", "300ms")]),
                   _e("fallback", scope + ".dynamic.srv", "Reverse proxy",
                      "Fallback upstream source if resolution fails.",
                      args=[("source", "a|srv")], block=True),
               ]),
            _e("refresh", scope + ".dynamic", "Reverse proxy",
               "How often dynamic upstreams are refreshed.",
               args=[("duration", "1m")]),
            _e("versions", scope + ".dynamic", "Reverse proxy",
               "IP versions for dynamic upstreams (ipv4, ipv6).",
               args=[("versions*", "ipv4|ipv6")]),
            _e("dial_timeout", scope + ".dynamic", "Reverse proxy",
               "DNS dial timeout for dynamic upstreams.",
               args=[("duration", "5s")]),
            _e("dial_fallback_delay", scope + ".dynamic", "Reverse proxy",
               "DNS Happy Eyeballs fallback delay.",
               args=[("duration", "300ms")]),
        ],
        template="dynamic a <name> <port>",
        example="dynamic a backend.example.com 8080 {\n\trefresh 30s\n}",
    )
    subs = [
        _e("lb_policy", scope, "Reverse proxy",
           "Load-balancing policy (random, round_robin, least_conn, first, "
           "ip_hash, uri_hash, header, cookie, query, client_ip_hash, ...).",
           args=[("policy", "round_robin"),
                 ("value?", "<header/cookie/query name>")],
           subs=[
               _e("header", scope + ".lb_policy", "Reverse proxy",
                  "Hash on this request header (use as: lb_policy header <name>).",
                  args=[("name", "X-Session-Id")]),
               _e("cookie", scope + ".lb_policy", "Reverse proxy",
                  "Sticky sessions via cookie (use as: lb_policy cookie [<name> [<secret>]]).",
                  args=[("name?", "lb"), ("secret?", "<secret>")]),
               _e("query", scope + ".lb_policy", "Reverse proxy",
                  "Hash on this query parameter (use as: lb_policy query <key>).",
                  args=[("key", "session")]),
           ],
           template="lb_policy <policy>",
           example="lb_policy round_robin"),
        _e("lb_retries", scope, "Reverse proxy",
           "Number of retries to other upstreams on failure (0 = try all).",
           args=[("count", "3")]),
        _e("lb_try_duration", scope, "Reverse proxy",
           "How long to keep retrying upstreams before giving up.",
           args=[("duration", "5s")]),
        _e("lb_try_interval", scope, "Reverse proxy",
           "Interval between upstream retry attempts.",
           args=[("duration", "250ms")]),
        _e("health_uri", scope, "Reverse proxy",
           "URI for active health checks (enables them).",
           args=[("uri", "/healthz")]),
        _e("health_port", scope, "Reverse proxy",
           "Port for active health checks (default: upstream port).",
           args=[("port", "8080")]),
        _e("health_interval", scope, "Reverse proxy",
           "Interval between active health checks.",
           args=[("duration", "30s")]),
        _e("health_timeout", scope, "Reverse proxy",
           "Timeout for an active health check.",
           args=[("duration", "5s")]),
        _e("health_status", scope, "Reverse proxy",
           "Expected health-check status code (exact or e.g. 2xx).",
           args=[("status", "200|2xx")]),
        _e("health_body", scope, "Reverse proxy",
           "Substring/regexp the health-check body must match.",
           args=[("pattern", "OK")]),
        _e("health_headers", scope, "Reverse proxy",
           "Headers sent with active health checks, one per line.",
           args=[("field?", "Host"), ("values?*", "example.com")],
           block=True,
           template="health_headers {\n\t<field> <value>\n}",
           example="health_headers {\n\tHost example.com\n}"),
        _e("health_follow_redirects", scope, "Reverse proxy",
           "Follow redirects during active health checks."),
        _e("health_method", scope, "Reverse proxy",
           "HTTP method for active health checks (default GET).",
           args=[("method", "GET|HEAD")]),
        _e("health_passes", scope, "Reverse proxy",
           "Consecutive health-check passes to mark an upstream healthy.",
           args=[("count", "1")]),
        _e("health_fails", scope, "Reverse proxy",
           "Consecutive health-check failures to mark an upstream unhealthy.",
           args=[("count", "1")]),
        _e("header_up", scope, "Reverse proxy",
           "Set/add/remove a request header sent upstream (+add, -remove, plain set).",
           args=[("field", "X-Real-IP"), ("value?", "{remote_host}")],
           example="header_up X-Real-IP {remote_host}"),
        _e("header_down", scope, "Reverse proxy",
           "Set/add/remove a response header from the upstream (+add, -remove, plain set).",
           args=[("field", "Server"), ("value?", "Caddy")],
           example="header_down -Server"),
        transport,
        _e("flush_interval", scope, "Reverse proxy",
           "How often to flush the response to the client (-1 = immediately).",
           args=[("duration", "-1|100ms")]),
        _e("buffer_requests", scope, "Reverse proxy",
           "Buffer the whole request body before proxying (enables retries)."),
        _e("buffer_responses", scope, "Reverse proxy",
           "Buffer the whole upstream response before sending it."),
        _e("max_buffer_size", scope, "Reverse proxy",
           "Maximum size of buffered request/response bodies.",
           args=[("size", "10MB")]),
        _e("replace_status", scope, "Reverse proxy",
           "Replace the upstream status code (optionally only for a response matcher).",
           args=[("matcher?", "@name"), ("status", "200")],
           example="replace_status @ok 200"),
        _e("handle_response", scope, "Reverse proxy",
           "Handle matching upstream responses with site directives instead of passing them through.",
           args=[("matcher?", "@name")],
           contains="site",
           template="handle_response [<@matcher>] {\n\t# site directives\n}",
           example="handle_response @error {\n\trespond \"upstream error\" 502\n}"),
        _response_matcher_entry(scope),
        dynamic,
        _e("method", scope, "Reverse proxy",
           "Override the HTTP method sent to the upstream.",
           args=[("method", "GET")]),
        _e("rewrite", scope, "Reverse proxy",
           "Rewrite the request URI before proxying.",
           args=[("to", "/api{uri}")]),
    ] + _trusted_proxies_subs(scope)
    return _e(
        "reverse_proxy", "site", "Handlers",
        "Proxy requests to one or more upstreams, with load balancing and health checks.",
        args=[("matcher?", "@matcher"),
              ("upstreams*", "localhost:8080",
               "Upstream addresses, optionally scheme://host:port")],
        subs=subs,
        template="reverse_proxy [<@matcher>] <upstreams...>",
        example="reverse_proxy localhost:8080 {\n\theader_up X-Real-IP {remote_host}\n\tlb_policy round_robin\n}",
    )


def _basic_auth_entry(name):
    scope = "site." + name
    return _e(
        name, "site", "Security & Auth",
        "HTTP Basic authentication; block lines are '<username> <hashed_password>' "
        "(hash with: caddy hash-password).",
        args=[("matcher?", "@matcher"), ("username?", "alice"),
              ("hashed_password?", "$2a$14$...")],
        subs=[
            _e("hash", scope, "Security & Auth",
               "Password hash algorithm (bcrypt or argon2id).",
               args=[("algorithm", "bcrypt|argon2id")]),
            _e("realm", scope, "Security & Auth",
               "Authentication realm shown by browsers.",
               args=[("realm", "Restricted")]),
        ],
        template="%s {\n\t<username> <hashed_password>\n}" % name,
        example="%s {\n\talice $2a$14$Zkx19XLiW6VYouLHR5NmfOFU0z2GTNmpkT/5qqR7hx4IjWJPDhjvG\n}" % name,
    )


_SITE = [
    _e("site_block", "site", "Definitions",
       "A site block: one or more addresses, then directives.",
       args=[("addresses*", "example.com")],
       contains="site", pseudo=True,
       template="<address> {\n\t# site directives\n}",
       example="example.com {\n\trespond \"Hello\"\n}"),
    _e("snippet", "site", "Definitions",
       "Define a reusable snippet: (name) { directives }, used via import.",
       args=[("name", "(name)")],
       contains="site", pseudo=True,
       template="(<name>) {\n\t# site directives\n}",
       example="(common) {\n\tencode gzip\n}"),
    _e("matcher", "site", "Definitions",
       "Define a named request matcher: @name { matchers }, used as @name.",
       args=[("name", "@name")],
       contains="matcher", pseudo=True,
       template="@<name> {\n\t# matchers\n}",
       example="@api {\n\tpath /api/*\n}"),
    _e("abort", "site", "Handlers",
       "Abort the request, closing the connection without a response.",
       args=[("matcher?", "@matcher")]),
    _e("acme_server", "site", "Security & Auth",
       "Serve an ACME server (certificate issuance) from this site.",
       args=[("matcher?", "@matcher")],
       subs=[
           _e("ca", "site.acme_server", "Security & Auth",
              "PKI CA ID that issues the certificates.",
              args=[("id", "local")]),
           _e("lifetime", "site.acme_server", "Security & Auth",
              "Lifetime of issued certificates.",
              args=[("duration", "24h")]),
           _e("resolvers", "site.acme_server", "Security & Auth",
              "DNS resolvers for challenge validation.",
              args=[("resolvers*", "1.1.1.1")]),
           _e("challenges", "site.acme_server", "Security & Auth",
              "Enabled challenge types (http-01, dns-01, tls-alpn-01).",
              args=[("challenges*", "http-01")]),
           _e("allow", "site.acme_server", "Security & Auth",
              "Only issue for these domains/IPs.",
              subs=[
                  _e("domains", "site.acme_server.allow", "Security & Auth",
                     "Allowed domain patterns.",
                     args=[("domains*", "*.example.com")]),
              ]),
           _e("deny", "site.acme_server", "Security & Auth",
              "Never issue for these domains/IPs.",
              subs=[
                  _e("domains", "site.acme_server.deny", "Security & Auth",
                     "Denied domain patterns.",
                     args=[("domains*", "bad.example.com")]),
              ]),
           _e("terms_of_service", "site.acme_server", "Security & Auth",
              "URL of the terms of service.",
              args=[("url", "https://example.com/tos")]),
           _e("website", "site.acme_server", "Security & Auth",
              "URL of the CA website.",
              args=[("url", "https://example.com")]),
           _e("host", "site.acme_server", "Security & Auth",
              "Hostname the ACME server answers for.",
              args=[("host", "acme.example.com")]),
       ]),
    _basic_auth_entry("basic_auth"),
    _basic_auth_entry("basicauth"),  # deprecated alias of basic_auth
    _e("bind", "site", "Routing",
       "Bind this site to specific listener addresses/interfaces.",
       args=[("addresses*", "192.168.1.10")],
       subs=[
           _e("protocols", "site.bind", "Routing",
              "HTTP versions for this listener (h1, h2, h2c, h3).",
              args=[("protocols*", "h1|h2|h3")]),
           _e("alpn", "site.bind", "Routing",
              "ALPN protocols advertised on this listener.",
              args=[("protocols*", "h2|http/1.1")]),
       ]),
    _e("encode", "site", "Response",
       "Compress responses (gzip, zstd) for matching requests.",
       args=[("matcher?", "@matcher"), ("formats?*", "gzip|zstd")],
       subs=[
           _e("gzip", "site.encode", "Response",
              "Gzip encoder options.",
              args=[("level?", "5")],
              subs=[
                  _e("level", "site.encode.gzip", "Response",
                     "Compression level (1-9).", args=[("level", "5")]),
                  _e("min_length", "site.encode.gzip", "Response",
                     "Minimum response length to compress.",
                     args=[("length", "512")]),
              ]),
           _e("zstd", "site.encode", "Response",
              "Zstandard encoder options.",
              args=[("level?", "default|better|best|fastest")],
              subs=[
                  _e("level", "site.encode.zstd", "Response",
                     "Compression level (fastest, default, better, best).",
                     args=[("level", "default")]),
                  _e("min_length", "site.encode.zstd", "Response",
                     "Minimum response length to compress.",
                     args=[("length", "512")]),
              ]),
           _e("minimum_length", "site.encode", "Response",
              "Minimum response length to compress (all encoders).",
              args=[("length", "512")]),
           _e("match", "site.encode", "Response",
              "Only compress responses matching these matchers "
              "(e.g. header Content-Type).",
              contains="matcher"),
           _e("prefer", "site.encode", "Response",
              "Preferred encoders, in order, when the client accepts several.",
              args=[("formats*", "zstd|gzip")]),
       ],
       template="encode [<@matcher>] <formats...>",
       example="encode zstd gzip"),
    _e("error", "site", "Handlers",
       "Trigger an error (handled by handle_errors) with a status/message.",
       args=[("matcher?", "@matcher"),
             ("status_or_message", "404|\"not found\""),
             ("status?", "404")],
       subs=[
           _e("message", "site.error", "Handlers",
              "Error message text.", args=[("message", "not found")]),
       ]),
    _e("file_server", "site", "Files & PHP",
       "Serve static files from the site root.",
       args=[("matcher?", "@matcher")],
       subs=[
           _e("fs", "site.file_server", "Files & PHP",
              "Filesystem module to serve from (plugin-provided).",
              args=[("module", "<module>")], block=True),
           _e("root", "site.file_server", "Files & PHP",
              "Root directory for this file server (overrides site root).",
              args=[("path", "/var/www/html")]),
           _e("hide", "site.file_server", "Files & PHP",
              "Files/directories never served (paths or patterns).",
              args=[("paths*", ".git")]),
           _e("index", "site.file_server", "Files & PHP",
              "Index file names tried for directory requests.",
              args=[("names*", "index.html")]),
           _e("browse", "site.file_server", "Files & PHP",
              "Enable directory listings when no index file exists.",
              args=[("template_file?", "/path/to/browse.html")],
              subs=[
                  _e("reveal_symlinks", "site.file_server.browse",
                     "Files & PHP",
                     "Show symlink targets in directory listings."),
              ]),
           _e("precompressed", "site.file_server", "Files & PHP",
              "Serve precompressed sidecar files (br, gzip, zstd).",
              args=[("formats*", "br|gzip|zstd")]),
           _e("canonical_uris", "site.file_server", "Files & PHP",
              "Redirect to canonical URIs (trailing slash etc.); 'off' disables.",
              args=[("value?", "off")]),
           _e("pass_thru", "site.file_server", "Files & PHP",
              "Fall through to later handlers instead of 404 for missing files."),
           _e("status", "site.file_server", "Files & PHP",
              "Status code written for served files.",
              args=[("status", "200")]),
           _e("etag_file_extensions", "site.file_server", "Files & PHP",
              "Only generate ETags for these file extensions.",
              args=[("extensions*", ".html")]),
       ],
       template="file_server [<@matcher>]",
       example="file_server {\n\tbrowse\n\thide .git\n}"),
    _e("forward_auth", "site", "Security & Auth",
       "Delegate authentication to an auth service; copy identity headers on success.",
       args=[("matcher?", "@matcher"), ("upstream", "localhost:9000")],
       subs=[
           _e("uri", "site.forward_auth", "Security & Auth",
              "URI on the auth service to verify requests against.",
              args=[("uri", "/verify")]),
           _e("copy_headers", "site.forward_auth", "Security & Auth",
              "Response headers from the auth service copied to the request "
              "(optionally renamed: Header>New-Name).",
              args=[("headers*", "Remote-User")],
              subs=[
                  _e("include", "site.forward_auth.copy_headers",
                     "Security & Auth", "Headers to copy.",
                     args=[("headers*", "Remote-User")]),
                  _e("exclude", "site.forward_auth.copy_headers",
                     "Security & Auth", "Headers not to copy.",
                     args=[("headers*", "Set-Cookie")]),
              ]),
           _e("header_up", "site.forward_auth", "Security & Auth",
              "Set/add/remove a header sent to the auth service.",
              args=[("field", "X-Forwarded-Method"), ("value?", "{method}")]),
       ] + _trusted_proxies_subs("site.forward_auth"),
       template="forward_auth [<@matcher>] <upstream> {\n\turi <uri>\n}",
       example="forward_auth localhost:9000 {\n\turi /verify\n\tcopy_headers Remote-User Remote-Groups\n}"),
    _e("handle", "site", "Routing",
       "Mutually-exclusive handler block: only the first matching handle runs.",
       args=[("matcher?", "@matcher")], contains="site"),
    _e("handle_errors", "site", "Routing",
       "Handle errors (optionally only specific status codes, e.g. 404 5xx).",
       args=[("status_codes?*", "404|5xx")], contains="site"),
    _e("handle_path", "site", "Routing",
       "Like handle, but strips the matched path prefix before inner directives.",
       args=[("matcher", "/api/*")], contains="site",
       template="handle_path <path> {\n\t# site directives\n}",
       example="handle_path /api/* {\n\treverse_proxy localhost:8080\n}"),
    _e("header", "site", "Response",
       "Set/add/remove/replace response headers (+add, -remove, plain set, find/replace).",
       args=[("matcher?", "@matcher"), ("field", "Cache-Control"),
             ("value_or_find?", "max-age=3600"), ("replace?", "<replacement>")],
       subs=[
           _e("defer", "site.header", "Response",
              "Apply after the response is written by later handlers."),
           _e("default", "site.header", "Response",
              "Only set the header if it is not already present."),
           _e("match", "site.header", "Response",
              "Only apply when the response matches (status/header).",
              subs=[
                  _e("status", "site.header.match", "Response",
                     "Match these response status codes.",
                     args=[("codes*", "200|2xx")]),
                  _e("header", "site.header.match", "Response",
                     "Match a response header value.",
                     args=[("field", "Content-Type"),
                           ("values?*", "text/html")]),
              ]),
       ],
       template="header [<@matcher>] <field> [<value>]",
       example="header Cache-Control \"max-age=3600\""),
    _e("import", "site", "Utility",
       "Import a snippet or file, optionally with arguments ({args[0]}...).",
       args=[("pattern", "snippet-name|/path/to/file.caddy"),
             ("args?*", "<arg>")]),
    _e("intercept", "site", "Response",
       "Intercept responses from later handlers matching a response matcher.",
       subs=[
           _e("handle_response", "site.intercept", "Response",
              "Handle responses matching the named response matcher.",
              args=[("matcher?", "@name")], contains="site"),
           _response_matcher_entry("site.intercept"),
       ],
       template="intercept {\n\t@<name> {\n\t\tstatus <code>\n\t}\n\thandle_response @<name> {\n\t\t# site directives\n\t}\n}"),
    _e("invoke", "site", "Utility",
       "Invoke a snippet as a handler at this point in the chain.",
       args=[("snippet", "snippet-name")]),
    _e("log", "site", "Logging & Observability",
       "Access logging for this site; optionally named.",
       args=[("name?", "<name>")],
       subs=_log_subs("site.log") + [
           _e("hostnames", "site.log", "Logging & Observability",
              "Only log requests for these hostnames.",
              args=[("hostnames*", "example.com")]),
           _e("no_hostname", "site.log", "Logging & Observability",
              "Do not include the hostname in access log entries."),
       ],
       template="log {\n\toutput file <path>\n}",
       example="log {\n\toutput file /var/log/caddy/access.log\n\tformat json\n}"),
    _e("map", "site", "Utility",
       "Map an input value to output variables via a lookup table.",
       args=[("source", "{host}"), ("destinations*", "{var}")],
       subs=[
           _e("default", "site.map", "Utility",
              "Values used when no mapping matches.",
              args=[("values*", "<value>")]),
           _e("hostnames", "site.map", "Utility",
              "Treat keys as hostnames (wildcard subdomain matching)."),
       ],
       template="map <source> <destinations...> {\n\t<key> <values...>\n}",
       example="map {host} {backend} {\n\ta.example.com localhost:8081\n\tdefault localhost:8080\n}"),
    _e("metrics", "site", "Logging & Observability",
       "Expose Prometheus metrics at this path (default /metrics).",
       args=[("matcher?", "@matcher"), ("path?", "/metrics")],
       subs=[
           _e("per_host", "site.metrics", "Logging & Observability",
              "Label metrics per host."),
           _e("observe_catchall", "site.metrics", "Logging & Observability",
              "Observe requests that match no site."),
       ]),
    _e("php_fastcgi", "site", "Files & PHP",
       "Serve PHP via FastCGI (php-fpm), with try_files/rewrite built in.",
       args=[("matcher?", "@matcher"), ("upstream", "unix//run/php/php-fpm.sock")],
       subs=[
           _e("root", "site.php_fastcgi", "Files & PHP",
              "Document root (default: site root).",
              args=[("path", "/var/www/html")]),
           _e("split", "site.php_fastcgi", "Files & PHP",
              "Split path into script + path info at this substring.",
              args=[("split", ".php")]),
           _e("index", "site.php_fastcgi", "Files & PHP",
              "Index file name.", args=[("name", "index.php")]),
           _e("try_files", "site.php_fastcgi", "Files & PHP",
              "Files tried before falling back to the index.",
              args=[("files*", "{path}")]),
           _e("env", "site.php_fastcgi", "Files & PHP",
              "Extra FastCGI environment variable.",
              args=[("name", "KEY"), ("value", "value")]),
           _e("resolve_root_symlink", "site.php_fastcgi", "Files & PHP",
              "Resolve symlinks in the document root."),
           _e("dial_timeout", "site.php_fastcgi", "Files & PHP",
              "Timeout connecting to php-fpm.", args=[("duration", "3s")]),
           _e("read_timeout", "site.php_fastcgi", "Files & PHP",
              "Timeout reading from php-fpm.", args=[("duration", "30s")]),
           _e("write_timeout", "site.php_fastcgi", "Files & PHP",
              "Timeout writing to php-fpm.", args=[("duration", "30s")]),
           _e("capture_stderr", "site.php_fastcgi", "Files & PHP",
              "Capture php-fpm stderr into the log."),
           _e("except", "site.php_fastcgi", "Files & PHP",
              "Paths excluded from PHP handling (served as static).",
              args=[("paths*", "/uploads/*")]),
       ],
       template="php_fastcgi [<@matcher>] <upstream>",
       example="php_fastcgi unix//run/php/php8.3-fpm.sock"),
    _e("push", "site", "Response",
       "HTTP/2 server push of resources (deprecated in browsers).",
       args=[("matcher?", "@matcher"), ("resource?", "/style.css")],
       subs=[
           _e("resources", "site.push", "Response",
              "Resources to push.", args=[("resources*", "/style.css")]),
           _e("headers", "site.push", "Response",
              "Headers for pushed requests, one per line.",
              args=[("field?", "Accept"), ("values?*", "text/css")],
              block=True,
              template="headers {\n\t<field> <value>\n}"),
       ]),
    _e("redir", "site", "Response",
       "Redirect to another URL (302 by default; code or 'permanent'/'temporary').",
       args=[("matcher?", "@matcher"), ("to", "https://example.com{uri}"),
             ("code?", "301|permanent|temporary")],
       example="redir https://www.example.com{uri} permanent"),
    _e("request_body", "site", "Handlers",
       "Limit or replace the request body.",
       args=[("matcher?", "@matcher")],
       subs=[
           _e("max_size", "site.request_body", "Handlers",
              "Maximum request body size (413 beyond this).",
              args=[("size", "10MB")]),
           _e("read_timeout", "site.request_body", "Handlers",
              "Timeout reading the request body.",
              args=[("duration", "30s")]),
           _e("set", "site.request_body", "Handlers",
              "Replace the request body with this content.",
              args=[("body", "<body>")]),
       ]),
    _e("request_header", "site", "Handlers",
       "Set/add/remove/replace request headers before later handlers.",
       args=[("matcher?", "@matcher"), ("field", "X-Custom"),
             ("value_or_find?", "value"), ("replace?", "<replacement>")],
       subs=[
           _e("defer", "site.request_header", "Handlers",
              "Apply after later handlers have run."),
           _e("default", "site.request_header", "Handlers",
              "Only set the header if it is not already present."),
       ],
       template="request_header [<@matcher>] <field> [<value>]"),
    _e("respond", "site", "Response",
       "Respond with a fixed body and/or status code.",
       args=[("matcher?", "@matcher"), ("body_or_status", "\"Hello\"|200"),
             ("status?", "200")],
       subs=[
           _e("close", "site.respond", "Response",
              "Close the connection after responding."),
           _e("body", "site.respond", "Response",
              "Response body text.", args=[("body", "Hello")]),
       ],
       template="respond [<@matcher>] <body>|<status> [<status>]",
       example="respond \"Hello, world!\" 200"),
    _reverse_proxy_entry(),
    _e("rewrite", "site", "Routing",
       "Rewrite the request URI internally (no redirect).",
       args=[("matcher?", "@matcher"), ("to", "/index.php?{query}")],
       example="rewrite * /index.php?{query}"),
    _e("root", "site", "Files & PHP",
       "Site root directory for file serving.",
       args=[("matcher?", "@matcher"), ("path", "/var/www/html")],
       example="root * /var/www/html"),
    _e("route", "site", "Routing",
       "Evaluate inner directives in written order (no automatic sorting).",
       args=[("matcher?", "@matcher")], contains="site"),
    _e("templates", "site", "Files & PHP",
       "Execute Go templates in served files.",
       args=[("matcher?", "@matcher")],
       subs=[
           _e("mime", "site.templates", "Files & PHP",
              "Content types treated as templates.",
              args=[("types*", "text/html")]),
           _e("between", "site.templates", "Files & PHP",
              "Template delimiters (default {{ }}).",
              args=[("open", "{{"), ("close", "}}")]),
           _e("root", "site.templates", "Files & PHP",
              "Root directory for template files/includes.",
              args=[("path", "/var/www/html")]),
       ]),
    _e("timeouts", "site", "Handlers",
       "Per-site server timeouts.",
       subs=_timeouts_subs("site.timeouts")),
    _e("tls", "site", "TLS",
       "TLS settings for this site: own cert, internal CA, client auth, ...",
       args=[("cert_file?", "/path/to/cert.pem"),
             ("key_file?", "/path/to/key.pem")],
       subs=[
           _e("protocols", "site.tls", "TLS",
              "TLS version range (tls1.2, tls1.3).",
              args=[("min", "tls1.2"), ("max?", "tls1.3")]),
           _e("ciphers", "site.tls", "TLS",
              "TLS 1.2 cipher suites, in preference order.",
              args=[("ciphers*", "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384")]),
           _e("curves", "site.tls", "TLS",
              "TLS curves, in preference order.",
              args=[("curves*", "x25519|p256|p384|p521")]),
           _e("alpn", "site.tls", "TLS",
              "ALPN protocols advertised.",
              args=[("protocols*", "h2|http/1.1")]),
           _e("load", "site.tls", "TLS",
              "Load certificates from a folder of PEM files.",
              args=[("folder", "/path/to/certs")]),
           _e("ca", "site.tls", "TLS",
              "ACME CA directory URL for this site.",
              args=[("url", "https://acme-v02.api.letsencrypt.org/directory")]),
           _e("ca_root", "site.tls", "TLS",
              "PEM root CA file for verifying the ACME endpoint.",
              args=[("path", "/path/to/ca-root.pem")]),
           _e("key_type", "site.tls", "TLS",
              "Private key type (ed25519, p256, p384, rsa2048, rsa4096).",
              args=[("type", "p256")]),
           _e("dns", "site.tls", "TLS",
              "DNS provider for DNS-01 challenges (plugin-provided).",
              args=[("provider", "cloudflare"),
                    ("credentials?*", "<api-token>")]),
           _e("propagation_timeout", "site.tls", "TLS",
              "How long to wait for DNS challenge propagation.",
              args=[("duration", "2m")]),
           _e("propagation_delay", "site.tls", "TLS",
              "Delay before checking DNS challenge propagation.",
              args=[("duration", "30s")]),
           _e("resolvers", "site.tls", "TLS",
              "DNS resolvers used for propagation checks.",
              args=[("resolvers*", "1.1.1.1")]),
           _e("dns_ttl", "site.tls", "TLS",
              "TTL for DNS challenge records.", args=[("duration", "60s")]),
           _e("eab", "site.tls", "TLS",
              "External Account Binding credentials for this site.",
              subs=[
                  _e("key_id", "site.tls.eab", "TLS",
                     "EAB key identifier.", args=[("key_id", "<key-id>")]),
                  _e("mac_key", "site.tls.eab", "TLS",
                     "EAB MAC key (base64url).",
                     args=[("mac_key", "<mac-key>")]),
              ]),
           _e("issuer", "site.tls", "TLS",
              "Certificate issuer module for this site (acme, zerossl, internal).",
              args=[("issuer", "acme|zerossl|internal")], block=True),
           _e("get_certificate", "site.tls", "TLS",
              "Certificate manager module (plugin-provided, e.g. tailscale).",
              args=[("module", "<module>")], block=True),
           _e("client_auth", "site.tls", "TLS",
              "Require/verify client certificates (mTLS).",
              subs=[
                  _e("mode", "site.tls.client_auth", "TLS",
                     "Client auth mode (request, require, verify_if_given, require_and_verify).",
                     args=[("mode", "require_and_verify")]),
                  _e("trust_pool", "site.tls.client_auth", "TLS",
                     "Source of trusted client CA certificates.",
                     args=[("source?", "file|pki|inline")],
                     subs=[
                         _e("pem_file", "site.tls.client_auth.trust_pool",
                            "TLS", "PEM file with trusted CA certificates.",
                            args=[("path", "/path/to/client-ca.pem")]),
                         _e("pki_ca", "site.tls.client_auth.trust_pool",
                            "TLS", "PKI CA ID whose root is trusted.",
                            args=[("id", "local")]),
                         _e("inline", "site.tls.client_auth.trust_pool",
                            "TLS", "Inline PEM-encoded trusted CA certificate.",
                            args=[("pem", "<pem>")]),
                     ]),
                  _e("verifier", "site.tls.client_auth", "TLS",
                     "Client certificate verifier module (plugin-provided).",
                     args=[("module", "<module>")], block=True),
                  _e("trusted_ca_cert_file", "site.tls.client_auth", "TLS",
                     "PEM file of trusted client CAs (legacy spelling).",
                     args=[("path", "/path/to/client-ca.pem")]),
              ]),
           _e("on_demand", "site.tls", "TLS",
              "Obtain this site's certificate on demand during handshakes."),
           _e("internal", "site.tls", "TLS",
              "Use the internal CA for this site's certificate.",
              args=[("ca_id?", "local")]),
           _e("force_automate", "site.tls", "TLS",
              "Force automated certificate management for this site."),
       ],
       template="tls [<cert_file> <key_file>]",
       example="tls {\n\tprotocols tls1.2 tls1.3\n}"),
    _e("tracing", "site", "Logging & Observability",
       "OpenTelemetry tracing for requests to this site.",
       args=[("matcher?", "@matcher")],
       subs=[
           _e("span", "site.tracing", "Logging & Observability",
              "Span name template.", args=[("name", "{http.request.method}")]),
           _e("span_attributes", "site.tracing", "Logging & Observability",
              "Extra span attributes, one 'key value' per line.",
              args=[("key?", "key"), ("value?", "value")],
              block=True,
              template="span_attributes {\n\t<key> <value>\n}"),
       ]),
    _e("try_files", "site", "Files & PHP",
       "Rewrite to the first existing file (or fallback) from a list.",
       args=[("matcher?", "@matcher"), ("files*", "{path}")],
       subs=[
           _e("policy", "site.try_files", "Files & PHP",
              "File selection policy (first_exist, first_exist_fallback, "
              "largest_size, smallest_size, most_recently_modified).",
              args=[("policy", "first_exist_fallback")]),
           _e("split_path", "site.try_files", "Files & PHP",
              "Split path at these substrings when checking existence.",
              args=[("splits*", ".php")]),
       ],
       template="try_files [<@matcher>] <files...>",
       example="try_files {path} {path}/ /index.html"),
    _e("uri", "site", "Routing",
       "Manipulate the request URI (strip_prefix, replace, query, ...).",
       args=[("matcher?", "@matcher"),
             ("operation?", "strip_prefix|strip_suffix|replace|path_regexp|query"),
             ("args?*", "<args>")],
       subs=[
           _e("strip_prefix", "site.uri", "Routing",
              "Strip this prefix from the path.",
              args=[("prefix", "/api")]),
           _e("strip_suffix", "site.uri", "Routing",
              "Strip this suffix from the path.",
              args=[("suffix", ".html")]),
           _e("replace", "site.uri", "Routing",
              "Replace occurrences in the path (find, replacement).",
              args=[("find", "/old/"), ("replace", "/new/")]),
           _e("path_regexp", "site.uri", "Routing",
              "Regexp replace on the path (pattern, replacement).",
              args=[("pattern", "^/old/(.*)$"), ("replace", "/new/$1")]),
           _e("query", "site.uri", "Routing",
              "Set/delete query parameters (+add, -delete, plain set).",
              args=[("param", "key"), ("value?", "value")]),
           _e("fragment", "site.uri", "Routing",
              "Set the URI fragment.", args=[("fragment", "section")]),
       ],
       template="uri [<@matcher>] <operation> <args...>",
       example="uri strip_prefix /api"),
    _e("vars", "site", "Utility",
       "Set variables usable as placeholders {vars.name} in later directives.",
       args=[("matcher?", "@matcher"), ("name?", "name"),
             ("value?", "value")],
       block=True,
       template="vars [<@matcher>] <name> <value>",
       example="vars backend localhost:8080"),
]


# ---------------------------------------------------------------------------
# Request matchers (inside @name { ... }, or inline where a directive
# accepts a matcher token such as /path/* or * for "all requests")
# ---------------------------------------------------------------------------

_MATCHERS = [
    _e("path", "matcher", "Matchers",
       "Match request paths (exact or * wildcard patterns).",
       args=[("patterns*", "/api/*")]),
    _e("path_regexp", "matcher", "Matchers",
       "Match the request path against a regular expression (named captures become placeholders).",
       args=[("name?", "name"), ("pattern", "^/api/(.*)$")]),
    _e("host", "matcher", "Matchers",
       "Match the Host header (exact or *.wildcard).",
       args=[("hosts*", "example.com")]),
    _e("method", "matcher", "Matchers",
       "Match HTTP methods.", args=[("methods*", "GET|POST")]),
    _e("header", "matcher", "Matchers",
       "Match a request header value (exact, * wildcard, or empty = absent).",
       args=[("field", "Content-Type"), ("values?*", "application/json")]),
    _e("header_regexp", "matcher", "Matchers",
       "Match a request header value against a regular expression.",
       args=[("name?", "name"), ("field", "User-Agent"),
             ("pattern", ".*bot.*")]),
    _e("query", "matcher", "Matchers",
       "Match query parameters (key=value pairs).",
       args=[("pairs*", "key=value")]),
    _e("remote_ip", "matcher", "Matchers",
       "Match the direct peer IP against CIDR ranges.",
       args=[("ranges*", "192.168.0.0/16")],
       subs=[
           _e("forwarded", "matcher.remote_ip", "Matchers",
              "Match the forwarded client IP (X-Forwarded-For) instead of the peer."),
       ]),
    _e("client_ip", "matcher", "Matchers",
       "Match the real client IP (after trusted-proxy processing) against CIDR ranges.",
       args=[("ranges*", "192.168.0.0/16")]),
    _e("protocol", "matcher", "Matchers",
       "Match the request protocol (http, https, grpc).",
       args=[("protocol", "https")]),
    _e("vars", "matcher", "Matchers",
       "Match variable/placeholder values ({name} value pairs).",
       args=[("pairs*", "{http.request.method} GET")]),
    _e("vars_regexp", "matcher", "Matchers",
       "Match a variable/placeholder value against a regular expression.",
       args=[("name?", "name"), ("placeholder", "{host}"),
             ("pattern", ".*\\.example\\.com")]),
    _e("expression", "matcher", "Matchers",
       "Match a CEL expression over request placeholders.",
       args=[("expression", "{http.request.method} == 'POST'")]),
    _e("file", "matcher", "Matchers",
       "Match if a file exists on disk (with try_files-style candidates).",
       subs=[
           _e("root", "matcher.file", "Matchers",
              "Root directory for existence checks.",
              args=[("path", "/var/www/html")]),
           _e("try_files", "matcher.file", "Matchers",
              "Candidate files to check, in order.",
              args=[("files*", "{path}")]),
           _e("try_policy", "matcher.file", "Matchers",
              "File selection policy (first_exist, largest_size, ...).",
              args=[("policy", "first_exist")]),
           _e("split_path", "matcher.file", "Matchers",
              "Split path at these substrings when checking existence.",
              args=[("splits*", ".php")]),
       ]),
    _e("not", "matcher", "Matchers",
       "Negate the inner matchers: matches when none of them match.",
       contains="matcher",
       template="not {\n\t# matchers\n}",
       example="not {\n\tpath /admin/*\n}"),
]


# ---------------------------------------------------------------------------
# The catalog itself
# ---------------------------------------------------------------------------

CATALOG = _GLOBAL + _SITE + _MATCHERS
"""All top-level entries (global options, site directives, matchers).

Subdirectives are nested inside their parent entry's ``subdirectives``
list. The whole structure is JSON-serializable.
"""

CATALOG_BY_SCOPE = {
    "global": _GLOBAL,
    "site": _SITE,
    "matcher": _MATCHERS,
}


def _flatten(entries):
    """Yield every entry in ``entries``, recursing into subdirectives."""
    for entry in entries:
        yield entry
        for sub in entry["subdirectives"]:
            yield from _flatten([sub])


SCOPES = sorted({entry["scope"] for entry in _flatten(CATALOG)})
"""Every scope present in the catalog, top-level and dotted sub-scopes."""

GROUPS = sorted({entry["group"] for entry in _flatten(CATALOG)})
"""Every UI group label present in the catalog."""


# Names that must exist, per scope. Tests assert each one resolves via
# find_entry(scope, name); extend this whenever the catalog grows.
CHECKLIST = {
    "global": [
        "global_block", "debug", "email", "acme_ca", "acme_ca_root",
        "acme_eab", "acme_dns", "cert_issuer", "key_type", "auto_https",
        "admin", "persist_config", "storage", "servers", "grace_period",
        "on_demand_tls", "local_certs", "skip_install_trust",
        "ocsp_stapling", "preferred_chains", "renew_interval",
        "default_bind", "order", "log", "metrics", "pki", "events",
        "cache", "http_port", "https_port", "default_sni",
    ],
    "global.acme_eab": ["key_id", "mac_key"],
    "global.admin": ["origins", "enforce_origin", "config", "identity"],
    "global.storage": ["file_system", "root"],
    "global.storage.file_system": ["root"],
    "global.servers": [
        "listener_wrappers", "timeouts", "max_header_size",
        "enable_full_duplex", "log_credentials", "protocols",
        "strict_sni_host", "keepalive_interval", "trusted_proxies",
        "trusted_proxies_strict", "client_ip_headers",
    ],
    "global.servers.listener_wrappers": [
        "http_redirect", "proxy_protocol", "tls",
    ],
    "global.servers.timeouts": ["read_body", "read_header", "write", "idle"],
    "global.on_demand_tls": ["ask", "interval", "burst"],
    "global.preferred_chains": [
        "smallest", "root_common_name", "any_common_name",
    ],
    "global.log": [
        "output", "format", "level", "include", "exclude", "sampling",
    ],
    "global.log.output": ["file", "net"],
    "global.log.output.file": [
        "roll_size", "roll_interval", "roll_at", "roll_keep",
        "roll_keep_for", "roll_local_time", "roll_compression", "mode",
        "backup_time_format",
    ],
    "global.log.format": [
        "wrap", "fields", "time_format", "time_local", "duration_format",
        "level_format", "name_format", "common_log",
    ],
    "global.metrics": ["per_host", "observe_catchall"],
    "global.pki": ["ca"],
    "global.pki.ca": [
        "name", "root_common_name", "intermediate_common_name", "root",
        "intermediate", "install_trust",
    ],
    "global.events": ["on"],
    "global.cache": [
        "ttl", "stale", "mode", "default_cache_control",
        "allowed_http_verbs", "api", "key", "log_level", "prometheus",
    ],
    "site": [
        "site_block", "snippet", "matcher", "abort", "acme_server",
        "basic_auth", "basicauth", "bind", "encode", "error", "file_server",
        "forward_auth", "handle", "handle_errors", "handle_path", "header",
        "import", "intercept", "invoke", "log", "map", "metrics",
        "php_fastcgi", "push", "redir", "request_body", "request_header",
        "respond", "reverse_proxy", "rewrite", "root", "route", "templates",
        "timeouts", "tls", "tracing", "try_files", "uri", "vars",
    ],
    "site.acme_server": [
        "ca", "lifetime", "resolvers", "challenges", "allow", "deny",
        "terms_of_service", "website", "host",
    ],
    "site.basic_auth": ["hash", "realm"],
    "site.basicauth": ["hash", "realm"],
    "site.bind": ["protocols", "alpn"],
    "site.encode": ["gzip", "zstd", "minimum_length", "match", "prefer"],
    "site.encode.gzip": ["level", "min_length"],
    "site.encode.zstd": ["level", "min_length"],
    "site.error": ["message"],
    "site.file_server": [
        "fs", "root", "hide", "index", "browse", "precompressed",
        "canonical_uris", "pass_thru", "status", "etag_file_extensions",
    ],
    "site.file_server.browse": ["reveal_symlinks"],
    "site.forward_auth": [
        "uri", "copy_headers", "header_up", "trusted_proxies",
        "trusted_proxies_strict", "client_ip_headers",
    ],
    "site.header": ["defer", "default", "match"],
    "site.header.match": ["status", "header"],
    "site.intercept": ["handle_response", "response_matcher"],
    "site.log": [
        "output", "format", "level", "include", "exclude", "sampling",
        "hostnames", "no_hostname",
    ],
    "site.map": ["default", "hostnames"],
    "site.metrics": ["per_host", "observe_catchall"],
    "site.php_fastcgi": [
        "root", "split", "index", "try_files", "env",
        "resolve_root_symlink", "dial_timeout", "read_timeout",
        "write_timeout", "capture_stderr", "except",
    ],
    "site.push": ["resources", "headers"],
    "site.request_body": ["max_size", "read_timeout", "set"],
    "site.request_header": ["defer", "default"],
    "site.respond": ["close", "body"],
    "site.reverse_proxy": [
        "lb_policy", "lb_retries", "lb_try_duration", "lb_try_interval",
        "health_uri", "health_port", "health_interval", "health_timeout",
        "health_status", "health_body", "health_headers",
        "health_follow_redirects", "health_method", "health_passes",
        "health_fails", "header_up", "header_down", "transport",
        "flush_interval", "buffer_requests", "buffer_responses",
        "max_buffer_size", "replace_status", "handle_response",
        "response_matcher", "dynamic", "method", "rewrite",
        "trusted_proxies", "trusted_proxies_strict", "client_ip_headers",
    ],
    "site.reverse_proxy.lb_policy": ["header", "cookie", "query"],
    "site.reverse_proxy.transport": [
        "dial_timeout", "dial_fallback_delay", "response_header_timeout",
        "expect_continue_timeout", "max_conns_per_host", "tls",
        "tls_insecure_skip_verify", "tls_trusted_ca_certs",
        "tls_client_auth", "tls_renegotiation", "tls_except_ports",
        "tls_curves", "tls_timeout", "tls_server_name", "keepalive",
        "keepalive_idle_conns", "keepalive_idle_conns_per_host",
        "keepalive_interval", "compression", "max_idle_conns",
        "max_idle_conns_per_host", "idle_timeout", "read_buffer",
        "write_buffer", "read_timeout", "write_timeout", "local_address",
        "resolver", "proxy", "versions", "network_proxy", "fastcgi",
    ],
    "site.reverse_proxy.transport.tls_client_auth": ["cert", "key"],
    "site.reverse_proxy.transport.resolver": [
        "addresses", "dial_timeout", "dial_fallback_delay",
    ],
    "site.reverse_proxy.transport.fastcgi": [
        "root", "split", "env", "dial_timeout", "read_timeout",
        "write_timeout", "capture_stderr", "resolve_root_symlink",
    ],
    "site.reverse_proxy.dynamic": [
        "a", "srv", "refresh", "versions", "dial_timeout",
        "dial_fallback_delay",
    ],
    "site.reverse_proxy.dynamic.a": [
        "name", "port", "refresh", "versions", "dial_timeout",
        "dial_fallback_delay", "fallback",
    ],
    "site.reverse_proxy.dynamic.srv": [
        "name", "refresh", "dial_timeout", "dial_fallback_delay", "fallback",
    ],
    "site.reverse_proxy.response_matcher": ["status", "header"],
    "site.templates": ["mime", "between", "root"],
    "site.timeouts": ["read_body", "read_header", "write", "idle"],
    "site.tls": [
        "protocols", "ciphers", "curves", "alpn", "load", "ca", "ca_root",
        "key_type", "dns", "propagation_timeout", "propagation_delay",
        "resolvers", "dns_ttl", "eab", "issuer", "get_certificate",
        "client_auth", "on_demand", "internal", "force_automate",
    ],
    "site.tls.eab": ["key_id", "mac_key"],
    "site.tls.client_auth": [
        "mode", "trust_pool", "verifier", "trusted_ca_cert_file",
    ],
    "site.tls.client_auth.trust_pool": ["pem_file", "pki_ca", "inline"],
    "site.tracing": ["span", "span_attributes"],
    "site.try_files": ["policy", "split_path"],
    "site.uri": [
        "strip_prefix", "strip_suffix", "replace", "path_regexp", "query",
        "fragment",
    ],
    "matcher": [
        "path", "path_regexp", "host", "method", "header", "header_regexp",
        "query", "remote_ip", "client_ip", "protocol", "vars",
        "vars_regexp", "expression", "file", "not",
    ],
    "matcher.file": ["root", "try_files", "try_policy", "split_path"],
    "matcher.remote_ip": ["forwarded"],
    "global.admin.config": ["persist"],
    "global.admin.identity": ["identifiers", "issuers"],
    "global.cache.api": ["souin"],
    "global.cache.api.souin": ["basepath"],
    "global.cache.key": ["template"],
    "global.cert_issuer": [
        "ca", "ca_root", "email", "acme_eab", "dns", "propagation_timeout",
        "propagation_delay", "resolvers", "dns_ttl", "trusted_roots",
        "lifetime", "sign_with_root",
    ],
    "global.cert_issuer.acme_eab": ["key_id", "mac_key"],
    "global.log.output.net": ["dial_timeout", "soft_start", "keepalive"],
    "global.log.sampling": ["interval", "first", "thereafter"],
    "global.pki.ca.root": ["cert", "key", "format"],
    "global.pki.ca.intermediate": ["cert", "key", "format"],
    "global.servers.listener_wrappers.proxy_protocol": ["timeout", "allow"],
    "global.servers.trusted_proxies": ["static", "private_ranges"],
    "site.acme_server.allow": ["domains"],
    "site.acme_server.deny": ["domains"],
    "site.forward_auth.copy_headers": ["include", "exclude"],
    "site.forward_auth.trusted_proxies": ["static", "private_ranges"],
    "site.intercept.response_matcher": ["status", "header"],
    "site.log.output": ["file", "net"],
    "site.log.output.file": [
        "roll_size", "roll_interval", "roll_at", "roll_keep",
        "roll_keep_for", "roll_local_time", "roll_compression", "mode",
        "backup_time_format",
    ],
    "site.log.output.net": ["dial_timeout", "soft_start", "keepalive"],
    "site.log.format": [
        "wrap", "fields", "time_format", "time_local", "duration_format",
        "level_format", "name_format", "common_log",
    ],
    "site.log.sampling": ["interval", "first", "thereafter"],
    "site.reverse_proxy.trusted_proxies": ["static", "private_ranges"],
}


# ---------------------------------------------------------------------------
# Lookup helpers
# ---------------------------------------------------------------------------

_SCOPE_ALIASES = {
    "global_options": "global",
    "globals": "global",
    "site_directive": "site",
    "site_directives": "site",
    "directive": "site",
    "directives": "site",
    "matchers": "matcher",
    "request_matcher": "matcher",
    "request_matchers": "matcher",
}

_NAME_ALIASES = {
    "basicauth": "basic_auth",
    "basic_auth": "basicauth",
}


def _normalize_scope(scope):
    if scope is None:
        return None
    scope = str(scope).strip().lower()
    return _SCOPE_ALIASES.get(scope, scope)


def _scope_matches(entry_scope, wanted):
    """Exact match, or bare-name suffix match (``log`` ~ ``site.log``)."""
    return entry_scope == wanted or entry_scope.endswith("." + wanted)


def entries_for_scope(scope):
    """All entries in ``scope``, in catalog order.

    ``scope`` may be a top-level scope (``"global"``, ``"site"``,
    ``"matcher"``), a full dotted sub-scope (``"site.reverse_proxy"``),
    a bare parent name matched by suffix (``"reverse_proxy"``,
    ``"transport"``; shared names like ``"log"`` return both parents'
    subdirectives), or ``"subdirective"``/``"subdirectives"`` for every
    nested entry. Unknown scopes return an empty list.
    """
    wanted = _normalize_scope(scope)
    if wanted in ("subdirective", "subdirectives"):
        return [e for e in _flatten(CATALOG) if "." in e["scope"]]
    if wanted is None:
        return list(CATALOG)
    exact = [e for e in _flatten(CATALOG) if e["scope"] == wanted]
    if exact:
        return exact
    return [e for e in _flatten(CATALOG)
            if _scope_matches(e["scope"], wanted)]


def find_entry(scope, name=None):
    """Find one entry by scope and name, or ``None`` if absent.

    ``find_entry("site", "reverse_proxy")``,
    ``find_entry("site.reverse_proxy", "lb_policy")`` and the bare-parent
    form ``find_entry("reverse_proxy", "lb_policy")`` all work. With a
    single argument, ``find_entry("lb_policy")`` searches every scope.
    Name matching is case-insensitive and knows the
    basic_auth/basicauth alias.
    """
    if name is None:
        scope, name = None, scope
    wanted_scope = _normalize_scope(scope)
    wanted_name = str(name).strip().lower()
    candidates = list(_flatten(CATALOG))
    for candidate_name in (wanted_name, _NAME_ALIASES.get(wanted_name)):
        if candidate_name is None:
            continue
        named = [e for e in candidates if e["name"] == candidate_name]
        if wanted_scope is None:
            if named:
                return named[0]
            continue
        for entry in named:  # exact scope wins over suffix match
            if entry["scope"] == wanted_scope:
                return entry
        for entry in named:
            if _scope_matches(entry["scope"], wanted_scope):
                return entry
    return None


def template_for(entry):
    """Caddyfile template/snippet for an entry.

    Accepts an entry dict, a ``(scope, name)`` pair, or a bare name
    string. Returns an empty string when nothing matches.
    """
    if entry is None:
        return ""
    if isinstance(entry, (tuple, list)) and len(entry) == 2:
        entry = find_entry(entry[0], entry[1])
    elif isinstance(entry, str):
        entry = find_entry(entry)
    if not isinstance(entry, dict):
        return ""
    if entry.get("template"):
        return entry["template"]
    head = entry.get("name", "")
    line = _args_line(entry.get("args", []))
    if line:
        head = "%s %s" % (head, line)
    if entry.get("subdirectives"):
        inner = template_for(entry["subdirectives"][0]).replace("\n", "\n\t")
        return "%s {\n\t%s\n}" % (head, inner)
    if entry.get("contains_scope"):
        return "%s {\n\t# %s directives\n}" % (head, entry["contains_scope"])
    return head


def catalog_counts():
    """Entry counts: totals, per top-level scope, per scope, per group."""
    flat = list(_flatten(CATALOG))
    by_scope = {}
    by_group = {}
    for entry in flat:
        by_scope[entry["scope"]] = by_scope.get(entry["scope"], 0) + 1
        by_group[entry["group"]] = by_group.get(entry["group"], 0) + 1
    return {
        "total": len(flat),
        "top_level": len(CATALOG),
        "subdirectives": sum(1 for e in flat if "." in e["scope"]),
        "global": by_scope.get("global", 0),
        "site": by_scope.get("site", 0),
        "matcher": by_scope.get("matcher", 0),
        "by_scope": by_scope,
        "by_group": by_group,
        "checklist": sum(len(names) for names in CHECKLIST.values()),
    }
