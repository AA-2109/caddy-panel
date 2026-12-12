"""Non-blocking lint warnings on top of Caddy validation.

``caddy adapt`` happily accepts some configs whose meaning is almost
certainly not what the author intended -- the motivating example is
``reverse_proxy 127.0.0.1 :8080``: the detached ``:8080`` is a second
upstream (localhost:8080), not the port of 127.0.0.1.  Validation
passes, semantics are wrong, and nothing tells the user.

Lints here are warnings only: they never block a save.  The set is
deliberately small and precise (near-zero false positives beats
coverage):

- detached port: a ``:NNNN`` token immediately after a host token,
  in site addresses, upstream-list directives (``reverse_proxy``,
  ``php_fastcgi``, ``forward_auth``, ``to``), and generically after a
  clearly-host-like token (IP, localhost, dotted hostname,
  scheme://host, [ipv6]) in other directives.  A lone ``:8080``
  upstream/address is legitimate and never warned about; neither is
  ``host:1234 :8080`` (two upstreams, the first already has a port).
  Directives where a separate ``:port`` token is legitimate or where
  the following token is a free-form value are excluded (``bind``,
  ``servers``, ``admin``, ``metrics``, ``header``/``header_up``/...
  field values, ``vars``/``map`` values, matcher definitions,
  ``import`` placeholder args, ``respond`` bodies, ...).
- duplicate site address: the same address heading more than one
  site block (or twice in one header).
- invalid IPv4: four dot-separated numeric groups with an octet
  > 255 (``127.0.0.257``) in an address/upstream token, optionally
  with scheme and/or :port.  Caddy treats it as a hostname, so
  adapt passes and DNS lookup fails at runtime.  Five groups
  (``1.2.3.4.5``) is not IPv4-shaped and is skipped; free-form
  values (header values, vars/map values, respond bodies, matcher
  definitions) are excluded so version-like strings there don't
  false-positive.
- port out of range: ``:0`` or ``:>65535`` in an address/upstream
  token (site, upstream, bind/servers/admin/metrics listen
  addresses, and other non-free-form directive arguments).
- leading-zero IPv4 octet (``010.0.0.1``), address positions only
  (site/upstream/bind/listen): Go's IP parser rejects leading
  zeros and other parsers read them as octal, so Caddy treats the
  token as a hostname.  In an address position an all-numeric
  dotted token is unambiguously meant as an IP, so false-positive
  risk is near zero; generic/free-form contexts are skipped.

Each warning is ``{"line", "column", "message", "fix"}`` where
``fix`` is None or a join-tokens suggestion the raw editor can apply
with one click.
"""
import re

from caddyfile import _split_comment, parse, ParseError

_PORT_TOKEN_RE = re.compile(r"^:(\d{1,5}),?$")
_IPV4_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
_LABEL_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?$")
_SCHEME_HOST_RE = re.compile(
    r"^([A-Za-z][A-Za-z0-9+.-]*)://(\[[0-9A-Fa-f:]+\]|[^/:]+)$")

# Directives whose arguments are a list of host[:port] upstreams; a
# single-label hostname (docker service name etc.) counts as a host.
_UPSTREAM_DIRECTIVES = {"reverse_proxy", "php_fastcgi", "forward_auth"}

# Directives where a ":port" token after another token is legitimate
# (listen-address lists), free-form (field/value/body text), or where
# `caddy adapt` already rejects the extra token, so a lint would only
# add noise.  See module docstring.
_EXCLUDED_DIRECTIVES = {
    "bind", "default_bind", "servers", "admin", "metrics",
    "import", "invoke",
    "header", "request_header", "header_up", "header_down",
    "vars", "map", "env",
    "respond", "error", "abort",
    "tls", "acme_dns",
    "on", "exec",
    "output",  # log output: file paths look like dotted hostnames
    "dynamic",  # reverse_proxy dynamic a/srv <name> <port>
}

# Ancestors whose child lines are free-form values, not directives
# with host arguments (matcher definitions, map/header/basicauth/
# push blocks, event handlers, acme_dns provider config).
_EXCLUDED_ANCESTORS = {
    "map", "basicauth", "header", "push", "events", "acme_dns",
}

# Free-form value directives excluded from the invalid-IPv4 / port
# scan as well (a header value or respond body may legitimately be
# a version-like string).  Listen-address directives excluded from
# the detached-port lint (bind/servers/admin/metrics) ARE scanned
# here: 999.1.1.1 or :99999 there is just as wrong.
_FREE_FORM_DIRECTIVES = {
    "import", "invoke",
    "header", "request_header", "header_up", "header_down",
    "vars", "map", "env",
    "respond", "error", "abort",
    "acme_dns", "on", "exec", "dynamic",
}

# Address positions for the leading-zero-octet lint (see docstring).
_ADDRESS_DIRECTIVES = _UPSTREAM_DIRECTIVES | {
    "bind", "default_bind", "servers", "admin", "metrics",
    "resolver", "local_address",
}


def _tokens_with_columns(code):
    """[(token, start_column_1based)] respecting quotes."""
    tokens = []
    i = 0
    while i < len(code):
        while i < len(code) and code[i] in " \t":
            i += 1
        if i >= len(code):
            break
        start = i
        if code[i] in ('"', "`"):
            quote = code[i]
            i += 1
            while i < len(code):
                if code[i] == "\\" and quote == '"':
                    i += 2
                    continue
                if code[i] == quote:
                    i += 1
                    break
                i += 1
        else:
            while i < len(code) and code[i] not in " \t":
                i += 1
        tokens.append((code[start:i], start + 1))
    return tokens


def _is_dotted_hostname(token):
    labels = token.split(".")
    if len(labels) < 2:
        return False
    if not all(_LABEL_RE.match(label) for label in labels):
        return False
    # Final label must look like a TLD, not a number (that would be
    # a malformed IP) -- keeps "1.2.3" style tokens out.
    return labels[-1].isalpha() and len(labels[-1]) >= 2


def _host_kind(token, broad):
    """True if token is a host with NO port attached.

    ``broad`` (site/upstream contexts) also accepts single-label
    hostnames; the generic context requires an unambiguous host
    (IP, localhost, dotted hostname, scheme://host, [ipv6],
    *.dotted) so free-form values don't false-positive.
    """
    if not token or token.endswith(","):
        return False
    if token[0] in '"`@{/':
        return False
    if token == "*":
        return False
    if token.startswith("*."):
        return _is_dotted_hostname(token[2:])
    scheme = _SCHEME_HOST_RE.match(token)
    if scheme:
        host = scheme.group(2)
        return bool(_IPV4_RE.match(host) or host == "localhost"
                    or _is_dotted_hostname(host)
                    or host.startswith("[")
                    or (broad and _LABEL_RE.match(host)))
    if ":" in token:
        # Already host:port (or a bare IPv6 / placeholder): a
        # following :port is a separate upstream/address.
        return bool(re.match(r"^\[[0-9A-Fa-f:]+\]$", token))
    if _IPV4_RE.match(token) or token == "localhost":
        return True
    if _is_dotted_hostname(token):
        return True
    return bool(broad and _LABEL_RE.match(token))


def _detached_port_warnings(node, tokens, broad, line_no):
    """Warnings for host + :port token pairs in one token list.

    ``tokens`` is [(token, column)] for the argument/address tokens
    only (directive name excluded, so ``bind :443`` / ``servers
    :443`` / a lone ``:8080`` upstream never pair up).
    """
    warnings = []
    for index in range(1, len(tokens)):
        port_token, column = tokens[index]
        match = _PORT_TOKEN_RE.match(port_token)
        if not match:
            continue
        host = tokens[index - 1][0]
        if not _host_kind(host, broad):
            continue
        port = ":" + match.group(1)
        warnings.append({
            "line": line_no,
            "column": column,
            "message": (
                f"port {port} looks detached from {host} — "
                f"did you mean {host}{port}? "
                f"As written, {port} is a separate "
                f"{'address' if node.kind == 'site' else 'upstream'}"),
            "fix": {"action": "join", "host": host, "port": port,
                    "joined": host + port},
        })
    return warnings


_IPV4_SHAPE_RE = re.compile(r"^\d+\.\d+\.\d+\.\d+$")


def _authority(token):
    """(host, port_str_or_None) for an address-like token, or None.

    Handles scheme://host:port/path, host:port, :port, [ipv6]:port
    and CIDR host/prefix.  Quoted tokens, placeholders, matchers and
    multi-colon tokens (bare IPv6, times) return None.
    """
    token = token.rstrip(",")
    if not token or token[0] in '"`@{':
        return None
    if "://" in token:
        token = token.split("://", 1)[1]
    authority = token.split("/", 1)[0]
    if not authority:
        return None
    if authority.startswith("["):
        end = authority.find("]")
        if end == -1:
            return None
        rest = authority[end + 1:]
        if rest == "":
            return authority, None
        if rest.startswith(":"):
            return authority, rest[1:]
        return None
    if authority.count(":") == 1:
        host, port = authority.split(":", 1)
        return host, port
    if ":" in authority:
        return None
    return authority, None


def _address_warnings(tokens, line_no, address_context):
    """Invalid-IPv4, leading-zero and port-range warnings."""
    warnings = []
    for token, column in tokens:
        parsed = _authority(token)
        if parsed is None:
            continue
        host, port = parsed
        if _IPV4_SHAPE_RE.match(host):
            octets = host.split(".")
            bad = [o for o in octets if int(o) > 255]
            if bad:
                if len(bad) == 1:
                    detail = f"octet {bad[0]} > 255"
                else:
                    detail = "octets " + ", ".join(bad) + " > 255"
                warnings.append({
                    "line": line_no, "column": column,
                    "message": f"{host} is not a valid IPv4 "
                               f"address ({detail}) — Caddy treats "
                               "it as a hostname, so this will "
                               "fail DNS resolution at runtime",
                    "fix": None,
                })
            elif address_context:
                leading = [o for o in octets
                           if len(o) > 1 and o.startswith("0")]
                if leading:
                    corrected_host = ".".join(
                        str(int(o)) for o in octets)
                    corrected = token.replace(host, corrected_host, 1)
                    warnings.append({
                        "line": line_no, "column": column,
                        "message": (
                            f"{host} has a leading-zero octet "
                            f"({leading[0]}) — Go rejects leading "
                            "zeros in IPv4 addresses and other "
                            "parsers read them as octal; did you "
                            f"mean {corrected_host}?"),
                        "fix": {"action": "replace", "old": token,
                                "new": corrected},
                    })
        if port is not None and port.isdigit():
            value = int(port)
            if value == 0 or value > 65535:
                warnings.append({
                    "line": line_no, "column": column,
                    "message": f"port :{value} is out of range "
                               "(valid ports are 1-65535)",
                    "fix": None,
                })
    return warnings


def _line_tokens(text_lines, node):
    if not (1 <= node.line_no <= len(text_lines)):
        return []
    code, _comment = _split_comment(text_lines[node.line_no - 1])
    return _tokens_with_columns(code)


def _walk(node, ancestors):
    yield node, ancestors
    for child in node.children:
        yield from _walk(child, ancestors + [node])


def lint_warnings(text, document=None):
    """Return [{line, column, message, fix}] for a Caddyfile text.

    Never raises: unparseable text yields no lints (the parse error
    itself is reported by validation).
    """
    if not isinstance(text, str) or not text.strip():
        return []
    if document is None:
        try:
            document = parse(text)
        except ParseError:
            return []
    lines = text.splitlines()
    warnings = []
    seen_addresses = {}

    for node, ancestors in _walk(document.root, []):
        if node.kind == "site":
            tokens = _line_tokens(lines, node)
            # Drop the trailing "{" block token.
            if tokens and tokens[-1][0] == "{":
                tokens = tokens[:-1]
            warnings.extend(_detached_port_warnings(
                node, tokens, broad=True, line_no=node.line_no))
            warnings.extend(_address_warnings(
                tokens, node.line_no, address_context=True))
            for token, column in tokens:
                address = token.strip(",").lower()
                if not address or address == "{":
                    continue
                if address in seen_addresses:
                    warnings.append({
                        "line": node.line_no,
                        "column": column,
                        "message": (
                            f"duplicate site address {address!r} "
                            f"(first defined on line "
                            f"{seen_addresses[address]}) — check "
                            "this is intentional"),
                        "fix": None,
                    })
                else:
                    seen_addresses[address] = node.line_no
            continue
        if node.kind not in ("directive", "matcher") or node.opaque:
            continue
        if node.kind == "matcher":
            continue
        ancestor_names = [a.name for a in ancestors
                          if a.kind in ("directive", "matcher")]
        if any(a.kind == "matcher" for a in ancestors):
            continue
        if _EXCLUDED_ANCESTORS.intersection(ancestor_names):
            continue
        parent_name = ancestor_names[-1] if ancestor_names else ""
        upstream_context = (
            node.name in _UPSTREAM_DIRECTIVES
            or (node.name == "to"
                and parent_name in _UPSTREAM_DIRECTIVES))
        # Bare top-level line: usually a site address without braces
        # (single-site shorthand), e.g. "dns.home.arpa :8080" or
        # "example.com :443" followed by directives.  The address is
        # the node name, so include it as the first token.  Only
        # when the name itself is host-like -- a stray top-level
        # directive is adapt's problem, not a lint's.
        bare_site = (
            node.depth == 0
            and _host_kind(node.name, broad=False))
        tokens = _line_tokens(lines, node)
        if not tokens:
            continue
        if bare_site:
            if tokens and tokens[-1][0] == "{":
                tokens = tokens[:-1]
            warnings.extend(_detached_port_warnings(
                node, tokens, broad=True, line_no=node.line_no))
            warnings.extend(_address_warnings(
                tokens, node.line_no, address_context=True))
            continue
        # Argument tokens only: skip the directive name so a lone
        # ":8080" first argument never pairs with the name.
        arg_tokens = tokens[1:]
        if arg_tokens and arg_tokens[-1][0] == "{":
            arg_tokens = arg_tokens[:-1]
        if node.name not in _EXCLUDED_DIRECTIVES:
            warnings.extend(_detached_port_warnings(
                node, arg_tokens, broad=upstream_context,
                line_no=node.line_no))
        if node.name not in _FREE_FORM_DIRECTIVES:
            warnings.extend(_address_warnings(
                arg_tokens, node.line_no,
                address_context=upstream_context
                or node.name in _ADDRESS_DIRECTIVES))

    warnings.sort(key=lambda w: (w["line"] or 0, w["column"] or 0))
    return warnings
