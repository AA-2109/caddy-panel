"""Managed Caddy site for the panel's own homelab address.

Saving Settings -> Homelab domain upserts one site block in the
Caddyfile so the panel is reachable as
``https://<panel-hostname>.<homelab-domain>`` through Caddy (which
can then serve it with the internal CA / local_certs), instead of
only on the panel's own self-signed port:

    # Managed by Caddy Panel — panel address (updated from
    # Settings → Homelab domain; edits here are overwritten)
    caddy-panel.home.arpa {
        reverse_proxy https://127.0.0.1:8443 {
            transport http {
                tls_insecure_skip_verify
            }
        }
    }

The upstream defaults to the panel on the same host/container
(``https://127.0.0.1:<port>``); ``PANEL_UPSTREAM`` overrides it
when Caddy runs elsewhere, e.g. ``https://caddy-panel:8443``
for the panel-only Docker image.

Rules (deliberately conservative):
  - The managed comment marker identifies the block.  Only a marked
    block is ever replaced/regenerated.
  - A user-authored site with the same address but no marker is a
    conflict: it is reported and never modified.
  - Clearing the homelab domain leaves the managed site in place
    (no silent deletion of configuration); the user is told.
  - Everything else in the Caddyfile is preserved byte-for-byte:
    planning only splices the managed block's raw text in/out of
    the parsed top-level nodes.
"""
from dataclasses import dataclass, field

from caddyfile import ParseError, parse
from pihole import extract_hostnames

MARKER = "Managed by Caddy Panel — panel address"


def effective_upstream(port, upstream=""):
    """Managed-site upstream: explicit PANEL_UPSTREAM wins."""
    return (upstream or "").strip() or f"https://127.0.0.1:{int(port)}"


def render_panel_site(fqdn, port, upstream=""):
    """The canonical managed block (comment + site), tab-indented."""
    return (
        f"# {MARKER} (updated from Settings → Homelab domain; "
        "edits here are overwritten)\n"
        f"{fqdn} {{\n"
        f"\treverse_proxy {effective_upstream(port, upstream)} {{\n"
        "\t\ttransport http {\n"
        "\t\t\ttls_insecure_skip_verify\n"
        "\t\t}\n"
        "\t}\n"
        "}\n"
    )


@dataclass
class PanelSitePlan:
    # created | updated | unchanged | conflict | left-alone | off
    action: str
    candidate: str | None = None
    message: str = ""
    # Managed addresses being replaced (for Pi-hole cleanup).
    old_hostnames: list = field(default_factory=list)
    # Managed addresses currently in the file (any action).
    managed_hostnames: list = field(default_factory=list)


def _is_marker(node):
    return node.kind == "trivia" and MARKER in node.raw


def _managed_entries(children):
    """[(start_index, end_index, site_node)] for marked sites.

    The marker is the comment line immediately before the site
    (blank lines between marker and site are tolerated), or a
    marker comment inside the site block.  start..end covers the
    marker through the site, i.e. exactly what regeneration
    replaces.
    """
    entries = []
    for index, node in enumerate(children):
        if node.kind != "site":
            continue
        start = None
        look = index - 1
        while look >= 0 and children[look].kind == "trivia" \
                and not children[look].raw.strip():
            look -= 1
        if look >= 0 and _is_marker(children[look]):
            start = look
        elif any(_is_marker(child) for child in node.children):
            start = index
        if start is not None:
            entries.append((start, index, node))
    return entries


def _site_hostnames(node):
    return extract_hostnames([node.header])


def _conflict_site(children, managed_indexes, fqdn):
    """User-authored site already using the panel address, if any."""
    for index, node in enumerate(children):
        if index in managed_indexes:
            continue
        if node.kind == "site" and fqdn in _site_hostnames(node):
            return node
        # Bare-address shorthand parses as a top-level directive
        # named by the address; that is still the user's site.
        if node.kind == "directive" and \
                fqdn in extract_hostnames([node.name]):
            return node
    return None


def plan_panel_site(text, fqdn, port, upstream=""):
    """Plan the upsert.  Raises ParseError on an unparseable file."""
    fqdn = (fqdn or "").strip().lower()
    document = parse(text or "")
    children = document.root.children
    entries = _managed_entries(children)
    managed_hostnames = []
    for _start, _end, node in entries:
        for host in _site_hostnames(node):
            if host not in managed_hostnames:
                managed_hostnames.append(host)

    if not fqdn:
        if entries:
            return PanelSitePlan(
                action="left-alone",
                message="existing managed panel site "
                        + ", ".join(managed_hostnames)
                        + " left in the Caddyfile",
                managed_hostnames=managed_hostnames)
        return PanelSitePlan(action="off",
                             managed_hostnames=managed_hostnames)

    managed_indexes = {end for _s, end, _n in entries}
    conflict = _conflict_site(children, managed_indexes, fqdn)
    if conflict is not None:
        return PanelSitePlan(
            action="conflict",
            message=f"{fqdn} already exists in the Caddyfile "
                    "without the managed marker; it was not "
                    "modified",
            managed_hostnames=managed_hostnames)

    generated = render_panel_site(fqdn, port, upstream)
    if not entries:
        candidate = text or ""
        if candidate and not candidate.endswith("\n"):
            candidate += "\n"
        if candidate and not candidate.endswith("\n\n"):
            candidate += "\n"
        candidate += generated
        return PanelSitePlan(
            action="created", candidate=candidate,
            message=f"panel site {fqdn} created",
            managed_hostnames=managed_hostnames)

    old_hostnames = [h for h in managed_hostnames if h != fqdn]
    segments = [child.raw for child in children]
    if "".join(segments) != (text or ""):
        # Parser raw text should always concatenate back to the
        # original; if it ever does not, refuse to splice rather
        # than risk mangling the user's file.
        raise ParseError(
            "could not safely locate the managed panel site in "
            "the Caddyfile; it was not modified")
    if len(entries) == 1:
        start, end, _node = entries[0]
        existing = "".join(segments[start:end + 1])
        if existing.strip() == generated.strip():
            return PanelSitePlan(
                action="unchanged",
                message=f"managed panel site {fqdn} already "
                        "up to date",
                managed_hostnames=managed_hostnames)
    # Replace the first managed block, drop any duplicates.
    replaced = set()
    for start, end, _node in entries:
        replaced.update(range(start, end + 1))
    first_start = entries[0][0]
    candidate = "".join(
        generated if index == first_start else
        "" if index in replaced else segment
        for index, segment in enumerate(segments))
    return PanelSitePlan(
        action="updated", candidate=candidate,
        message=f"managed panel site updated to {fqdn}",
        old_hostnames=old_hostnames,
        managed_hostnames=managed_hostnames)


def panel_site_status(text, fqdn, port, upstream=""):
    """Status for the Settings homelab card; never raises.

    state: present | missing | conflict | left-in-place | off |
    error.  ``present`` means the managed block is in the file
    with the current address (it may still be regenerated on the
    next save if hand-edited).
    """
    fqdn = (fqdn or "").strip().lower()
    try:
        plan = plan_panel_site(text, fqdn, port, upstream)
    except ParseError as exc:
        return {"state": "error", "fqdn": fqdn,
                "label": "Caddyfile cannot be parsed",
                "detail": str(exc)}
    if plan.action in ("created",):
        return {"state": "missing", "fqdn": fqdn,
                "label": "Panel site missing from Caddyfile",
                "detail": "Saving homelab settings adds the managed "
                          f"{fqdn} site automatically."}
    if plan.action in ("updated", "unchanged"):
        detail = ("Saving homelab settings keeps it up to date."
                  if plan.action == "unchanged" else
                  "Saving homelab settings updates it to the "
                  "current hostname/domain.")
        return {"state": "present", "fqdn": fqdn,
                "label": f"Panel site {fqdn} in Caddyfile",
                "detail": detail}
    if plan.action == "conflict":
        return {"state": "conflict", "fqdn": fqdn,
                "label": f"{fqdn} already in Caddyfile (unmanaged)",
                "detail": "The panel will not modify a site it "
                          "does not manage. Remove or rename that "
                          "site, or add the managed marker comment "
                          "above it, then save again."}
    if plan.action == "left-alone":
        return {"state": "left-in-place", "fqdn": fqdn,
                "label": "Managed panel site left in Caddyfile: "
                         + ", ".join(plan.managed_hostnames),
                "detail": "The homelab domain is cleared, so the "
                          "site is no longer updated. Delete it in "
                          "the editor if you no longer want it."}
    return {"state": "off", "fqdn": fqdn,
            "label": "No panel site (homelab domain off)",
            "detail": "Set a homelab domain and save to add the "
                      "managed panel site automatically."}
