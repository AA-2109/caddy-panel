"""Unit tests: managed panel site planning (panel_site)."""
import pytest

import panel_site
from panel_site import MARKER, plan_panel_site, render_panel_site

BASE = """{
\temail admin@example.com
}

# main app
app.home.arpa {
\treverse_proxy localhost:8080
}
"""
FQDN = "caddy-panel.home.arpa"


def test_render_block():
    block = render_panel_site(FQDN, 8443)
    assert MARKER in block
    assert f"{FQDN} {{" in block
    assert "reverse_proxy https://127.0.0.1:8443 {" in block
    assert "transport http {" in block
    assert "tls_insecure_skip_verify" in block


def test_create_appends_and_preserves_existing():
    plan = plan_panel_site(BASE, FQDN, 8443)
    assert plan.action == "created"
    assert plan.candidate.startswith(BASE)
    assert plan.candidate.endswith(render_panel_site(FQDN, 8443))
    assert "\n\n# " + MARKER in plan.candidate


def test_create_in_empty_and_unterminated_files():
    assert plan_panel_site("", FQDN, 8443).candidate == \
        render_panel_site(FQDN, 8443)
    plan = plan_panel_site("app.home.arpa {\n\trespond \"x\"\n}",
                           FQDN, 8443)
    assert plan.candidate.startswith(
        "app.home.arpa {\n\trespond \"x\"\n}\n\n# ")


def test_unchanged_when_block_already_canonical():
    text = BASE + "\n" + render_panel_site(FQDN, 8443)
    plan = plan_panel_site(text, FQDN, 8443)
    assert plan.action == "unchanged"
    assert plan.candidate is None
    assert plan.old_hostnames == []


def test_address_change_replaces_not_duplicates():
    text = BASE + "\n" + render_panel_site("old.home.arpa", 8443)
    plan = plan_panel_site(text, FQDN, 8443)
    assert plan.action == "updated"
    assert plan.old_hostnames == ["old.home.arpa"]
    assert "old.home.arpa" not in plan.candidate
    assert plan.candidate.count(MARKER) == 1
    assert plan.candidate.startswith(BASE)
    assert render_panel_site(FQDN, 8443) in plan.candidate


def test_hand_edited_managed_block_regenerated():
    text = BASE + "\n" + render_panel_site(FQDN, 8443).replace(
        "127.0.0.1:8443", "127.0.0.1:9999")
    plan = plan_panel_site(text, FQDN, 8443)
    assert plan.action == "updated"
    assert "9999" not in plan.candidate
    assert plan.old_hostnames == []


def test_duplicate_managed_blocks_collapsed():
    text = (BASE + "\n" + render_panel_site("a.home.arpa", 8443)
            + "\n" + render_panel_site("b.home.arpa", 8443))
    plan = plan_panel_site(text, FQDN, 8443)
    assert plan.action == "updated"
    assert plan.candidate.count(MARKER) == 1
    assert sorted(plan.old_hostnames) == ["a.home.arpa",
                                          "b.home.arpa"]


def test_unmanaged_same_address_is_conflict():
    text = BASE + f"\n{FQDN} {{\n\treverse_proxy localhost:9000\n}}\n"
    plan = plan_panel_site(text, FQDN, 8443)
    assert plan.action == "conflict"
    assert plan.candidate is None


def test_unmanaged_bare_address_is_conflict():
    text = BASE + f"\n{FQDN}\nreverse_proxy localhost:9000\n"
    assert plan_panel_site(text, FQDN, 8443).action == "conflict"


def test_conflict_even_when_managed_block_exists_elsewhere():
    text = (BASE + "\n" + render_panel_site("old.home.arpa", 8443)
            + f"\n{FQDN} {{\n\trespond \"mine\"\n}}\n")
    plan = plan_panel_site(text, FQDN, 8443)
    assert plan.action == "conflict"
    assert plan.candidate is None
    assert plan.managed_hostnames == ["old.home.arpa"]


def test_marker_inside_block_counts_as_managed():
    text = BASE + (
        f"\nold.home.arpa {{\n\t# {MARKER}\n"
        "\treverse_proxy https://127.0.0.1:8443\n}\n")
    plan = plan_panel_site(text, FQDN, 8443)
    assert plan.action == "updated"
    assert plan.old_hostnames == ["old.home.arpa"]


def test_clearing_domain_leaves_site_alone():
    text = BASE + "\n" + render_panel_site(FQDN, 8443)
    plan = plan_panel_site(text, "", 8443)
    assert plan.action == "left-alone"
    assert plan.candidate is None
    assert plan.managed_hostnames == [FQDN]
    assert plan_panel_site(BASE, "", 8443).action == "off"


def test_status_states():
    status = panel_site.panel_site_status
    assert status(BASE, FQDN, 8443)["state"] == "missing"
    present = BASE + "\n" + render_panel_site(FQDN, 8443)
    assert status(present, FQDN, 8443)["state"] == "present"
    conflict = BASE + f"\n{FQDN} {{\n\trespond \"x\"\n}}\n"
    assert status(conflict, FQDN, 8443)["state"] == "conflict"
    assert status(present, "", 8443)["state"] == "left-in-place"
    assert status(BASE, "", 8443)["state"] == "off"
    assert status("app {\n", FQDN, 8443)["state"] == "error"


def test_unparseable_raises():
    with pytest.raises(Exception):
        plan_panel_site("app.home.arpa {\n", FQDN, 8443)


def test_render_block_with_explicit_upstream():
    # Panel-only Docker: Caddy is in another container, so the
    # managed site must proxy to the panel container by name,
    # not to Caddy's own 127.0.0.1.
    block = render_panel_site(FQDN, 8443, "https://caddy-panel:8443")
    assert "reverse_proxy https://caddy-panel:8443 {" in block
    assert "127.0.0.1" not in block


def test_effective_upstream_defaults_to_localhost():
    assert panel_site.effective_upstream(8443) == \
        "https://127.0.0.1:8443"
    assert panel_site.effective_upstream(8443, "  ") == \
        "https://127.0.0.1:8443"
    assert panel_site.effective_upstream(
        8443, " https://caddy-panel:8443 ") == \
        "https://caddy-panel:8443"


def test_plan_with_upstream_create_and_unchanged():
    plan = plan_panel_site(BASE, FQDN, 8443,
                           "https://caddy-panel:8443")
    assert plan.action == "created"
    assert "reverse_proxy https://caddy-panel:8443 {" \
        in plan.candidate
    again = plan_panel_site(plan.candidate, FQDN, 8443,
                            "https://caddy-panel:8443")
    assert again.action == "unchanged"
    # Switching back to the co-located default regenerates.
    local = plan_panel_site(plan.candidate, FQDN, 8443)
    assert local.action == "updated"
    assert "reverse_proxy https://127.0.0.1:8443 {" \
        in local.candidate
