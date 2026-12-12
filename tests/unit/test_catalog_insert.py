"""Tests for structured-editor catalog click-to-insert routing.

Clicking a reference entry used to dead-end in an informational
banner for subdirectives ("health_method is a subdirective of
site.reverse_proxy — add it from that directive's menu"). The routing
decision lives in app/static/catalog.js: planCatalogInsert(). These
tests run the real JS against the real catalog via node.
"""
import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "app"))
from catalog import CATALOG, find_entry  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
CATALOG_JS = ROOT / "app" / "static" / "catalog.js"

NODE = shutil.which("node")
pytestmark = pytest.mark.skipif(NODE is None, reason="node not available")


def node(id, kind, name="", header="", args=None, children=None):
    return {"id": id, "kind": kind, "name": name, "header": header,
            "args": args or [], "children": children or []}


def site(id, header, children=None):
    return node(id, "site", header=header, children=children)


def directive(id, name, args=None, children=None):
    return node(id, "directive", name=name, args=args, children=children)


def plan(model_children, scope, name):
    entry = find_entry(scope, name)
    assert entry is not None, f"no catalog entry {scope}/{name}"
    script = (
        "const {flattenCatalog, planCatalogInsert} ="
        " require(process.argv[1]);"
        "let input = '';"
        "process.stdin.on('data', (d) => { input += d; });"
        "process.stdin.on('end', () => {"
        "const {catalog, model, entry} = JSON.parse(input);"
        "const flat = flattenCatalog(catalog);"
        "const plan = planCatalogInsert(model, flat, entry);"
        "console.log(JSON.stringify({action: plan.action,"
        " choices: plan.choices.map((c) => ({label: c.label,"
        " parentId: c.parent ? c.parent.id : null,"
        " existingId: c.existing ? c.existing.id : null,"
        " ancestors: c.ancestors || null,"
        " chainFromScope: c.chainFromScope || null,"
        " newSite: Boolean(c.newSite),"
        " ensureGlobal: Boolean(c.ensureGlobal),"
        " createMatcherDef: Boolean(c.createMatcherDef),"
        " special: c.special || null}))}));"
        "});"
    )
    payload = json.dumps({"catalog": CATALOG,
                          "model": {"children": model_children},
                          "entry": entry})
    out = subprocess.run(
        [NODE, "-e", script, str(CATALOG_JS)],
        input=payload, capture_output=True, text=True, timeout=30,
        check=True)
    return json.loads(out.stdout)


MINIFLUX = lambda children=None: site(  # noqa: E731
    "s1", "miniflux.home.arpa", children)
PROXY = lambda id="p1", children=None: directive(  # noqa: E731
    id, "reverse_proxy", ["192.168.100.84:8080"], children)


# --- the reported bug: subdirective click -------------------------------

def test_health_method_single_reverse_proxy_inserts_there():
    result = plan([MINIFLUX([PROXY()])],
                  "site.reverse_proxy", "health_method")
    assert result["action"] == "apply"
    [choice] = result["choices"]
    assert choice["parentId"] == "p1"
    assert "miniflux.home.arpa" in choice["label"]
    assert "reverse_proxy" in choice["label"]


def test_health_method_multiple_reverse_proxies_chooser():
    result = plan(
        [MINIFLUX([PROXY("p1")]),
         site("s2", "plex.home.arpa", [PROXY("p2")])],
        "site.reverse_proxy", "health_method")
    assert result["action"] == "choose"
    assert [c["parentId"] for c in result["choices"]] == ["p1", "p2"]
    assert "plex.home.arpa" in result["choices"][1]["label"]


def test_health_method_no_reverse_proxy_creates_it_in_only_site():
    result = plan([MINIFLUX()], "site.reverse_proxy", "health_method")
    assert result["action"] == "apply"
    [choice] = result["choices"]
    assert choice["parentId"] == "s1"
    assert choice["ancestors"] == ["reverse_proxy"]
    assert choice["chainFromScope"] == "site"


def test_health_method_no_reverse_proxy_many_sites_chooser():
    result = plan([MINIFLUX(), site("s2", "plex.home.arpa")],
                  "site.reverse_proxy", "health_method")
    assert result["action"] == "choose"
    labels = [c["label"] for c in result["choices"]]
    assert any("Create reverse_proxy › health_method in "
               "miniflux.home.arpa" == label for label in labels)
    assert any(label.startswith("New site block") for label in labels)


def test_health_method_no_sites_creates_site_and_chain():
    result = plan([], "site.reverse_proxy", "health_method")
    assert result["action"] == "apply"
    [choice] = result["choices"]
    assert choice["newSite"] is True
    assert choice["ancestors"] == ["reverse_proxy"]


def test_health_method_already_present_highlights_existing():
    existing = directive("h1", "health_method", ["HEAD"])
    result = plan([MINIFLUX([PROXY(children=[existing])])],
                  "site.reverse_proxy", "health_method")
    assert result["action"] == "apply"
    [choice] = result["choices"]
    assert choice["existingId"] == "h1"
    assert "already has health_method" in choice["label"]


def test_deep_subdirective_creates_missing_transport():
    result = plan([MINIFLUX([PROXY()])],
                  "site.reverse_proxy.transport",
                  "tls_insecure_skip_verify")
    assert result["action"] == "apply"
    [choice] = result["choices"]
    assert choice["parentId"] == "p1"
    assert choice["ancestors"] == ["transport"]
    assert choice["chainFromScope"] == "site.reverse_proxy"


# --- site directives, global options, matchers ---------------------------

def test_site_directive_single_site():
    result = plan([MINIFLUX()], "site", "encode")
    assert result["action"] == "apply"
    assert result["choices"][0]["parentId"] == "s1"


def test_site_directive_many_sites_chooser_with_new_site():
    result = plan([MINIFLUX(), site("s2", "plex.home.arpa")],
                  "site", "encode")
    assert result["action"] == "choose"
    assert result["choices"][-1]["newSite"] is True


def test_site_directive_no_sites_creates_site():
    result = plan([], "site", "encode")
    assert result["action"] == "apply"
    assert result["choices"][0]["newSite"] is True


def test_site_directive_handle_is_a_target():
    handle = directive("hd1", "handle", ["/api/*"])
    result = plan([MINIFLUX([handle])], "site", "encode")
    assert result["action"] == "choose"
    parent_ids = [c["parentId"] for c in result["choices"]]
    assert parent_ids[:2] == ["s1", "hd1"]


def test_global_option_creates_global_block():
    result = plan([MINIFLUX()], "global", "local_certs")
    assert result["action"] == "apply"
    [choice] = result["choices"]
    assert choice["ensureGlobal"] is True
    assert choice["ancestors"] == []


def test_global_option_existing_global_and_duplicate():
    global_node = node("g1", "global", children=[
        directive("d1", "local_certs")])
    result = plan([global_node, MINIFLUX()], "global", "local_certs")
    [choice] = result["choices"]
    assert choice["parentId"] == "g1"
    assert choice["existingId"] == "d1"


def test_global_subdirective_creates_log_chain():
    result = plan([node("g1", "global")], "global.log", "level")
    [choice] = result["choices"]
    assert choice["parentId"] == "g1"
    assert choice["ancestors"] == ["log"]
    assert choice["chainFromScope"] == "global"


def test_matcher_into_existing_matcher_definition():
    matcher = node("m1", "matcher", name="@api")
    result = plan([MINIFLUX([matcher])], "matcher", "path")
    assert result["action"] == "apply"
    assert result["choices"][0]["parentId"] == "m1"


def test_matcher_creates_definition_in_only_site():
    result = plan([MINIFLUX()], "matcher", "path")
    [choice] = result["choices"]
    assert choice["parentId"] == "s1"
    assert choice["createMatcherDef"] is True


def test_matcher_no_sites_creates_site_and_definition():
    result = plan([], "matcher", "path")
    [choice] = result["choices"]
    assert choice["newSite"] is True
    assert choice["createMatcherDef"] is True


# --- pseudo block entries -------------------------------------------------

@pytest.mark.parametrize("scope,name,special", [
    ("site", "site_block", "site-block"),
    ("site", "snippet", "snippet"),
])
def test_pseudo_block_entries(scope, name, special):
    result = plan([MINIFLUX()], scope, name)
    assert result["action"] == "apply"
    assert result["choices"][0]["special"] == special


def test_pseudo_global_block_existing_focuses_it():
    result = plan([node("g1", "global")], "global", "global_block")
    [choice] = result["choices"]
    assert choice["existingId"] == "g1"


def test_pseudo_matcher_definition_chooser():
    result = plan([MINIFLUX(), site("s2", "plex.home.arpa")],
                  "site", "matcher")
    assert result["action"] == "choose"
    assert all(c["createMatcherDef"] for c in result["choices"])
