from catalog import CATALOG, CHECKLIST, catalog_counts, find_entry


def flatten(entries):
    for entry in entries:
        yield entry
        yield from flatten(entry.get("subdirectives") or [])


def test_catalog_is_large_and_grouped():
    counts = catalog_counts()
    assert counts["total"] >= 300
    assert counts["global"] >= 25
    assert counts["site"] >= 30
    assert counts["matcher"] >= 10
    assert counts["subdirectives"] >= 200
    assert len(counts["by_group"]) >= 10


def test_every_entry_has_description_and_group():
    for entry in flatten(CATALOG):
        assert entry["name"], entry
        assert entry["description"], entry["name"]
        assert entry["group"], entry["name"]
        assert entry["scope"], entry["name"]
        for arg in entry.get("args") or []:
            assert arg["name"]


def test_checklist_completeness():
    present = {(e["scope"], e["name"]) for e in flatten(CATALOG)}
    missing = []
    for scope, names in CHECKLIST.items():
        for name in names:
            if (scope, name) not in present:
                missing.append(f"{scope}:{name}")
    assert missing == []


def test_required_directives_present():
    for scope, name in [
            ("global", "email"), ("global", "acme_ca"),
            ("global", "admin"), ("global", "servers"),
            ("global", "order"), ("global", "log"),
            ("site", "reverse_proxy"), ("site", "file_server"),
            ("site", "tls"), ("site", "encode"),
            ("site", "header"), ("site", "rewrite"),
            ("site", "redir"), ("site", "respond"),
            ("site", "log"), ("site", "handle"),
            ("site", "try_files"), ("site", "php_fastcgi"),
            ("site", "templates"), ("site", "push"),
            ("site", "request_body"), ("site", "abort"),
            ("site", "error"), ("site", "vars"),
            ("site", "map"), ("site", "acme_server"),
            ("site", "bind"), ("site", "forward_auth"),
            ("site", "intercept"), ("site", "request_header"),
            ("matcher", "path"), ("matcher", "host"),
            ("matcher", "method"), ("matcher", "header_regexp"),
            ("matcher", "remote_ip"), ("matcher", "expression"),
            ("matcher", "not"), ("matcher", "file")]:
        assert find_entry(scope, name), f"{scope}:{name}"


def test_reverse_proxy_subdirectives():
    entry = find_entry("site", "reverse_proxy")
    subs = {s["name"] for s in entry["subdirectives"]}
    for name in ["lb_policy", "health_uri", "health_interval",
                 "header_up", "header_down", "transport",
                 "flush_interval", "buffer_requests",
                 "buffer_responses", "max_buffer_size",
                 "replace_status", "handle_response", "dynamic",
                 "trusted_proxies"]:
        assert name in subs, name
