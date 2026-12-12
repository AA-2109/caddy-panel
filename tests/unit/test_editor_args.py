"""Regression tests for structured-editor argument mapping.

The editor maps a directive's raw args onto catalog argument specs in
JavaScript (app/static/catalog.js: mapArgsToSpecs). The bug: an
optional leading "matcher?" spec swallowed the first real argument, so
``reverse_proxy 192.168.100.52:32400`` showed the upstream in the
matcher field with upstreams empty. These tests run the real JS
against the real catalog specs via node.
"""
import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "app"))
from catalog import find_entry  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
CATALOG_JS = ROOT / "app" / "static" / "catalog.js"

NODE = shutil.which("node")
pytestmark = pytest.mark.skipif(NODE is None, reason="node not available")


def map_args(scope, name, args):
    entry = find_entry(scope, name)
    assert entry is not None, f"no catalog entry {scope}/{name}"
    script = (
        "const {mapArgsToSpecs} = require(process.argv[1]);"
        "const specs = JSON.parse(process.argv[2]);"
        "const args = JSON.parse(process.argv[3]);"
        "console.log(JSON.stringify(mapArgsToSpecs(specs, args)));"
    )
    out = subprocess.run(
        [NODE, "-e", script, str(CATALOG_JS),
         json.dumps(entry["args"]), json.dumps(args)],
        capture_output=True, text=True, timeout=30, check=True)
    result = json.loads(out.stdout)
    values = {spec["name"]: value
              for spec, value in zip(entry["args"], result["values"])}
    return values, result["extra"]


# --- reverse_proxy: the reported bug ------------------------------------

def test_reverse_proxy_bare_upstream_is_not_a_matcher():
    values, extra = map_args("site", "reverse_proxy",
                             ["192.168.100.52:32400"])
    assert values["matcher"] == ""
    assert values["upstreams"] == "192.168.100.52:32400"
    assert extra == ""


def test_reverse_proxy_multiple_upstreams_without_matcher():
    values, _ = map_args("site", "reverse_proxy",
                         ["localhost:8080", "localhost:8081"])
    assert values["matcher"] == ""
    assert values["upstreams"] == "localhost:8080 localhost:8081"


def test_reverse_proxy_named_matcher():
    values, _ = map_args("site", "reverse_proxy",
                         ["@api", "localhost:8080"])
    assert values["matcher"] == "@api"
    assert values["upstreams"] == "localhost:8080"


def test_reverse_proxy_path_matcher():
    values, _ = map_args("site", "reverse_proxy",
                         ["/api/*", "localhost:8080", "localhost:8081"])
    assert values["matcher"] == "/api/*"
    assert values["upstreams"] == "localhost:8080 localhost:8081"


def test_reverse_proxy_star_matcher():
    values, _ = map_args("site", "reverse_proxy",
                         ["*", "https://backend:8443"])
    assert values["matcher"] == "*"
    assert values["upstreams"] == "https://backend:8443"


# --- same class: other directives with optional leading matcher ---------

@pytest.mark.parametrize("scope,name,args,expected", [
    ("site", "encode", ["gzip", "zstd"],
     {"matcher": "", "formats": "gzip zstd"}),
    ("site", "encode", ["@static", "gzip"],
     {"matcher": "@static", "formats": "gzip"}),
    ("site", "header", ["Cache-Control", "max-age=3600"],
     {"matcher": "", "field": "Cache-Control",
      "value_or_find": "max-age=3600"}),
    ("site", "redir", ["https://example.com{uri}"],
     {"matcher": "", "to": "https://example.com{uri}"}),
    ("site", "respond", ['"Hello"'],
     {"matcher": "", "body_or_status": '"Hello"'}),
    ("site", "respond", ["@api", "404"],
     {"matcher": "@api", "body_or_status": "404"}),
    ("site", "try_files", ["{path}", "{path}/", "/index.php"],
     {"matcher": "", "files": "{path} {path}/ /index.php"}),
    ("site", "php_fastcgi", ["unix//run/php/php-fpm.sock"],
     {"matcher": "", "upstream": "unix//run/php/php-fpm.sock"}),
    ("site", "forward_auth", ["localhost:9000"],
     {"matcher": "", "upstream": "localhost:9000"}),
    ("site", "root", ["/var/www/html"],
     {"matcher": "", "path": "/var/www/html"}),
    ("site", "basicauth", ["alice", "$2a$14$hash"],
     {"matcher": "", "username": "alice",
      "hashed_password": "$2a$14$hash"}),
    ("site", "file_server", [],
     {"matcher": ""}),
    ("site", "file_server", ["@static"],
     {"matcher": "@static"}),
])
def test_optional_matcher_mapping(scope, name, args, expected):
    values, extra = map_args(scope, name, args)
    for key, want in expected.items():
        assert values[key] == want, (name, args, values)
    assert extra == ""


def test_handle_required_matcher_stays_positional():
    values, _ = map_args("site", "handle", ["/api/*"])
    assert values["matcher"] == "/api/*"


# --- same class: optional name before required pattern ------------------

def test_path_regexp_without_name():
    values, _ = map_args("matcher", "path_regexp", ["^/old/(.*)$"])
    assert values["name"] == ""
    assert values["pattern"] == "^/old/(.*)$"


def test_path_regexp_with_name():
    values, _ = map_args("matcher", "path_regexp",
                         ["old", "^/old/(.*)$"])
    assert values["name"] == "old"
    assert values["pattern"] == "^/old/(.*)$"


def test_header_regexp_without_name():
    values, _ = map_args("matcher", "header_regexp",
                         ["User-Agent", "bot"])
    assert values["name"] == ""
    assert values["field"] == "User-Agent"
    assert values["pattern"] == "bot"


def test_tls_single_optional_arg_is_cert():
    values, _ = map_args("site", "tls", ["cert.pem"])
    assert values["cert_file"] == "cert.pem"
    assert values["key_file"] == ""
