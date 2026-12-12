"""Unit tests: validation errors carry line numbers.

The user complaint: the validator declared "unmatched closing
brace" without pointing where.  Parser errors, structural
validation, and `caddy adapt` output must all surface structured
{line, column, message} locations.
"""
import pytest

from caddy_client import CaddyClient, ValidationError, parse_adapt_errors
from caddyfile import ParseError, parse


def test_unmatched_closing_brace_reports_its_line():
    # His case: bare site address, then a stray closing brace.
    with pytest.raises(ParseError) as caught:
        parse("plex.home.arpa\n}\n")
    assert caught.value.line == 2
    assert caught.value.column == 1
    assert "line 2" in str(caught.value)
    assert caught.value.to_dict() == {
        "line": 2, "column": 1,
        "message": "unmatched closing brace '}'"}


def test_unmatched_closing_brace_after_valid_block():
    with pytest.raises(ParseError) as caught:
        parse("a.lan {\n\trespond \"ok\"\n}\n\n  }\n")
    assert caught.value.line == 5
    assert caught.value.column == 3


def test_unclosed_block_reports_opening_line():
    with pytest.raises(ParseError) as caught:
        parse("a.lan {\n\trespond \"ok\"\n}\n\nb.lan {\n\treverse_proxy x:1\n")
    assert caught.value.line == 5
    assert "unclosed block" in caught.value.message


def test_structural_validation_errors_have_lines():
    doc = parse("x.lan {\n\trespond \"ok\"\n}\n{\n\tdebug\n}\n")
    errors = doc.validate_errors()
    assert errors and errors[0]["line"] == 4
    assert "first block" in errors[0]["message"]
    assert doc.validate()[0].startswith("line 4: ")


def test_invalid_directive_name_has_line():
    doc = parse("x.lan {\n\tfoo!!bar baz\n}\n")
    errors = doc.validate_errors()
    assert any(e["line"] == 2 and "invalid directive" in e["message"]
               for e in errors)


def test_node_dict_carries_line_for_editor_mapping():
    doc = parse("a.lan {\n\treverse_proxy localhost:8080\n}\n")
    site = doc.to_dict()["children"][0]
    assert site["line"] == 1
    assert site["children"][0]["line"] == 2


@pytest.mark.parametrize("detail,expected", [
    ("Error: adapting config using caddyfile: "
     "/tmp/tmp123.Caddyfile:3: unrecognized directive: foo",
     [{"line": 3, "column": None,
       "message": "unrecognized directive: foo"}]),
    ("adapting config using caddyfile: Caddyfile:2:5: "
     "unrecognized directive or block: bar",
     [{"line": 2, "column": 5,
       "message": "unrecognized directive or block: bar"}]),
    ('Caddy admin API returned HTTP 400: {"error":"adapting config '
     'using caddyfile: Caddyfile:7: unrecognized directive: baz"}',
     [{"line": 7, "column": None,
       "message": "unrecognized directive: baz"}]),
    ("some error without a location", []),
    ("", []),
])
def test_parse_adapt_errors(detail, expected):
    assert parse_adapt_errors(detail) == expected


def test_adapt_parse_error_is_structured():
    client = CaddyClient(caddy_bin="/nonexistent/caddy")
    with pytest.raises(ValidationError) as caught:
        client.adapt("plex.home.arpa\n}\n")
    assert caught.value.errors == [{
        "line": 2, "column": 1,
        "message": "unmatched closing brace '}'"}]


def test_adapt_binary_error_is_structured(tmp_path):
    fake = tmp_path / "caddy"
    fake.write_text(
        "#!/bin/sh\n"
        "echo \"Error: adapting config using caddyfile: $3:4: "
        "unrecognized directive: nope\" >&2\n"
        "exit 1\n")
    fake.chmod(0o755)
    client = CaddyClient(caddy_bin=str(fake))
    with pytest.raises(ValidationError) as caught:
        client.adapt("a.lan {\n\tnope\n}\n")
    assert caught.value.errors == [{
        "line": 4, "column": None,
        "message": "unrecognized directive: nope"}]


def test_double_close_brace_reports_second_brace():
    # His case: global block ends with `}}` - first closes it,
    # second is unmatched at line 4 column 2, NOT "unclosed
    # block" pointing at line 1.
    with pytest.raises(ParseError) as caught:
        parse("{\n\tlocal_certs\n\t# comment\n}}\n")
    assert caught.value.line == 4
    assert caught.value.column == 2
    assert caught.value.message == "unmatched closing brace '}'"


def test_spaced_double_close_brace():
    with pytest.raises(ParseError) as caught:
        parse("{\n\tdebug\n} }\n")
    assert (caught.value.line, caught.value.column) == (3, 3)
    assert "unmatched" in caught.value.message


def test_close_then_open_same_line():
    with pytest.raises(ParseError) as caught:
        parse("a.lan {\n\trespond \"ok\"\n}{\n")
    assert (caught.value.line, caught.value.column) == (3, 2)
    assert "after closing brace" in caught.value.message


def test_nested_double_close_consumed_by_ancestors():
    # `}}` closing two nested blocks: both braces accounted for.
    doc = parse("a.lan {\n\thandle {\n\t\trespond \"ok\"\n\t}}\n")
    assert doc.validate_errors() == []


def test_nested_triple_close_reports_extra():
    with pytest.raises(ParseError) as caught:
        parse("a.lan {\n\thandle {\n\t\trespond \"ok\"\n\t}}}\n")
    assert (caught.value.line, caught.value.column) == (4, 4)
    assert "unmatched" in caught.value.message


def test_braces_in_quotes_placeholders_comments_heredocs_ignored():
    parse("a.lan {\n\trespond \"}\" 200\n}\n")
    parse("a.lan {\n\treverse_proxy {$BACKEND}\n}\n")
    parse("# }\na.lan {\n\trespond \"ok\" # }\n}\n")
    parse("a.lan {\n\trespond <<EOF\n}\nEOF\n}\n")


def test_first_structural_error_wins_over_unclosed():
    # Extra brace on line 3 is reported even though a later block
    # is also unclosed.
    with pytest.raises(ParseError) as caught:
        parse("a.lan {\n}\n}\nb.lan {\n")
    assert caught.value.line == 3
    assert "unmatched" in caught.value.message


def test_empty_block_serializes_with_braces():
    # Add block { } with no subdirectives yet must round-trip as a
    # real (empty) block, not silently vanish.
    from caddyfile import apply_model
    original = "a.lan {\n\treverse_proxy localhost:8080\n}\n"
    doc = parse(original)
    model = doc.to_dict()
    proxy = model["children"][0]["children"][0]
    proxy["block"] = True
    proxy["children"] = []
    out = apply_model(original, model)
    assert "reverse_proxy localhost:8080 {" in out
    assert out.count("}") == 2


class _FakeResponse:
    def __init__(self, body=b"{}"):
        self.status = 200
        self._body = body

    def read(self):
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def test_adapt_empty_binary_uses_admin_api_without_warning():
    # Panel-only Docker image: no local binary by design, the
    # real Caddy validates via its admin API. That is the normal
    # path, not a fallback worth warning about on every save.
    seen = {}

    def fake_urlopen(request, timeout=None):
        seen["url"] = request.full_url
        return _FakeResponse(b'{"apps": {}}')

    client = CaddyClient(admin_url="http://caddy:2019",
                         caddy_bin="", urlopen=fake_urlopen)
    result = client.adapt("a.lan {\n\treverse_proxy x:1\n}\n")
    assert result.method == "admin-api"
    assert result.adapted_json == b'{"apps": {}}'
    assert result.warnings == []
    assert seen["url"] == "http://caddy:2019/adapt"
    assert client.version() is None
    assert client.binary_path() is None


def test_adapt_empty_binary_unreachable_api_is_parser_only():
    import urllib.error

    def refusing_urlopen(request, timeout=None):
        raise urllib.error.URLError("connection refused")

    client = CaddyClient(admin_url="http://caddy:2019",
                         caddy_bin="", urlopen=refusing_urlopen)
    result = client.adapt("a.lan {\n\treverse_proxy x:1\n}\n")
    assert result.method == "parser-only"
    assert result.adapted_json is None
    messages = [w["message"] for w in result.warnings]
    assert any("admin API unreachable" in m for m in messages)
    assert not any("binary not found" in m for m in messages)


def test_adapt_missing_configured_binary_still_warns():
    # A configured-but-missing binary (broken LXC install) keeps
    # the explicit fallback warning.
    def fake_urlopen(request, timeout=None):
        return _FakeResponse(b"{}")

    client = CaddyClient(caddy_bin="/nonexistent/caddy",
                         urlopen=fake_urlopen)
    result = client.adapt("a.lan {\n\treverse_proxy x:1\n}\n")
    assert result.method == "admin-api"
    messages = [w["message"] for w in result.warnings]
    assert any("adapted via the admin API instead" in m
               for m in messages)
