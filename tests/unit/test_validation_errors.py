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
