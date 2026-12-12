import copy

import pytest

from caddyfile import ParseError, apply_model, parse

REALISTIC = """# Global comment
{
\temail admin@example.com
\tacme_ca https://acme.example.com/directory
\tservers {
\t\tprotocols h1 h2 h3
\t}
}

(common) {
\theader {
\t\tX-Content-Type-Options nosniff
\t}
}

app.home.lan, www.home.lan {
\timport common
\tencode gzip zstd
\treverse_proxy {$BACKEND:localhost:8080} {
\t\theader_up X-Real-IP {remote_host}
\t\thealth_uri /healthz
\t}
\tlog {
\t\toutput file /var/log/caddy/app.log
\t}
}

files.home.lan {
\troot * /srv/files
\tfile_server browse
\tbasicauth {
\t\tadmin $2a$14$abcdefghijklmnopqrstuv
\t}
}

api.home.lan {
\t@api path /api/*
\thandle @api {
\t\treverse_proxy localhost:9000
\t}
\thandle {
\t\trespond "not found" 404
\t}
}

unknown.home.lan {
\tsome_future_directive with args {
\t\tnested_option value # inline comment
\t}
\trespond `backtick body` 200
}
"""


def test_round_trip_verbatim():
    assert parse(REALISTIC).serialize() == REALISTIC


def test_round_trip_via_model_unchanged():
    model = parse(REALISTIC).to_dict()
    assert apply_model(REALISTIC, copy.deepcopy(model)) == REALISTIC


def test_sites_and_globals_extracted():
    doc = parse(REALISTIC)
    assert doc.global_options()
    names = [s["header"] for s in doc.sites()]
    assert "app.home.lan, www.home.lan" in names
    app_site = next(s for s in doc.sites()
                    if s["header"].startswith("app."))
    assert app_site["upstreams"] == ["{$BACKEND:localhost:8080}"]
    assert "reverse_proxy" in app_site["directives"]
    assert [s.name for s in doc.snippets()] == ["common"]


def test_edit_one_directive_preserves_rest():
    model = parse(REALISTIC).to_dict()
    site = next(c for c in model["children"]
                if c["kind"] == "site" and "app." in c["header"])
    proxy = next(c for c in site["children"]
                 if c["name"] == "reverse_proxy")
    proxy["args"] = ["localhost:9999"]
    out = apply_model(REALISTIC, model)
    assert "reverse_proxy localhost:9999 {" in out
    # Comments and unknown directives survive untouched.
    assert "# Global comment" in out
    assert "some_future_directive with args {" in out
    assert "nested_option value # inline comment" in out
    assert "www.home.lan" in out


def test_add_and_remove_site():
    model = parse(REALISTIC).to_dict()
    model["children"] = [
        c for c in model["children"]
        if not (c["kind"] == "site" and "files." in c["header"])]
    model["children"].append({
        "id": "new-1", "kind": "site", "name": "",
        "header": "new.home.lan", "args": [], "comment": "",
        "block": True, "opaque": False, "text": "",
        "children": [{
            "id": "new-2", "kind": "directive",
            "name": "reverse_proxy", "header": "",
            "args": ["localhost:7000"], "comment": "",
            "block": False, "opaque": False, "text": "",
            "children": []}]})
    out = apply_model(REALISTIC, model)
    assert "files.home.lan" not in out
    assert "new.home.lan {\n\treverse_proxy localhost:7000\n}" in out
    parse(out)  # still parseable


def test_comments_and_blank_lines_preserved():
    text = "a.lan {\n\t# keep me\n\n\trespond \"ok\" 200\n}\n"
    assert parse(text).serialize() == text
    model = parse(text).to_dict()
    assert apply_model(text, model) == text


def test_env_placeholders_and_quoted_args():
    text = ('x.lan {\n\trespond "hello world" 200\n'
            '\treverse_proxy {$UPSTREAM}\n}\n')
    doc = parse(text)
    assert doc.serialize() == text
    site = doc.sites()[0]
    assert site["upstreams"] == ["{$UPSTREAM}"]


def test_matcher_node():
    doc = parse(REALISTIC)
    api = next(s for s in doc.sites() if "api." in s["header"])
    kinds = [(c.kind, c.name) for c in api["node"].children]
    assert ("matcher", "@api") in kinds


def test_heredoc_preserved_opaque():
    text = ("x.lan {\n\trespond <<EOF\n\thello\n\tEOF\n}\n")
    assert parse(text).serialize() == text


def test_unbalanced_braces_raise():
    with pytest.raises(ParseError):
        parse("x.lan {\n\trespond \"ok\"\n")
    with pytest.raises(ParseError):
        parse("}\n")


def test_validate_global_must_be_first():
    doc = parse("x.lan {\n\trespond \"ok\"\n}\n{\n\tdebug\n}\n")
    assert any("first block" in e for e in doc.validate())


def test_apply_model_rejects_garbage():
    with pytest.raises(ParseError):
        apply_model("", {"kind": "nope", "children": []})
    with pytest.raises(ParseError):
        apply_model("", {"kind": "document", "children": [
            {"kind": "site", "header": "x.lan\n evil",
             "children": []}]})


def test_empty_document():
    doc = parse("")
    assert doc.sites() == []
    assert doc.serialize() == ""
