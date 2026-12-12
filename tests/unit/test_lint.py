"""Unit tests: lint warnings (detached ports, duplicate sites,
invalid IPv4, port range, leading-zero octets)."""
from lint import lint_warnings


def messages(text):
    return [w["message"] for w in lint_warnings(text)]


# --- detached port -----------------------------------------------------

def test_detached_port_reverse_proxy():
    warnings = lint_warnings(
        "dns.home.arpa {\n\treverse_proxy 127.0.0.1 :8080\n}\n")
    assert len(warnings) == 1
    warning = warnings[0]
    assert warning["line"] == 2
    assert warning["column"] == 26
    assert "port :8080 looks detached from 127.0.0.1" in \
        warning["message"]
    assert "did you mean 127.0.0.1:8080?" in warning["message"]
    assert warning["fix"] == {
        "action": "join", "host": "127.0.0.1", "port": ":8080",
        "joined": "127.0.0.1:8080"}


def test_detached_port_site_address():
    warnings = lint_warnings("example.com :443 {\n\trespond \"ok\"\n}\n")
    assert len(warnings) == 1
    assert warnings[0]["line"] == 1
    assert "separate address" in warnings[0]["message"]


def test_detached_port_bare_site_shorthand():
    warnings = lint_warnings(
        "dns.home.arpa :8080\nreverse_proxy 127.0.0.1:8080\n")
    assert len(warnings) == 1
    assert warnings[0]["line"] == 1


def test_detached_port_single_label_upstream():
    warnings = lint_warnings(
        "a.lan {\n\treverse_proxy plex :32400\n}\n")
    assert len(warnings) == 1
    assert "plex:32400" in warnings[0]["message"]


def test_detached_port_multiple_upstreams_one_detached():
    warnings = lint_warnings(
        "a.lan {\n\treverse_proxy a.lan:1 b.lan :2 c.lan:3\n}\n")
    assert len(warnings) == 1
    assert "b.lan:2" in warnings[0]["message"]


def test_detached_port_php_fastcgi_and_forward_auth():
    assert len(lint_warnings(
        "a.lan {\n\tphp_fastcgi 127.0.0.1 :9000\n}\n")) == 1
    assert len(lint_warnings(
        "a.lan {\n\tforward_auth auth.lan :9091\n}\n")) == 1


def test_detached_port_to_subdirective():
    warnings = lint_warnings(
        "a.lan {\n\treverse_proxy {\n\t\tto 127.0.0.1 :8080\n\t}\n}\n")
    assert len(warnings) == 1
    assert warnings[0]["line"] == 3


def test_detached_port_scheme_upstream():
    warnings = lint_warnings(
        "a.lan {\n\treverse_proxy http://127.0.0.1 :8080\n}\n")
    assert len(warnings) == 1
    assert "http://127.0.0.1:8080" in warnings[0]["message"]


def test_lone_port_upstream_is_legitimate():
    assert lint_warnings(
        "a.lan {\n\treverse_proxy :8080\n}\n") == []
    assert lint_warnings(
        "a.lan {\n\treverse_proxy @api :8080\n}\n") == []
    assert lint_warnings(
        "a.lan {\n\treverse_proxy /api/* :8080\n}\n") == []
    assert lint_warnings(":8080 {\n\trespond \"ok\"\n}\n") == []


def test_host_with_port_then_lone_port_is_two_upstreams():
    assert lint_warnings(
        "a.lan {\n\treverse_proxy 127.0.0.1:9000 :8080\n}\n") == []


def test_bind_and_servers_port_tokens_not_warned():
    assert lint_warnings("a.lan {\n\tbind :443\n}\n") == []
    assert lint_warnings("a.lan {\n\tbind 127.0.0.1\n}\n") == []
    assert lint_warnings(
        "{\n\tservers :443 {\n\t}\n}\n") == []
    # Two listen addresses: legitimate, not a detached port.
    assert lint_warnings(
        "{\n\tservers 127.0.0.1 :443 {\n\t}\n}\n") == []
    assert lint_warnings(
        "{\n\tadmin localhost:2019\n}\n") == []


def test_free_form_values_not_warned():
    # Header value, vars value, respond body, matcher definition,
    # import placeholder args: a :port token there is a value.
    assert lint_warnings(
        "a.lan {\n\theader X-Upstream example.com :8080\n}\n") == []
    assert lint_warnings(
        "a.lan {\n\tvars upstream example.com :8080\n}\n") == []
    assert lint_warnings(
        "a.lan {\n\trespond \"see example.com :8080\"\n}\n") == []
    assert lint_warnings(
        "a.lan {\n\t@import common example.com :8080\n}\n") == []
    assert lint_warnings(
        "a.lan {\n\t@h header Host example.com :8080\n"
        "\thandle @h {\n\t\trespond \"ok\"\n\t}\n}\n") == []


def test_comment_port_not_warned():
    assert lint_warnings(
        "# reverse_proxy 127.0.0.1 :8080\n"
        "a.lan {\n\trespond \"ok\" # example.com :443\n}\n") == []


def test_generic_directive_detached_port():
    # resolver takes host:port list; detached port after IP warns.
    warnings = lint_warnings(
        "a.lan {\n\treverse_proxy localhost:8080 {\n"
        "\t\ttransport http {\n\t\t\tresolver 1.1.1.1 :53\n"
        "\t\t}\n\t}\n}\n")
    assert len(warnings) == 1
    assert "1.1.1.1:53" in warnings[0]["message"]


# --- duplicate site address ---------------------------------------------

def test_duplicate_site_address():
    warnings = lint_warnings(
        "a.lan {\n\trespond \"1\"\n}\n"
        "b.lan {\n\trespond \"2\"\n}\n"
        "a.lan {\n\trespond \"3\"\n}\n")
    assert len(warnings) == 1
    assert warnings[0]["line"] == 7
    assert "duplicate site address 'a.lan'" in warnings[0]["message"]
    assert "first defined on line 1" in warnings[0]["message"]
    assert warnings[0]["fix"] is None


def test_same_host_different_port_not_duplicate():
    assert lint_warnings(
        "a.lan {\n\trespond \"1\"\n}\n"
        "a.lan:8443 {\n\trespond \"2\"\n}\n") == []


# --- invalid IPv4 ---------------------------------------------------------

def test_invalid_ipv4_upstream():
    warnings = lint_warnings(
        "a.lan {\n\treverse_proxy 127.0.0.257:8080\n}\n")
    assert len(warnings) == 1
    assert warnings[0]["line"] == 2
    assert "127.0.0.257 is not a valid IPv4 address" in \
        warnings[0]["message"]
    assert "octet 257 > 255" in warnings[0]["message"]


def test_invalid_ipv4_site_bind_scheme():
    assert "999.1.1.1" in messages(
        "999.1.1.1:8080 {\n\trespond \"ok\"\n}\n")[0]
    assert "999.1.1.1" in messages(
        "a.lan {\n\tbind 999.1.1.1\n}\n")[0]
    assert "10.0.0.300" in messages(
        "a.lan {\n\treverse_proxy http://10.0.0.300:9000/x\n}\n")[0]
    assert "300.400.1.1" in messages(
        "a.lan {\n\tphp_fastcgi 300.400.1.1:9000\n}\n")[0]


def test_valid_ip_and_hostname_no_warning():
    assert lint_warnings(
        "a.lan {\n\treverse_proxy 127.0.0.1:8080 "
        "plex.home.arpa:32400 0.0.0.0:9000 "
        "255.255.255.255:1\n}\n") == []


def test_five_groups_not_ipv4_shaped():
    assert lint_warnings(
        "a.lan {\n\treverse_proxy 1.2.3.4.5:8080\n}\n") == []


def test_invalid_ipv4_free_form_and_comment_skipped():
    assert lint_warnings(
        "# version 1.2.3.999\n"
        "a.lan {\n\theader X-Version 1.2.3.999\n"
        "\tvars version 1.2.3.999\n}\n") == []


def test_invalid_ipv4_and_detached_both_reported():
    warnings = lint_warnings(
        "a.lan {\n\treverse_proxy 127.0.0.257 :8080\n}\n")
    assert len(warnings) == 2
    assert any("not a valid IPv4" in w["message"] for w in warnings)
    assert any("detached" in w["message"] for w in warnings)


# --- port range -----------------------------------------------------------

def test_port_out_of_range_upstream_and_site():
    warnings = lint_warnings(
        "a.lan {\n\treverse_proxy localhost:99999\n}\n")
    assert len(warnings) == 1
    assert "port :99999 is out of range" in warnings[0]["message"]
    assert "port :0 is out of range" in messages(
        "example.com:0 {\n\trespond \"ok\"\n}\n")[0]
    assert "port :65536 is out of range" in messages(
        ":65536 {\n\trespond \"ok\"\n}\n")[0]
    assert "port :99999 is out of range" in messages(
        "a.lan {\n\tbind 127.0.0.1:99999\n}\n")[0]


def test_port_boundaries_ok():
    assert lint_warnings(
        "a.lan:65535 {\n\treverse_proxy localhost:1\n}\n") == []


# --- leading-zero octets ----------------------------------------------------

def test_leading_zero_octet_address_position_warns_with_fix():
    warnings = lint_warnings(
        "a.lan {\n\treverse_proxy 010.0.0.1:8080\n}\n")
    assert len(warnings) == 1
    assert "leading-zero octet (010)" in warnings[0]["message"]
    assert "did you mean 10.0.0.1?" in warnings[0]["message"]
    assert warnings[0]["fix"] == {
        "action": "replace", "old": "010.0.0.1:8080",
        "new": "10.0.0.1:8080"}


def test_leading_zero_generic_context_skipped():
    # vars value: version-like string, not an address position.
    assert lint_warnings(
        "a.lan {\n\tvars version 01.02.03.04\n}\n") == []
    # Single zero octet is fine everywhere.
    assert lint_warnings(
        "a.lan {\n\treverse_proxy 10.0.0.1:8080\n}\n") == []


def test_unparseable_text_no_lints():
    assert lint_warnings("a.lan {\n") == []
    assert lint_warnings("") == []
    assert lint_warnings(None) == []
