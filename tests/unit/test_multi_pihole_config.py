"""Multiple Pi-holes: config parsing and status aggregation."""
from backup import teleporter_filename
from pihole import (aggregate_dns_status, default_pihole_name,
                    normalize_piholes)
from settings import piholes_from_env


def test_normalize_drops_blank_urls_and_defaults_names():
    entries = normalize_piholes([
        {"url": "http://192.168.1.2", "password": "a"},
        {"url": "  ", "password": "ignored"},
        {"name": "backup", "url": "https://pi2.lan", "password": "b"},
        "not-a-dict",
        None,
    ])
    assert entries == [
        {"name": "192.168.1.2", "url": "http://192.168.1.2",
         "password": "a"},
        {"name": "backup", "url": "https://pi2.lan",
         "password": "b"},
    ]


def test_normalize_dedupes_names():
    entries = normalize_piholes([
        {"url": "http://192.168.1.2"},
        {"url": "http://192.168.1.2:8080"},
        {"name": "192.168.1.2", "url": "http://10.0.0.2"},
    ])
    assert [e["name"] for e in entries] == [
        "192.168.1.2", "192.168.1.2 (2)", "192.168.1.2 (3)"]


def test_default_name_from_host():
    assert default_pihole_name("http://192.168.1.2") == "192.168.1.2"
    assert default_pihole_name("pi.hole") == "pi.hole"
    assert default_pihole_name("", 1) == "Pi-hole 2"


def test_aggregate_status():
    assert aggregate_dns_status([]) == "not configured"
    assert aggregate_dns_status(["present"]) == "present"
    assert aggregate_dns_status(
        ["present", "present"]) == "present"
    # Redundancy: present in one, missing in the other is missing.
    assert aggregate_dns_status(
        ["present", "missing"]) == "missing"
    assert aggregate_dns_status(
        ["missing", "unknown"]) == "missing"
    assert aggregate_dns_status(
        ["present", "elsewhere"]) == "elsewhere"
    assert aggregate_dns_status(
        ["elsewhere", "missing"]) == "elsewhere"
    # Cannot confirm redundancy while one is unreachable.
    assert aggregate_dns_status(
        ["present", "unknown"]) == "unknown"
    assert aggregate_dns_status(
        ["unknown", "unknown"]) == "unknown"


def test_piholes_from_env_numbered_with_gaps():
    entries = piholes_from_env({
        "PIHOLE_URL": "http://192.168.1.2",
        "PIHOLE_PASSWORD": "one",
        "PIHOLE_2_URL": "http://192.168.1.3",
        "PIHOLE_2_NAME": "secondary",
        "PIHOLE_2_PASSWORD": "two",
        # PIHOLE_3_* unset: gap is fine.
        "PIHOLE_4_URL": "https://pi4.lan",
    })
    assert entries == [
        {"name": "192.168.1.2", "url": "http://192.168.1.2",
         "password": "one"},
        {"name": "secondary", "url": "http://192.168.1.3",
         "password": "two"},
        {"name": "pi4.lan", "url": "https://pi4.lan",
         "password": ""},
    ]


def test_piholes_from_env_empty():
    assert piholes_from_env({}) == []


def test_teleporter_filename_label():
    name = teleporter_filename("pi-hole_teleporter.zip",
                               label="192.168.1.3")
    assert name.startswith("pihole-teleporter-192.168.1.3-")
    assert name.endswith(".zip")
    # Unsafe label characters are slugified away.
    name = teleporter_filename("x.tar.gz", label="my pi/hole!")
    assert name.startswith("pihole-teleporter-my-pi-hole-")
    assert name.endswith(".tar.gz")
    # No label: unchanged legacy shape.
    name = teleporter_filename("pi-hole_teleporter.zip")
    assert name.startswith("pihole-teleporter-2")
