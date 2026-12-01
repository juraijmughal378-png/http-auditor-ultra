"""Tests for SPF parsing/lookup counting (DNS module, offline parts)."""

from http_auditor_ultra.dns_analyzer import count_spf_lookups, parse_spf


def test_parse_spf_qualifiers():
    assert parse_spf("v=spf1 include:_spf.google.com -all")["all_qualifier"] == "-all"
    assert parse_spf("v=spf1 +all")["all_qualifier"] == "+all"
    assert parse_spf("v=spf1 ~all")["all_qualifier"] == "~all"
    assert parse_spf("v=spf1 ?all")["all_qualifier"] == "?all"
    assert parse_spf("v=spf1 mx all")["all_qualifier"] == "+all"  # bare all == +all


def test_count_flat_record():
    fetch = lambda name: []  # noqa: E731
    # ip4/ip6 mechanisms cost no lookup; mx + a + include do.
    record = "v=spf1 ip4:1.2.3.0/24 mx a include:_spf.example.com -all"
    assert count_spf_lookups(record, fetch) == 3


def test_count_include_recursion():
    table = {
        "b.example.com": ["v=spf1 include:c.example.com -all"],
        "c.example.com": ["v=spf1 mx a -all"],
    }
    fetch = lambda name: table.get(name, [])  # noqa: E731
    record = "v=spf1 include:b.example.com -all"
    # include(1) + [include(1) + mx(1) + a(1)] = 4
    assert count_spf_lookups(record, fetch) == 4


def test_count_redirect():
    table = {"r.example.com": ["v=spf1 mx -all"]}
    fetch = lambda name: table.get(name, [])  # noqa: E731
    assert count_spf_lookups("v=spf1 redirect=r.example.com", fetch) == 2


def test_count_include_loop_terminates():
    table = {"loop.example.com": ["v=spf1 include:loop.example.com -all"]}
    fetch = lambda name: table.get(name, [])  # noqa: E731
    count = count_spf_lookups("v=spf1 include:loop.example.com -all", fetch)
    assert count <= 12
