"""windanal.allowlist: event masks (incl. the `match` key), finding suppression, known-good source networks."""

from __future__ import annotations

import ipaddress
import re

import pandas as pd
import pytest

from windanal.allowlist import Allowlist, EventRule, FindingRule, load_allowlist


@pytest.fixture
def df() -> pd.DataFrame:
    return pd.DataFrame({
        "provider": ["A", "A", "B", "A"],
        "channel": ["System", "Application", "System", "System"],
        "event_id": [1, 2, 1, 1],
        "level": [4, 2, 4, 2],
        "cmdline": ["foo --noisy", "bar", None, "baz --noisy"],
    })


def mask(df, *rules: EventRule) -> list[bool]:
    return Allowlist(events=list(rules)).event_mask(df).tolist()


def test_event_mask_provider_channel_event_id_levels(df):
    assert mask(df, EventRule(provider="A")) == [True, True, False, True]
    assert mask(df, EventRule(channel="System")) == [True, False, True, True]
    assert mask(df, EventRule(event_ids=frozenset({1}))) == [True, False, True, True]
    assert mask(df, EventRule(levels=frozenset({2}))) == [False, True, False, True]
    # all given fields must match; separate rules are OR-ed
    assert mask(df, EventRule(provider="A", channel="System", event_ids=frozenset({1}), levels=frozenset({2}))) == [
        False, False, False, True]
    assert mask(df, EventRule(provider="B"), EventRule(levels=frozenset({2}))) == [False, True, True, True]


def test_event_mask_empty_inputs(df):
    assert mask(df) == [False] * 4  # no rules
    assert Allowlist(events=[EventRule(provider="A")]).event_mask(df.iloc[0:0]).tolist() == []


def test_event_mask_match_column_regex(df):
    rule = EventRule(provider="A", match={"cmdline": re.compile(r"--noisy$")})
    assert mask(df, rule) == [True, False, False, True]  # searched, not anchored at the start; NaN never matches
    both = EventRule(match={"cmdline": re.compile("foo"), "channel": re.compile("^Sys")})
    assert mask(df, both) == [True, False, False, False]  # every column must match


def test_event_mask_match_on_missing_column_matches_nothing(df):
    assert mask(df, EventRule(match={"no_such_column": re.compile(".*")})) == [False] * 4
    # ... even when other conditions would match, and without affecting other rules
    assert mask(df, EventRule(provider="A", match={"nope": re.compile("x")}), EventRule(provider="B")) == [
        False, False, True, False]


def test_finding_suppressed_rule_and_entity_regex():
    al = Allowlist(findings=[FindingRule("new_service", re.compile(r"^Vendor"), "known"), FindingRule("log_cleared", None),
                             FindingRule(None, re.compile("^dev-box$"))])
    assert al.finding_suppressed("new_service", "VendorSvc")
    assert not al.finding_suppressed("new_service", "OtherSvc")
    assert not al.finding_suppressed("new_service", None)  # an entity regex cannot match a missing entity
    assert al.finding_suppressed("log_cleared", None) and al.finding_suppressed("log_cleared", "anything")
    assert al.finding_suppressed("brute_force", "dev-box")  # rule-less rule applies to every rule
    assert not al.finding_suppressed("brute_force", "prod-box")
    assert not Allowlist().finding_suppressed("new_service", "x")


def test_known_good_src_ip_cidr():
    al = Allowlist(src_nets=[ipaddress.ip_network(n) for n in ("10.1.0.0/16", "203.0.113.7/32", "2001:db8::/32")])
    for ip in ("10.1.2.3", "10.1.255.255", "203.0.113.7", "2001:db8::1", "[2001:db8::5]", "2001:db8::1%eth0"):
        assert al.known_good_src_ip(ip), ip
    for ip in ("10.2.0.1", "203.0.113.8", "2001:db9::1", "garbage", "", None):
        assert not al.known_good_src_ip(ip), ip


def test_load_allowlist_parses_match_and_known_good(tmp_path):
    p = tmp_path / "al.yaml"
    p.write_text("""
version: 1
suppress_events:
  - provider: A
    event_id: [1, 2]
    levels: 2
    match: {cmdline: "--noisy"}
suppress_findings:
  - {rule: new_service, entity_regex: "^Vendor"}
known_good:
  programs: ["\\\\\\\\good\\\\.exe$"]
  destinations: ["example\\\\.org$"]
  src_ips: ["10.0.0.0/8", "192.168.1.5"]
""", encoding="utf-8")
    al = load_allowlist(p)
    (r,) = al.events
    assert r.event_ids == frozenset({1, 2}) and r.levels == frozenset({2}) and set(r.match) == {"cmdline"}
    assert al.finding_suppressed("new_service", "VendorX")
    assert al.known_good_program(r"c:\x\good.exe") and not al.known_good_program(r"c:\x\bad.exe")
    assert al.known_good_destination("cdn.example.org") and not al.known_good_destination("example.com")
    assert al.known_good_src_ip("10.9.9.9") and al.known_good_src_ip("192.168.1.5") and not al.known_good_src_ip("192.168.1.6")


def test_load_allowlist_missing_file_is_empty(tmp_path):
    assert load_allowlist(None) == Allowlist()
    assert load_allowlist(tmp_path / "nope.yaml") == Allowlist()


def test_load_allowlist_rejects_unknown_version(tmp_path):
    p = tmp_path / "al.yaml"
    p.write_text("version: 2\n", encoding="utf-8")
    with pytest.raises(ValueError, match="unsupported"):
        load_allowlist(p)
