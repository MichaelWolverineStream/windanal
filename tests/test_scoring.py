"""windanal.detect.scoring and the run_detections registry."""

from __future__ import annotations

import re

import pandas as pd
import pytest
from detect_helpers import make_ctx

from windanal import detect
from windanal.allowlist import Allowlist, FindingRule
from windanal.context import Evidence, Finding
from windanal.detect.scoring import SEVERITY_BASE, finalize, score

T = pd.Timestamp("2026-12-13T10:00:00Z")


def F(rule="r", entity="e", severity="low", sc=20.0, t=T, evidence=(), count=1) -> Finding:
    return Finding(rule=rule, title=rule, severity=severity, score=sc, category="other", why="w", entity=entity, t_start=t,
                   evidence=list(evidence), count=count)


def test_severity_bases_and_modifiers():
    assert {s: score(s) for s in SEVERITY_BASE} == {"high": 70.0, "medium": 45.0, "low": 20.0, "info": 5.0}
    assert score("low", in_detection=True) == 30.0
    assert score("low", off_hours=True) == 25.0
    assert score("low", indicators=3) == 26.0  # +3 per extra indicator
    assert score("low", indicators=0) == 20.0 and score("low", indicators=1) == 20.0  # no penalty
    assert score("low", rarity=1.0) == 25.0  # 5 per rarity point
    assert score("low", extra=2.5) == 22.5


def test_modifier_caps_and_bounds():
    assert score("low", indicators=99) == 30.0  # indicators capped at +10
    assert score("low", rarity=99) == 35.0  # rarity capped at +15
    assert score("low", rarity=-3) == 20.0
    assert score("high", rarity=99, in_detection=True, off_hours=True, indicators=99, extra=50) == 100.0
    assert score("info", extra=-100) == 0.0
    for sev in SEVERITY_BASE:
        for kw in ({}, {"in_detection": True, "off_hours": True, "indicators": 9, "rarity": 5}, {"extra": 1e6}, {"extra": -1e6}):
            assert 0.0 <= score(sev, **kw) <= 100.0


def test_severity_bands_are_ordered_without_modifiers():
    assert score("high") > score("medium") > score("low") > score("info")
    with pytest.raises(KeyError):
        score("critical")


def test_finalize_dedups_on_rule_entity_t_start_and_merges_evidence():
    a = F(severity="low", sc=20.0, evidence=[Evidence("event", "S#1"), Evidence("event", "S#2")], count=2)
    b = F(entity="E", severity="high", sc=70.0, evidence=[Evidence("event", "S#2"), Evidence("event", "S#3")], count=5)
    (out,) = finalize([a, b], None)
    assert out.severity == "high" and out.score == 70.0 and out.count == 5
    assert [e.key for e in out.evidence] == ["S#2", "S#3", "S#1"]  # winner's evidence first, no duplicates
    # different t_start / rule / entity are not duplicates
    other_t = F(t=T + pd.Timedelta(minutes=1))
    assert len(finalize([a, other_t, F(rule="x"), F(entity="z")], None)) == 4


def test_finalize_keeps_higher_score_within_same_severity():
    (out,) = finalize([F(sc=21.0, count=1), F(sc=33.0, count=4)], None)
    assert out.score == 33.0 and out.count == 4


def test_finalize_applies_suppression():
    al = Allowlist(findings=[FindingRule("noisy", None), FindingRule("svc", re.compile("^Vendor"))])
    kept = finalize([F(rule="noisy"), F(rule="svc", entity="VendorA"), F(rule="svc", entity="Other"), F(rule="ok")], al)
    assert sorted((f.rule, f.entity) for f in kept) == [("ok", "e"), ("svc", "Other")]


def test_finalize_orders_by_severity_then_score_then_time():
    fs = [F(rule="i", severity="info", sc=99.0), F(rule="l2", severity="low", sc=25.0), F(rule="h", severity="high", sc=71.0),
          F(rule="l1", severity="low", sc=26.0), F(rule="m", severity="medium", sc=46.0),
          F(rule="l3", severity="low", sc=26.0, t=T - pd.Timedelta(hours=1))]
    assert [f.rule for f in finalize(fs, None)] == ["h", "m", "l3", "l1", "l2", "i"]


def test_finalize_handles_missing_t_start_and_entity():
    out = finalize([F(rule="a", entity=None, t=None), F(rule="a", entity=None, t=None)], None)
    assert len(out) == 1


# ---------------------------------------------------------------------------------------------
# registry
# ---------------------------------------------------------------------------------------------
def test_run_detections_assigns_ids_and_isolates_failing_detectors(monkeypatch):
    def broken(ctx):
        raise RuntimeError("boom")

    produced = [F(rule="a", severity="low", sc=20.0), F(rule="b", severity="high", sc=80.0)]
    monkeypatch.setattr(detect, "DETECTORS", [("broken", broken), ("ok", lambda ctx: produced)])
    ctx = make_ctx([])
    out = detect.run_detections(ctx)
    assert [(f.id, f.rule) for f in out] == [("F0001", "b"), ("F0002", "a")]
    (err,) = ctx.cache["detector_errors"]
    assert err["detector"] == "broken" and "RuntimeError: boom" in err["error"]


def test_detector_registry_names_are_unique_and_callable():
    names = [n for n, _ in detect.DETECTORS]
    assert len(names) == len(set(names))
    assert all(callable(fn) for _, fn in detect.DETECTORS)
    assert detect.run_detections(make_ctx([])) == []  # every detector tolerates an empty context
    assert Evidence("event", "x").to_dict() == {"type": "event", "key": "x"}
