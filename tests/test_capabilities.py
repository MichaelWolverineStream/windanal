"""windanal.features.capabilities: policy state, not the mere presence of a few events, decides 'ok'."""

from __future__ import annotations

import pandas as pd
from detect_helpers import PS_OP, ev, make_ctx, sec

from windanal.features.capabilities import AUDIT_PROCESS, baseline_item, build

DET = "2026-12-13T10:00:00Z"


def _items(events, telemetry):
    ctx = make_ctx(events)
    ctx.manifest["telemetry"] = telemetry
    return {i["key"]: i for i in build(ctx)["items"]}


def _pol(value):
    return {"audit_policy": [{"guid": AUDIT_PROCESS, "setting_value": value}]}


def test_boot_time_4688_with_policy_off_is_partial():
    boot = [sec(DET, 4688, {"NewProcessName": r"C:\Windows\System32\smss.exe"})]
    it = _items(boot, _pol(0))["process_auditing"]
    assert it["status"] == "partial" and "No Auditing" in it["detail"]
    assert _items(boot, _pol(1))["process_auditing"]["status"] == "ok"
    assert _items([], _pol(3))["process_auditing"]["status"] == "ok"  # enabled, just no events yet
    assert _items([], _pol(0))["process_auditing"]["status"] == "missing"


def test_autoflagged_4104_without_policy_is_partial():
    flagged = [ev(DET, PS_OP, "Microsoft-Windows-PowerShell", 4104, {"ScriptBlockText": "iex x"}, level=3)]
    assert _items(flagged, {"script_block_logging": False})["script_block_logging"]["status"] == "partial"
    assert _items(flagged, {"script_block_logging": True})["script_block_logging"]["status"] == "ok"
    assert _items([], {"script_block_logging": False})["script_block_logging"]["status"] == "missing"


def test_baseline_period_vs_min_coverage():
    ctx = make_ctx([])  # default window with a 3-day detection window: plenty of baseline
    assert {i["key"]: i for i in build(ctx)["items"]}["baseline"]["status"] == "ok"

    whole = (ctx.window_end - ctx.window_start) / pd.Timedelta(days=1)
    it = baseline_item(make_ctx([], detection_days=whole))  # detection window = whole collection
    assert it["status"] == "missing" and it["detail"].startswith("0.0 baseline day(s)")
    assert "silent" in it["impact"]

    it = baseline_item(make_ctx([], detection_days=whole - 1))  # 1 day < min_coverage_days (3)
    assert it["status"] == "partial" and "need 3" in it["detail"]


def test_wfp_policy_off_is_missing():
    from windanal.features.capabilities import AUDIT_WFP
    off = {"audit_policy": [{"guid": AUDIT_WFP, "setting_value": 0}]}
    on = {"audit_policy": [{"guid": AUDIT_WFP, "setting_value": 1}]}
    assert _items([], off)["wfp_auditing"]["status"] == "missing"
    assert _items([], on)["wfp_auditing"]["status"] == "partial"  # enabled, but nothing logged yet
