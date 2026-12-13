"""windanal.features.activity.build_segments: user-activity evidence limits 'active' time."""

from __future__ import annotations

import pandas as pd
from detect_helpers import ev, logon, make_ctx, proc, sec

from windanal.features.activity import build_segments

D0 = pd.Timestamp("2026-12-13T00:00:00Z")
D1 = pd.Timestamp("2026-12-13T18:00:00Z")  # 18 h window


def _ctx(events):
    return make_ctx(events, window=(D0, D1))


def _t(hhmm: str) -> pd.Timestamp:
    return pd.Timestamp(f"2026-12-13T{hhmm}:00Z")


def test_logon_with_no_evidence_is_active_only_for_idle_minutes():
    segs = build_segments(_ctx([logon("2026-12-13T08:00:00Z", logon_type="2")]))
    assert segs == [(D0, _t("08:00"), "unknown"), (_t("08:00"), _t("09:00"), "active"), (_t("09:00"), D1, "unknown")]


def test_idle_minutes_setting_is_respected():
    ctx = _ctx([logon("2026-12-13T08:00:00Z", logon_type="2")])
    ctx.settings["active_hours"]["idle_minutes"] = 15
    assert build_segments(ctx)[1] == (_t("08:00"), _t("08:15"), "active")


def test_evidence_inside_unknown_stretch_is_active():
    # no logon in the window (the session started earlier): a human process start is the only sign of life
    events = [proc("2026-12-13T12:00:00Z", r"C:\Program Files\App\a.exe", parent=r"C:\Windows\explorer.exe")]
    segs = build_segments(_ctx(events))
    assert segs == [(D0, _t("12:00"), "unknown"), (_t("12:00"), _t("13:00"), "active"), (_t("13:00"), D1, "unknown")]


def test_background_process_starts_are_not_evidence():
    events = [proc("2026-12-13T12:00:00Z", r"C:\Windows\System32\foo.exe", parent=r"C:\Windows\System32\svchost.exe")]
    assert build_segments(_ctx(events)) == [(D0, D1, "unknown")]


def test_continuing_evidence_extends_active_time():
    events = [logon("2026-12-13T08:00:00Z", logon_type="2"),
              proc("2026-12-13T08:50:00Z", r"C:\Program Files\App\a.exe", parent=r"C:\Windows\explorer.exe")]
    segs = build_segments(_ctx(events))
    assert (_t("08:00"), _t("09:50"), "active") in segs  # 08:50 evidence is good for another hour


def test_lock_and_sleep_segments_are_untouched():
    work = r"C:\Program Files\App\a.exe"
    events = [
        logon("2026-12-13T08:00:00Z", logon_type="2"),
        sec("2026-12-13T08:30:00Z", 4800, {"TargetUserName": "alice"}),  # lock
        proc("2026-12-13T09:00:00Z", work, parent=r"C:\Windows\explorer.exe"),  # evidence while locked: ignored
        ev("2026-12-13T10:00:00Z", "System", "Microsoft-Windows-Kernel-Power", 42, {"TargetState": "4"}),  # sleep
        proc("2026-12-13T10:30:00Z", work, parent=r"C:\Windows\explorer.exe"),  # evidence while asleep: ignored
        ev("2026-12-13T11:00:00Z", "System", "Microsoft-Windows-Kernel-Power", 107, {"WakeFromState": "4"}),  # wake
    ]
    segs = build_segments(_ctx(events))
    assert (_t("08:30"), _t("10:00"), "locked") in segs
    assert (_t("10:00"), _t("11:00"), "sleep") in segs
    assert (_t("08:00"), _t("08:30"), "active") in segs


def test_srum_focus_without_input_is_not_evidence():
    from windanal.context import SrumData
    tl = pd.DataFrame({"ts_utc": [_t("03:00"), _t("05:00"), _t("11:00")], "app": ["discord.exe"] * 2 + ["code.exe"],
                       "in_focus_ms": [3_600_000, 3_600_000, 1_200_000], "user_input_ms": [0, 6_000, 90_000]})
    ctx = _ctx([])
    ctx.srum = SrumData(network_usage=pd.DataFrame(), app_usage=pd.DataFrame(), connectivity=pd.DataFrame(),
                        app_timeline=tl)
    segs = build_segments(ctx)
    # 02:00-03:00 had focus but no keyboard/mouse input (window left in front overnight), 04:00-05:00 only
    # 6 s of input (below min_input_seconds): neither is active
    assert segs == [(D0, _t("10:00"), "unknown"), (_t("10:00"), _t("11:00"), "active"), (_t("11:00"), D1, "unknown")]


def test_srum_input_that_a_program_generates_every_hour_is_not_evidence():
    from windanal.context import SrumData
    # discord.exe reports ~370 s of input every hour all night (a hook, not a person); code.exe varies like a person
    night = [_t(f"{h:02d}:58") for h in range(0, 5)]
    day = [_t("12:00"), _t("13:00"), _t("14:00")]
    tl = pd.DataFrame({"ts_utc": night + day, "app": ["discord.exe"] * 5 + ["code.exe"] * 3,
                       "in_focus_ms": [None] * 5 + [3_000_000] * 3,
                       "user_input_ms": [370_000, 371_000, 369_000, 372_000, 370_000, 600_000, 1_400_000, 250_000]})
    ctx = _ctx([])
    ctx.srum = SrumData(network_usage=pd.DataFrame(), app_usage=pd.DataFrame(), connectivity=pd.DataFrame(),
                        app_timeline=tl)
    assert build_segments(ctx) == [(D0, _t("11:00"), "unknown"), (_t("11:00"), _t("14:00"), "active"),
                                   (_t("14:00"), D1, "unknown")]
