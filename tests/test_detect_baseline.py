"""windanal.detect.baseline: hourly spikes, user-activity evidence, off-hours activity."""

from __future__ import annotations

import pandas as pd
from detect_helpers import W_END, W_START, burst, ev, logon, make_ctx, proc

from windanal.context import SrumData
from windanal.detect.baseline import egress_spikes, hourly_spikes, off_hours_activity, user_activity_events


def _daily(channel: str, provider: str, level: int = 4, hour: int = 10):
    """One event per day for the whole window: the channel is 'logging' every day, with a quiet history."""
    days = pd.date_range(W_START, W_END - pd.Timedelta(days=1), freq="D")
    return [ev(d + pd.Timedelta(hours=hour), channel, provider, 1000, level=level) for d in days]


def _spikes(events, **settings):
    ctx = make_ctx(events)
    ctx.settings["detections"]["hourly_spike"].update(settings)
    return hourly_spikes(ctx)


def test_warning_burst_against_quiet_history_is_low():
    events = [*_daily("Application", "Foo", level=3), *burst("2026-12-09T14:00:00Z", 300, "Application", "Foo", level=3)]
    (f,) = _spikes(events)
    assert f.rule == "hourly_spike" and f.severity == "low" and f.count == 300
    assert f.t_start == pd.Timestamp("2026-12-09T14:00:00Z")


def test_informational_install_burst_is_info():
    events = [*_daily("Setup", "Installer"), *burst("2026-12-09T14:00:00Z", 300, "Setup", "Installer", level=4)]
    (f,) = _spikes(events)
    assert f.severity == "info" and "installs or updates" in f.why


def test_security_category_burst_is_low_even_if_informational():
    start = "2026-12-09T14:00:00Z"
    fails = [logon(pd.Timestamp(start) + pd.Timedelta(seconds=i), ip="203.0.113.9", ok=False) for i in range(300)]
    daily = [logon(d, ip="10.0.0.1", ok=False) for d in pd.date_range(W_START, W_END - pd.Timedelta(days=1), freq="D")]
    (f,) = _spikes([*daily, *fails])
    assert f.severity == "low" and f.category == "auth"


def test_burst_on_the_first_logging_day_of_a_channel_is_not_a_spike():
    # the channel logged nothing on any other day (its retention starts on the burst day): no history to compare with
    assert _spikes(burst("2026-12-10T14:00:00Z", 300, "Setup", "Installer", level=3)) == []
    # same burst, but the channel also logged on four other days: now it is a spike
    other = [ev(f"2026-12-0{d}T10:00:00Z", "Setup", "Installer", 1000) for d in (2, 4, 6, 8)]
    assert len(_spikes([*other, *burst("2026-12-10T14:00:00Z", 300, "Setup", "Installer", level=3)])) == 1


def test_simultaneous_bursts_in_two_channels_merge_into_one_finding():
    events = [*_daily("Application", "Foo", level=3), *_daily("System", "Bar", level=3),
              *burst("2026-12-09T14:00:00Z", 300, "Application", "Foo", level=3),
              *burst("2026-12-09T14:10:00Z", 250, "System", "Bar", level=3)]
    (f,) = _spikes(events)
    assert f.count == 550 and "Application" in f.why and "System" in f.why


def test_bursts_beyond_max_findings_are_rolled_up():
    events = [*_daily("Application", "Foo", level=3)]
    for day in (3, 5, 7, 9):
        events += burst(f"2026-12-0{day}T14:00:00Z", 300 + day, "Application", "Foo", level=3)
    out = _spikes(events, max_findings=2)
    assert len(out) == 3
    assert [f.severity for f in out] == ["low", "low", "info"]
    assert out[-1].title == "2 further bursts of events" and out[-1].entity == "(multiple)"
    assert len(_spikes(events, max_findings=10)) == 4  # no cap needed


def test_burst_below_min_ratio_is_ignored():
    daily_100 = []
    for d in pd.date_range(W_START, W_END - pd.Timedelta(days=1), freq="D"):
        daily_100 += burst(d + pd.Timedelta(hours=13), 100, "Application", "Foo", level=3)
    big = burst("2026-12-09T13:30:00Z", 200, "Application", "Foo", level=3)  # 300/h at 14:00 local: 3x typical, ratio < 5
    assert _spikes([*daily_100, *big]) == []
    assert len(_spikes([*daily_100, *big], min_ratio=2.0)) == 1


def test_quiet_below_min_count_and_empty():
    assert _spikes([*_daily("Application", "Foo"), *burst("2026-12-09T14:00:00Z", 19, "Application", "Foo")]) == []
    assert hourly_spikes(make_ctx([])) == []


# ---------------------------------------------------------------------------------------------
# user_activity_events
# ---------------------------------------------------------------------------------------------
def test_user_activity_excludes_background_process_starts():
    sysdir = "C:\\Windows\\System32\\"
    events = [
        proc("2026-12-13T08:00:00Z", r"C:\Program Files\Notepad++\notepad++.exe", parent=r"C:\Windows\explorer.exe"),  # kept
        proc("2026-12-13T08:01:00Z", sysdir + "foo.exe", parent=sysdir + "svchost.exe"),  # background parent
        proc("2026-12-13T08:02:00Z", sysdir + "foo.exe", parent=sysdir + "taskhostw.exe"),
        proc("2026-12-13T08:03:00Z", sysdir + "RuntimeBroker.exe", parent=r"C:\Windows\explorer.exe"),  # background image
        proc("2026-12-13T08:04:00Z", sysdir + "foo.exe", parent=r"C:\Windows\explorer.exe", user="SYSTEM"),  # service account
        proc("2026-12-13T08:05:00Z", sysdir + "foo.exe", parent=r"C:\Windows\explorer.exe", user="HOST$"),  # machine account
    ]
    ua = user_activity_events(make_ctx(events))
    assert ua["image_name"].tolist() == ["notepad++.exe"]


def test_user_activity_includes_interactive_logons_only():
    events = [logon("2026-12-13T08:00:00Z", logon_type="2"), logon("2026-12-13T08:01:00Z", logon_type="10"),
              logon("2026-12-13T08:02:00Z", logon_type="3"), logon("2026-12-13T08:03:00Z", logon_type="5")]
    ua = user_activity_events(make_ctx(events))
    assert ua["logon_type"].tolist() == ["2", "10"]


# ---------------------------------------------------------------------------------------------
# off_hours_activity
# ---------------------------------------------------------------------------------------------
def _habit():
    """Interactive logons between 09:00 and 17:00 local (UTC+1) on ten days: learned band is 09-17."""
    out = []
    for day in range(2, 12):
        for hour in (8, 10, 12, 14, 15):  # UTC
            out.append(logon(f"2026-12-{day:02d}T{hour:02d}:00:00Z", logon_type="2"))
    return out


def test_off_hours_logon_at_0300_fires_and_1000_does_not():
    quiet = off_hours_activity(make_ctx([*_habit(), logon("2026-12-13T09:00:00Z", logon_type="2")]))  # 10:00 local
    assert quiet == []
    (f,) = off_hours_activity(make_ctx([*_habit(), logon("2026-12-13T02:00:00Z", logon_type="2")]))  # 03:00 local
    assert f.rule == "off_hours_activity" and f.severity == "low" and f.entity == "2026-12-13"
    assert "03" in f.why and f.attack == ["T1078"]


def test_off_hours_rdp_logon_is_medium():
    (f,) = off_hours_activity(make_ctx([*_habit(), logon("2026-12-13T02:00:00Z", logon_type="10")]))
    assert f.severity == "medium"


def test_off_hours_without_activity_is_empty():
    assert off_hours_activity(make_ctx([])) == []


# ---------------------------------------------------------------------------------------------
# SRUM egress
# ---------------------------------------------------------------------------------------------
MB = 1_000_000


def _srum_ctx(rows):
    nu = pd.DataFrame(rows, columns=["ts_utc", "app", "bytes_sent"])
    nu["ts_utc"] = pd.to_datetime(nu["ts_utc"], utc=True)
    nu = nu.assign(user_sid=None, bytes_recv=0, interface_luid=1, l2_profile_id=1)
    ctx = make_ctx()
    ctx.srum = SrumData(network_usage=nu, app_usage=pd.DataFrame(), connectivity=pd.DataFrame())
    return ctx


def _srum_daily(app, mb, days=range(1, 30), hour=10):
    """One active hour a day, from 2026-11-16 (before the window: SRUM history is longer)."""
    t0 = pd.Timestamp("2026-11-15T00:00:00Z")
    return [(t0 + pd.Timedelta(days=d, hours=hour), app, mb * MB) for d in days]


def test_egress_spike_needs_a_new_peak_over_the_whole_history():
    app = r"c:\tools\up.exe"
    rows = _srum_daily(app, 2) + [("2026-11-20T10:00:00Z", app, 900 * MB)]  # big hour long before the window
    rows += [("2026-12-13T09:00:00Z", app, 400 * MB), ("2026-12-13T10:00:00Z", app, 500 * MB)]
    assert [f for f in egress_spikes(_srum_ctx(rows)) if f.rule == "egress_spike"] == []  # below the 900 MB peak
    rows.append(("2026-12-13T11:00:00Z", app, 1200 * MB))  # a new record, but not 1.5x the old one
    assert [f for f in egress_spikes(_srum_ctx(rows)) if f.rule == "egress_spike"] == []
    rows[-1] = ("2026-12-13T11:00:00Z", app, 1500 * MB)
    (f,) = [f for f in egress_spikes(_srum_ctx(rows)) if f.rule == "egress_spike"]
    assert f.severity == "medium" and f.entity == app and f.count == 1
    assert f.t_start == pd.Timestamp("2026-12-13T11:00:00Z")
    assert "1.4 GB" in f.why and "860.2 MB" in f.why  # peak hour and the previous record


def test_egress_spike_clusters_hours_and_baseline_days_are_low():
    app = r"c:\tools\up.exe"
    rows = _srum_daily(app, 2) + [(f"2026-12-05T{h:02d}:30:00Z", app, 300 * MB) for h in (11, 12, 13)]
    (f,) = [f for f in egress_spikes(_srum_ctx(rows)) if f.rule == "egress_spike"]
    assert f.severity == "low" and f.count == 3  # three consecutive hours, in the baseline days


def test_new_app_egress_ignores_version_folders():
    old = r"c:\users\bob\appdata\local\discord\app-1.0.9200\discord.exe"
    upd = r"c:\users\bob\appdata\local\discord\app-1.0.9273\discord.exe"
    rows = _srum_daily(old, 1, days=range(1, 26)) + _srum_daily(upd, 30, days=range(27, 30))
    assert [f.rule for f in egress_spikes(_srum_ctx(rows))] == []
    rows += _srum_daily(r"c:\users\bob\appdata\local\temp\new.exe", 40, days=range(28, 30))
    (f,) = egress_spikes(_srum_ctx(rows))
    assert f.rule == "new_app_egress" and f.entity.endswith("new.exe") and f.severity == "medium"


def test_egress_spikes_are_capped():
    rows = []
    for i in range(14):
        app = rf"c:\tools\app{i}.exe"
        rows += _srum_daily(app, 1) + [("2026-12-13T12:00:00Z", app, (100 + i) * MB)]
    out = egress_spikes(_srum_ctx(rows))
    assert len(out) == 11 and out[-1].severity == "info" and out[-1].title == "4 further egress spikes"
