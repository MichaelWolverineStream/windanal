"""windanal.features.network.destinations: what counts as a destination."""

from __future__ import annotations

from detect_helpers import make_ctx, sec

from windanal.features.network import destinations

DET = "2026-12-13T10:00:00Z"


def _explicit(server: str):
    # 4648: logon with explicit credentials; TargetServerName is the server the credentials were used for
    return sec(DET, 4648, {"TargetServerName": server, "ProcessName": r"C:\Windows\System32\winlogon.exe",
                           "SubjectUserName": "bob", "TargetUserName": "bob"})


def test_the_host_itself_is_not_a_destination():
    ctx = make_ctx([_explicit("localhost"), _explicit("H"), _explicit("fileserver.example.com")])
    assert [d["dest"] for d in destinations(ctx)] == ["fileserver.example.com"]


def test_security_events_other_than_wfp_are_not_labelled_wfp():
    (d,) = destinations(make_ctx([_explicit("fileserver.example.com")]))
    assert d["sources"] == ["events"]


def test_egress_merges_version_folders_of_one_program():
    import pandas as pd

    from windanal.context import SrumData
    from windanal.features.network import egress
    old = r"c:\users\bob\appdata\local\discord\app-1.0.9200\discord.exe"
    new = r"c:\users\bob\appdata\local\discord\app-1.0.9273\discord.exe"
    nu = pd.DataFrame({"ts_utc": pd.to_datetime(["2026-12-05T10:00:00Z", "2026-12-13T10:00:00Z"], utc=True),
                       "app": [old, new], "bytes_sent": [100.0, 50.0], "bytes_recv": [1.0, 2.0]})
    ctx = make_ctx()
    ctx.srum = SrumData(network_usage=nu, app_usage=pd.DataFrame(), connectivity=pd.DataFrame())
    rows, hourly = egress(ctx)
    assert [(r["app"], r["bytes_sent"], r["new_in_detection"]) for r in rows] == [(new, 150.0, False)]
