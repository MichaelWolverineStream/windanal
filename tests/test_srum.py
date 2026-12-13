"""SRUM parser against an in-memory fake of the dissect.esedb table/record API."""

from __future__ import annotations

import struct
from datetime import datetime, timedelta, timezone

import pandas as pd

from windanal import srum


class FakeRecord:
    def __init__(self, **cols):
        self._c = cols

    def get(self, name, raw=False):
        if name not in self._c:
            raise KeyError(name)
        return self._c[name]


class FakeTable:
    def __init__(self, rows):
        self._rows = rows

    def records(self):
        return iter(self._rows)


class FakeDB:
    def __init__(self, tables):
        self._t = tables

    def table(self, name):
        if name not in self._t:
            raise KeyError(name)
        return self._t[name]


def sid_blob(sid_tail=(21, 1, 2, 3, 1001)):
    return bytes([1, len(sid_tail)]) + (5).to_bytes(6, "big") + struct.pack("<" + "I" * len(sid_tail), *sid_tail)


def utf16(s):
    return s.encode("utf-16-le") + b"\x00\x00"


def make_db(ts_as_ole=False):
    t0 = datetime(2026, 12, 10, 8, 0, 0)
    ole = (t0 - datetime(1899, 12, 30)).total_seconds() / 86400.0
    ts = ole if ts_as_ole else t0
    idmap = FakeTable([
        FakeRecord(IdIndex=1, IdType=0, IdBlob=utf16(r"C:\Program Files\Foo\FOO.exe")),
        FakeRecord(IdIndex=2, IdType=3, IdBlob=sid_blob()),
        FakeRecord(IdIndex=3, IdType=0, IdBlob=utf16("Microsoft.WindowsStore_8wekyb3d8bbwe")),
    ])
    net = FakeTable([
        FakeRecord(TimeStamp=ts, AppId=1, UserId=2, BytesSent=1000, BytesRecvd=5000, InterfaceLuid=7, L2ProfileId=9),
        FakeRecord(TimeStamp=ts, AppId=99, UserId=2, BytesSent=1, BytesRecvd=2, InterfaceLuid=7, L2ProfileId=9),  # unknown id
        FakeRecord(TimeStamp=None, AppId=1, UserId=2, BytesSent=1, BytesRecvd=2),  # no timestamp: dropped
    ])
    app = FakeTable([FakeRecord(TimeStamp=ts, AppId=3, UserId=2, ForegroundCycleTime=123, BackgroundCycleTime=4,
                                ForegroundBytesRead=1, ForegroundBytesWritten=2, BackgroundBytesRead=3,
                                BackgroundBytesWritten=4)])
    con = FakeTable([FakeRecord(TimeStamp=ts, InterfaceLuid=7, L2ProfileId=9, ConnectedTime=3600)])
    tl = FakeTable([FakeRecord(TimeStamp=ts, AppId=1, UserId=2, DurationMS=60000, InFocusS=45, UserInputS=12)])
    return FakeDB({srum.T_IDMAP: idmap, srum.T_NETWORK: net, srum.T_APP: app, srum.T_CONNECT: con, srum.T_TIMELINE: tl})


def test_idmap_resolution_and_timestamps_datetime():
    d = srum.parse_srum_db(make_db())
    assert d is not None
    nu = d.network_usage
    assert len(nu) == 2  # record without timestamp dropped
    first = nu.iloc[0]
    assert first["app"] == r"c:\program files\foo\foo.exe"  # lower-cased app string
    assert first["user_sid"] == "S-1-5-21-1-2-3-1001"
    assert first["bytes_sent"] == 1000 and first["bytes_recv"] == 5000
    assert nu.iloc[1]["app"] == "unknown app (srum id 99)"  # unresolved ids stay visible
    assert first["ts_utc"] == pd.Timestamp("2026-12-10T08:00:00Z")
    assert str(nu["ts_utc"].dtype) == "datetime64[ns, UTC]"
    assert d.app_usage.iloc[0]["app"] == "microsoft.windowsstore_8wekyb3d8bbwe"
    assert d.connectivity.iloc[0]["connected_seconds"] == 3600
    assert d.app_timeline is not None and d.app_timeline.iloc[0]["in_focus_ms"] == 45000  # InFocusS seconds -> ms
    assert d.app_timeline.iloc[0]["user_input_ms"] == 12000


def test_raw_ole_bit_pattern_timestamps():
    """dissect.esedb returns ESE DateTime columns as the int64 bit pattern of an OLE double (seen on a real
    Windows 11 SRUDB.dat); numpy integers must work too."""
    import struct

    import numpy as np

    raw = 4676597549957294763  # TimeStamp from a real SRUM network-usage row
    days = struct.unpack("<d", struct.pack("<q", raw))[0]
    expected = srum.to_utc(days)
    assert expected is not None and expected.year == 2026
    assert srum.to_utc(raw) == expected
    assert srum.to_utc(np.int64(raw)) == expected
    assert srum.to_utc(45000.5) is not None and srum.to_utc(0) is None and srum.to_utc(True) is None


def test_ole_float_timestamps():
    d = srum.parse_srum_db(make_db(ts_as_ole=True))
    assert d.network_usage.iloc[0]["ts_utc"] == pd.Timestamp("2026-12-10T08:00:00Z")


def test_to_utc_variants():
    aware = datetime(2026, 1, 1, 12, tzinfo=timezone(timedelta(hours=1)))
    assert srum.to_utc(aware) == pd.Timestamp("2026-01-01T11:00:00Z")
    assert srum.to_utc(None) is None and srum.to_utc("x") is None and srum.to_utc(0.0) is None


def test_decode_idmap_entry():
    assert srum.decode_idmap_entry(3, sid_blob((18,))) == "S-1-5-18"
    assert srum.decode_idmap_entry(0, utf16("A")) == "a".upper()
    assert srum.decode_idmap_entry(3, b"\x01") is None
    assert srum.decode_idmap_entry(0, None) is None


def test_missing_tables_and_failures_never_raise(tmp_path):
    d = srum.parse_srum_db(FakeDB({srum.T_IDMAP: FakeTable([])}))
    assert d is not None and d.network_usage.empty and d.app_timeline is None
    assert d.network_usage.columns.tolist() == srum.NETWORK_COLS

    class Boom:
        def table(self, name):
            raise RuntimeError("nope")

    assert srum.parse_srum_db(Boom()) is not None  # unreadable tables degrade to empty frames
    bad = tmp_path / "SRUDB.dat"
    bad.write_bytes(b"not an ese database")
    assert srum.parse_srum(bad) is None
    assert srum.parse_srum(tmp_path / "missing.dat") is None


def test_normalise_app_names():
    idmap = {
        1: (0, r"\Device\HarddiskVolume8\Windows\System32\svchost.exe"),
        2: (0, r"\Device\HarddiskVolume8\Windows\explorer.exe"),
        3: (0, r"\Device\HarddiskVolume3\Data\tool.exe"),
    }
    vol = srum.system_volume(idmap)
    assert vol == "8"
    assert srum.normalise_app("!!Discord.exe!2026/11/18:22:28:07!dffcd70!", vol) == "discord.exe"
    assert srum.normalise_app(r"\Device\HarddiskVolume8\Program Files\X\y.exe", vol) == r"c:\program files\x\y.exe"
    # Other volumes keep their device path: no guessing of drive letters.
    assert srum.normalise_app(r"\Device\HarddiskVolume3\Data\tool.exe", vol) == r"\device\harddiskvolume3\data\tool.exe"
    assert srum.normalise_app("Microsoft.WindowsStore_8wekyb3d8bbwe", vol) == "microsoft.windowsstore_8wekyb3d8bbwe"
    assert srum.system_volume({}) is None
    assert srum.normalise_app(r"\Device\HarddiskVolume8\a.exe", None) == r"\device\harddiskvolume8\a.exe"


def test_unresolved_app_ids():
    # id 1 is in the map without a name: not the System process (which has its own entry)
    assert srum._resolve_app({1: (0, None)}, 1) == "unattributed traffic (srum id 1)"
    assert srum._resolve_app({}, 77) == "unknown app (srum id 77)"
    assert srum._resolve_app({}, None) is None


def test_unnamed_app_carrying_the_total_of_all_apps_is_dropped():
    t = [pd.Timestamp("2026-12-10T08:05:00Z"), pd.Timestamp("2026-12-10T09:05:00Z")]
    total, other = "unattributed traffic (srum id 1)", "unattributed traffic (srum id 9)"
    # id 1 = all traffic (the named apps are ~97 % of it); id 9 is a small amount of real extra traffic
    net = pd.DataFrame({"ts_utc": t * 4, "app": ["a.exe"] * 2 + ["b.exe"] * 2 + [total] * 2 + [other] * 2,
                        "bytes_sent": [100, 10, 50, 5, 155, 15, 7, 7], "bytes_recv": [0] * 8})
    out = srum.drop_aggregate_apps(net)
    assert sorted(out["app"].unique()) == ["a.exe", "b.exe", other]
