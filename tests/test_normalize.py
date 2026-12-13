"""normalize.py / catalog.py: entity extraction, precedence, hooks, local time columns."""

from __future__ import annotations

from datetime import datetime

import pandas as pd
import pytest

from windanal.catalog import Catalog, load_catalog
from windanal.ingest import EVENT_COLUMNS
from windanal.normalize import derive_tz_offsets, normalize_events, path_from_cmdline

SEC = "Microsoft-Windows-Security-Auditing"


def raw_frame(*events: dict) -> pd.DataFrame:
    rows = []
    for i, e in enumerate(events):
        base = {"ts_utc": "2026-12-12T10:00:00.0000000Z", "ts_local": "2026-12-12T11:00:00.0000000+01:00",
                "host": "H", "channel": "System", "provider": "X", "event_id": 1, "version": 0, "level": 4,
                "task": 0, "opcode": 0, "keywords": None, "record_id": i + 1, "pid": None, "tid": None,
                "user_sid": None, "activity_id": None, "data": {}, "message": None}
        base.update(e)
        rows.append(base)
    df = pd.DataFrame(rows, columns=EVENT_COLUMNS)
    df["ts_utc"] = pd.to_datetime(df["ts_utc"], utc=True, format="ISO8601")
    return df


@pytest.fixture(scope="module")
def catalog() -> Catalog:
    return load_catalog()


def norm(catalog, *events):
    return normalize_events(raw_frame(*events), catalog)


def test_entities_summary_and_nulls(catalog):
    ev = norm(catalog, {
        "channel": "Security", "provider": SEC, "event_id": 4688,
        "data": {"SubjectUserName": "alice", "SubjectDomainName": "-", "NewProcessName": r"C:\Users\Alice\AppData\x.exe",
                 "ParentProcessName": r"C:\Windows\explorer.exe", "CommandLine": "%%1234", "NewProcessId": "0x10"},
    })
    r = ev.iloc[0]
    assert r["catalog_id"] == "sec-4688-process-created"
    assert r["user"] == "alice"
    assert pd.isna(r["user_domain"]) and pd.isna(r["cmdline"])  # "-" and "%%…" are null
    assert r["image_name"] == "x.exe" and r["parent_name"] == "explorer.exe"
    assert r["image_norm"] == r"c:\users\*\appdata\x.exe"
    assert r["summary"] == r"C:\Users\Alice\AppData\x.exe started by C:\Windows\explorer.exe"
    assert "process_start" in r["tags"]
    assert r["data_json"].startswith('{"SubjectUserName"')


def test_missing_entities_render_question_mark(catalog):
    ev = norm(catalog, {"channel": "Security", "provider": SEC, "event_id": 4688, "data": {"NewProcessName": "C:\\a.exe"}})
    assert ev.iloc[0]["summary"] == "C:\\a.exe started by ?"


def test_when_precedence_and_ip_null(catalog):
    ev = norm(
        catalog,
        {"channel": "Security", "provider": SEC, "event_id": 4624, "data": {"LogonType": "10", "IpAddress": "10.0.0.5"}},
        {"channel": "Security", "provider": SEC, "event_id": 4624, "data": {"LogonType": "2", "IpAddress": "127.0.0.1"}},
        {"channel": "Security", "provider": SEC, "event_id": 4624, "data": {"LogonType": "9", "IpAddress": "0x0"}},
    )
    assert ev["catalog_id"].tolist() == ["sec-4624-logon-rdp", "sec-4624-logon", "sec-4624-logon"]
    assert ev["src_ip"].iloc[0] == "10.0.0.5"
    assert ev["src_ip"].iloc[1] == "127.0.0.1"  # loopback stays: detectors treat it as local
    assert pd.isna(ev["src_ip"].iloc[2])  # 0x0 is null


def test_provider_fallback_then_generic(catalog):
    ev = norm(
        catalog,
        {"channel": "Security", "provider": SEC, "event_id": 999999, "level": 4},
        {"channel": "Nope", "provider": "Totally Unknown", "event_id": 5, "level": 2, "message": "Boom\nline2"},
        {"channel": "Nope", "provider": "Totally Unknown", "event_id": 6, "level": 3},
        {"channel": "Nope", "provider": "Totally Unknown", "event_id": 7, "level": 4},
    )
    assert ev["catalog_id"].iloc[0] == "provider-fallback" and ev["category"].iloc[0] == "auth"
    assert (ev["catalog_id"].iloc[1:] == "generic").all()
    assert ev["category"].iloc[1:].tolist() == ["other"] * 3
    assert ev["severity"].iloc[1:].tolist() == ["medium", "low", "info"]
    assert ev["summary"].iloc[1] == "Totally Unknown event 5: Boom"


def test_winps_hostapplication_hook(catalog):
    host_app = "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe -NoProfile -Command x"
    blob = f"\tProviderName=Registry\r\n\tHostName=ConsoleHost\r\n\tHostApplication={host_app}\r\n\tEngineVersion=\r\n"
    ev = norm(catalog, {"channel": "Windows PowerShell", "provider": "PowerShell", "event_id": 600,
                        "data": {"_1": "Registry", "_2": "Started", "_3": blob}})
    r = ev.iloc[0]
    assert r["cmdline"] == r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe -NoProfile -Command x"
    assert r["image"] == r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
    assert r["image_name"] == "powershell.exe"


def test_image_from_cmdline_hook(catalog):
    ev = norm(
        catalog,
        {"channel": "Microsoft-Windows-Shell-Core/Operational", "provider": "Microsoft-Windows-Shell-Core", "event_id": 9707,
         "data": {"Command": '"C:\\Program Files (x86)\\Foo Bar\\foo.exe" --silent'}},
        {"channel": "Microsoft-Windows-Shell-Core/Operational", "provider": "Microsoft-Windows-Shell-Core", "event_id": 9707,
         "data": {"Command": 'setup.exe" --x'}},
    )
    assert ev["image"].iloc[0] == r"C:\Program Files (x86)\Foo Bar\foo.exe"
    assert pd.isna(ev["image"].iloc[1])  # bare names are not absolute paths


def test_path_from_cmdline():
    assert path_from_cmdline(r"C:\Program Files\A B\a.exe -x") == r"C:\Program Files\A B\a.exe"
    assert path_from_cmdline(r'"C:\x y\a.exe" /q') == r"C:\x y\a.exe"
    assert path_from_cmdline("cmd.exe /c dir") is None


def test_local_time_columns_use_ts_local(catalog):
    ev = norm(
        catalog,
        {"ts_utc": "2026-12-11T23:30:00.0000000Z", "ts_local": "2026-12-12T00:30:00.0000000+01:00"},
        {"ts_utc": "2026-12-12T10:00:00.0000000Z", "ts_local": None},
    )
    assert ev["ts_utc"].dt.tz is not None and str(ev["ts_utc"].dtype) == "datetime64[ns, UTC]"
    assert ev["local_date"].iloc[0] == "2026-12-12" and ev["local_hour"].iloc[0] == 0
    assert ev["local_dow"].iloc[0] == datetime(2026, 12, 12).weekday()
    assert ev["local_hour"].iloc[1] == 10  # no ts_local: falls back to UTC


def test_sorted_and_flags(catalog):
    ev = norm(
        catalog,
        {"ts_utc": "2026-12-12T10:00:02.0000000Z", "level": 2},
        {"ts_utc": "2026-12-12T10:00:01.0000000Z", "level": 4},
    )
    assert ev["ts_utc"].is_monotonic_increasing
    assert ev["notable"].tolist() == [False, True]  # info generic is not notable, error level is
    assert ev.index.tolist() == [0, 1]


def test_tz_offsets_from_ts_local(catalog):
    ev = norm(
        catalog,
        {"ts_utc": "2026-10-24T10:00:00.0000000Z", "ts_local": "2026-10-24T12:00:00.0000000+02:00"},
        {"ts_utc": "2026-10-26T10:00:00.0000000Z", "ts_local": "2026-10-26T11:00:00.0000000+01:00"},
    )
    offs = derive_tz_offsets(ev, {}, pd.Timestamp("2026-10-20", tz="UTC"))
    assert [m for _, m in offs] == [120, 60]
    assert offs[0][0] == pd.Timestamp("2026-10-20", tz="UTC")
