"""Build an AnalysisContext from a handful of hand-written events (real catalog + real normalizer).

Window: 2026-12-01 .. 2026-12-15 UTC, detection window = last 3 days, so ``BASELINE_END`` is 2026-12-12.
Host local time is UTC+1 (``ts_local`` is derived from ``ts``).
"""

from __future__ import annotations

from functools import lru_cache
from typing import Any

import pandas as pd

from windanal.allowlist import Allowlist
from windanal.catalog import load_catalog
from windanal.config import load_settings
from windanal.context import AnalysisContext
from windanal.ingest import EVENT_COLUMNS
from windanal.normalize import normalize_events

W_START = pd.Timestamp("2026-12-01T00:00:00Z")
W_END = pd.Timestamp("2026-12-15T00:00:00Z")
BASELINE_END = pd.Timestamp("2026-12-12T00:00:00Z")
BASE = "2026-12-05T10:00:00Z"  # a time in the baseline
DET = "2026-12-13T10:00:00Z"  # a time in the detection window

SEC = "Microsoft-Windows-Security-Auditing"
PS_OP = "Microsoft-Windows-PowerShell/Operational"


@lru_cache(maxsize=1)
def _catalog():
    return load_catalog()


def ev(ts: str | pd.Timestamp, channel: str, provider: str, event_id: int, data: dict[str, Any] | None = None,
       level: int = 4, user_sid: str | None = None) -> dict[str, Any]:
    """One raw collector-shaped event dict."""
    t = pd.Timestamp(ts)
    local = (t + pd.Timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%S") + ".0000000+01:00"
    return {"ts_utc": t.strftime("%Y-%m-%dT%H:%M:%S") + ".0000000Z", "ts_local": local, "host": "H", "channel": channel,
            "provider": provider, "event_id": event_id, "version": 0, "level": level, "task": 0, "opcode": 0,
            "keywords": None, "record_id": None, "pid": None, "tid": None, "user_sid": user_sid, "activity_id": None,
            "data": data or {}, "message": None}


def sec(ts, event_id: int, data: dict[str, Any] | None = None, level: int = 4) -> dict[str, Any]:
    return ev(ts, "Security", SEC, event_id, data, level)


def proc(ts, image: str, parent: str | None = None, cmdline: str | None = None, user: str = "alice") -> dict[str, Any]:
    """Security 4688 process creation."""
    d: dict[str, Any] = {"NewProcessName": image, "SubjectUserName": user}
    if parent:
        d["ParentProcessName"] = parent
    if cmdline:
        d["CommandLine"] = cmdline
    return sec(ts, 4688, d)


def logon(ts, ip: str | None = "10.0.0.5", logon_type: str = "3", user: str = "alice", ok: bool = True) -> dict[str, Any]:
    d = {"TargetUserName": user, "LogonType": logon_type}
    if ip:
        d["IpAddress"] = ip
    return sec(ts, 4624 if ok else 4625, d, level=4)


def ps_block(ts, text: str, level: int = 3, sbid: str = "sb1", part: int | None = None) -> dict[str, Any]:
    d = {"ScriptBlockText": text, "ScriptBlockId": sbid}
    if part is not None:
        d["MessageNumber"] = str(part)
    return ev(ts, PS_OP, "Microsoft-Windows-PowerShell", 4104, d, level=level)


def burst(start, n: int, channel: str, provider: str, event_id: int = 1000, level: int = 4) -> list[dict[str, Any]]:
    """``n`` events one second apart (an unknown provider falls into the generic catalog entry)."""
    t0 = pd.Timestamp(start)
    return [ev(t0 + pd.Timedelta(seconds=i), channel, provider, event_id, level=level) for i in range(n)]


def sig_item(path: str, status: str = "Valid", exists: bool = True, signer: str = "CN=Contoso Ltd") -> dict[str, Any]:
    return {"path": path, "status": status, "exists": exists, "signer_subject": signer}


def snap(*items: dict[str, Any], status: str = "ok") -> dict[str, Any]:
    return {"status": status, "items": list(items)}


def make_ctx(events: list[dict[str, Any]] | None = None, *, snapshots: dict[str, dict[str, Any]] | None = None,
             oldest: dict[str, str] | None = None, allowlist: Allowlist | None = None,
             window: tuple[pd.Timestamp, pd.Timestamp] | None = None, detection_days: float = 3) -> AnalysisContext:
    """Normalise ``events`` and wrap them in a context. ``oldest`` maps channel -> manifest ``oldest_utc``."""
    al = allowlist if allowlist is not None else Allowlist()
    rows = []
    for i, e in enumerate(events or []):
        e = dict(e)
        e["record_id"] = e["record_id"] if e["record_id"] is not None else i + 1
        rows.append(e)
    raw = pd.DataFrame(rows, columns=EVENT_COLUMNS)
    raw["ts_utc"] = pd.to_datetime(raw["ts_utc"], utc=True, format="ISO8601")
    events_df = normalize_events(raw, _catalog(), al)
    w0, w1 = window or (W_START, W_END)
    manifest = {"channels": [{"name": ch, "oldest_utc": ts} for ch, ts in (oldest or {}).items()]}
    return AnalysisContext(
        manifest=manifest, host="H", window_start=w0, window_end=w1, baseline_end=w1 - pd.Timedelta(days=detection_days),
        settings=load_settings(None), allowlist=al, events=events_df, snapshots=snapshots or {}, srum=None,
        tz_offsets=[(w0, 60)],
    )


def by_rule(findings, rule: str):
    return [f for f in findings if f.rule == rule]
