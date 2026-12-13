"""SRUM (SRUDB.dat) parser built on ``dissect.esedb`` (docs/data-schema.md §1.4).

Never raises: every failure is logged and yields ``None`` (unreadable DB) or partial/empty tables.
Verified on a real Windows 11 SRUDB.dat (copied with esentutl /y /vss, read with dissect.esedb 3.18):
- ``TimeStamp`` columns come back as 64-bit integers holding the bits of an OLE-automation double.
- App Resource Usage ``FaceTime`` is not foreground time (non-zero for nearly every running app, median one
  hour per hourly row), so it is not used. Foreground/user presence comes from the App Timeline table's
  ``InFocusS`` and ``UserInputS`` (seconds per record; null when the app had no focus/input).
"""

from __future__ import annotations

import logging
import numbers
import re
import struct
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pandas as pd

from windanal.context import SrumData

log = logging.getLogger(__name__)

T_IDMAP = "SruDbIdMapTable"
T_NETWORK = "{973F5D5C-1D90-4944-BE8E-24B94231A174}"
T_APP = "{D10CA2FE-6FCF-4F6D-848E-B2E99266FA89}"
T_CONNECT = "{DD6636C4-8929-4683-974E-22C046A43763}"
T_TIMELINE = "{5C8CF1C7-7257-4F13-B223-970EF5939312}"
OLE_EPOCH = datetime(1899, 12, 30, tzinfo=UTC)

NETWORK_COLS = ["ts_utc", "app", "user_sid", "bytes_sent", "bytes_recv", "interface_luid", "l2_profile_id"]
APP_COLS = ["ts_utc", "app", "user_sid", "foreground_cycle_time", "background_cycle_time",
            "foreground_bytes_read", "foreground_bytes_written", "background_bytes_read",
            "background_bytes_written"]
CONNECT_COLS = ["ts_utc", "interface_luid", "l2_profile_id", "connected_seconds"]
TIMELINE_COLS = ["ts_utc", "app", "user_sid", "duration_ms", "in_focus_ms", "user_input_ms"]

NETWORK_MAP = {"BytesSent": "bytes_sent", "BytesRecvd": "bytes_recv", "InterfaceLuid": "interface_luid",
               "L2ProfileId": "l2_profile_id"}
APP_MAP = {"ForegroundCycleTime": "foreground_cycle_time", "BackgroundCycleTime": "background_cycle_time",
           "ForegroundBytesRead": "foreground_bytes_read", "ForegroundBytesWritten": "foreground_bytes_written",
           "BackgroundBytesRead": "background_bytes_read", "BackgroundBytesWritten": "background_bytes_written"}
CONNECT_MAP = {"InterfaceLuid": "interface_luid", "L2ProfileId": "l2_profile_id", "ConnectedTime": "connected_seconds"}
TIMELINE_MAP = {"DurationMS": "duration_ms", "InFocusS": "in_focus_ms", "UserInputS": "user_input_ms"}
SCALE = {"InFocusS": 1000, "UserInputS": 1000}  # source seconds -> contract milliseconds


# ---- value conversion -------------------------------------------------------------------------
def to_utc(v: Any) -> pd.Timestamp | None:
    """datetime (naive = UTC), OLE-automation days (float), or the raw 64-bit pattern of an OLE double
    (what dissect.esedb returns for ESE DateTime columns) -> tz-aware UTC Timestamp; None if unusable."""
    if v is None or isinstance(v, bool):
        return None
    try:
        if isinstance(v, datetime):
            dt = v if v.tzinfo else v.replace(tzinfo=UTC)
            return pd.Timestamp(dt).tz_convert("UTC")
        if isinstance(v, numbers.Integral):
            iv = int(v)
            if abs(iv) > 10_000_000:  # no plausible day count: reinterpret the bits as a double
                v = struct.unpack("<d", struct.pack("<q", iv))[0]
        if isinstance(v, numbers.Real):
            days = float(v)
            if days != days or days <= 0 or days > 2_958_465:  # NaN, <= epoch, > year 9999
                return None
            return pd.Timestamp(OLE_EPOCH + timedelta(days=days)).tz_convert("UTC")
    except (OverflowError, ValueError, OSError, struct.error):
        return None
    return None


def sid_from_bytes(b: bytes) -> str | None:
    if not b or len(b) < 8:
        return None
    rev, count = b[0], b[1]
    if len(b) < 8 + 4 * count:
        return None
    authority = int.from_bytes(b[2:8], "big")
    subs = struct.unpack_from("<" + "I" * count, b, 8)
    return "S-" + "-".join([str(rev), str(authority), *map(str, subs)])


def decode_idmap_entry(id_type: Any, blob: Any) -> str | None:
    """IdType 3 = binary SID; other types = UTF-16LE string (NUL padded)."""
    if blob is None:
        return None
    if isinstance(blob, str):
        return blob.strip("\x00") or None
    if not isinstance(blob, (bytes, bytearray)):
        return None
    b = bytes(blob)
    try:
        if id_type is not None and int(id_type) == 3:
            return sid_from_bytes(b)
        text = b.decode("utf-16-le", errors="ignore").strip("\x00").strip()
        return text or None
    except (ValueError, struct.error):
        return None


def _get(rec: Any, col: str) -> Any:
    try:
        return rec.get(col)
    except Exception:  # noqa: BLE001 - missing column / decode problems in one record
        return None


def _table(db: Any, name: str) -> Any | None:
    try:
        return db.table(name)
    except Exception as exc:  # noqa: BLE001
        log.info("SRUM table %s unavailable: %s", name, exc)
        return None


def _read_idmap(db: Any) -> dict[int, tuple[int | None, str | None]]:
    out: dict[int, tuple[int | None, str | None]] = {}
    t = _table(db, T_IDMAP)
    if t is None:
        return out
    try:
        for rec in t.records():
            idx = _get(rec, "IdIndex")
            if idx is None:
                continue
            id_type = _get(rec, "IdType")
            out[int(idx)] = (None if id_type is None else int(id_type),
                             decode_idmap_entry(id_type, _get(rec, "IdBlob")))
    except Exception as exc:  # noqa: BLE001
        log.warning("SRUM IdMap read stopped early: %s", exc)
    return out


PROGRAM_ID_RE = re.compile(r"^!!([^!]+)!")  # App Timeline program ids: "!!app.exe!2026/01/01:12:00:00!1a2b3c4!"
# Name_Version_Architecture_ResourceId_PublisherId -> family name Name_PublisherId
PACKAGE_FULL_RE = re.compile(r"^([^_\\]+)_\d+(?:\.\d+){1,3}_[a-z0-9]*_[^_]*_([a-z0-9]{13})$")
VOLUME_RE = re.compile(r"^\\device\\harddiskvolume(\d+)\\", re.I)


def system_volume(idmap: dict[int, tuple[int | None, str | None]]) -> str | None:
    """The NT volume number that holds \\windows\\ (shown as \\device\\harddiskvolumeN\\ in SRUM paths)."""
    counts: dict[str, int] = {}
    for _, name in idmap.values():
        m = VOLUME_RE.match(name or "")
        if m and (name or "").lower()[m.end():].startswith("windows\\"):
            counts[m.group(1)] = counts.get(m.group(1), 0) + 1
    return max(counts, key=lambda k: counts[k]) if counts else None


def normalise_app(name: str, sys_volume: str | None) -> str:
    """Lower-case; program ids -> exe name (packaged apps: "package (exe)", any version); package full names
    -> package family name; the system volume's device path -> c:\\ (other volumes unchanged)."""
    n = name.strip().lower()
    m = PROGRAM_ID_RE.match(n)
    if m:
        return m.group(1)
    if "!" in n and not n.startswith("\\"):
        # packaged App Timeline id: <package full name>!<app id>!<exe>!<date>!<hash>!
        parts = n.split("!")
        exe = next((x for x in parts[1:] if x.endswith(".exe")), None)
        pkg = parts[0].split("_", 1)[0]
        return f"{pkg} ({exe})" if exe else pkg
    m = PACKAGE_FULL_RE.match(n)
    if m:
        return f"{m.group(1)}_{m.group(2)}"
    m = VOLUME_RE.match(n)
    if m and sys_volume is not None and m.group(1) == sys_volume:
        return "c:\\" + n[m.end():]
    return n


UNATTRIBUTED_PREFIX = "unattributed traffic (srum id "


def _resolve_app(idmap: dict[int, tuple[int | None, str | None]], v: Any, sys_volume: str | None = None) -> str | None:
    """Program name for a SRUM AppId. An id present without a name (typically id 1, which can carry a large
    share of all bytes) is traffic Windows did not attribute to a program: shown as such, not as a program."""
    if v is None:
        return None
    if int(v) not in idmap:
        return f"unknown app (srum id {int(v)})"
    _, s = idmap[int(v)]
    if s:
        return normalise_app(s, sys_volume)
    return f"{UNATTRIBUTED_PREFIX}{int(v)})"


def _resolve_user(idmap: dict[int, tuple[int | None, str | None]], v: Any) -> str | None:
    if v is None:
        return None
    _, s = idmap.get(int(v), (None, None))
    return s


def _read_table(db: Any, name: str, colmap: dict[str, str], cols: list[str], idmap: dict, *,
                with_ids: bool = True, sys_volume: str | None = None) -> pd.DataFrame:
    t = _table(db, name)
    if t is None:
        return pd.DataFrame({c: pd.Series(dtype=object) for c in cols}).astype({"ts_utc": "datetime64[ns, UTC]"})
    rows: list[dict[str, Any]] = []
    try:
        for rec in t.records():
            ts = to_utc(_get(rec, "TimeStamp"))
            if ts is None:
                continue
            row: dict[str, Any] = {"ts_utc": ts}
            if with_ids:
                row["app"] = _resolve_app(idmap, _get(rec, "AppId"), sys_volume)
                row["user_sid"] = _resolve_user(idmap, _get(rec, "UserId"))
            for src, dst in colmap.items():
                val = _get(rec, src)
                if val is not None and src in SCALE:
                    try:
                        val = float(val) * SCALE[src]
                    except (TypeError, ValueError):
                        val = None
                row[dst] = val
            rows.append(row)
    except Exception as exc:  # noqa: BLE001
        log.warning("SRUM table %s read stopped early: %s (%d rows kept)", name, exc, len(rows))
    df = pd.DataFrame(rows, columns=cols)
    ts = pd.to_datetime(df["ts_utc"], utc=True) if rows else pd.Series(dtype="datetime64[ns, UTC]")
    df["ts_utc"] = ts.astype("datetime64[ns, UTC]")
    for c in cols[1:]:
        if c not in ("app", "user_sid"):
            df[c] = pd.to_numeric(df[c], errors="coerce")
    return df


def drop_aggregate_apps(net: pd.DataFrame) -> pd.DataFrame:
    """Drop unnamed apps that carry the total of all apps.

    On Windows 11, SRUM id 1 (no name) carries, per hour, the total of all traffic: the named apps add up to
    85-100 % of it (typically ~98 %; the rest has no program row) and never exceed it. Kept, it would double
    every figure and look like a second, unexplained upload. An unnamed app is dropped when, in at least 90 %
    of its hours, the named apps' bytes are between 85 % and 101 % of its own."""
    if net.empty or "app" not in net.columns:
        return net
    unnamed = net["app"].astype(str).str.startswith(UNATTRIBUTED_PREFIX)
    if not unnamed.any():
        return net
    hour = net["ts_utc"].dt.floor("h")
    traffic = net["bytes_sent"].fillna(0) + net["bytes_recv"].fillna(0)
    named = traffic[~unnamed].groupby(hour[~unnamed]).sum()
    drop = []
    for app in net.loc[unnamed, "app"].unique():
        mine = net["app"] == app
        per = traffic[mine].groupby(hour[mine]).sum()
        per = per[per > 0]
        if per.empty:
            continue
        share = named.reindex(per.index).fillna(0) / per
        if ((share >= 0.85) & (share <= 1.01)).mean() >= 0.9:
            drop.append(app)
    if drop:
        log.info("SRUM: dropped %s (per-hour totals of all apps, not separate traffic)", ", ".join(drop))
        net = net[~net["app"].isin(drop)].reset_index(drop=True)
    return net


def parse_srum_db(db: Any) -> SrumData | None:
    """Build SrumData from an object exposing ``table(name)`` -> ``.records()`` of ``.get(column)``."""
    try:
        idmap = _read_idmap(db)
        vol = system_volume(idmap)
        net = drop_aggregate_apps(_read_table(db, T_NETWORK, NETWORK_MAP, NETWORK_COLS, idmap, sys_volume=vol))
        app = _read_table(db, T_APP, APP_MAP, APP_COLS, idmap, sys_volume=vol)
        con = _read_table(db, T_CONNECT, CONNECT_MAP, CONNECT_COLS, idmap, with_ids=False)
        tl = _read_table(db, T_TIMELINE, TIMELINE_MAP, TIMELINE_COLS, idmap, sys_volume=vol)
        return SrumData(network_usage=net, app_usage=app, connectivity=con,
                        app_timeline=tl if not tl.empty else None)
    except Exception as exc:  # noqa: BLE001
        log.warning("SRUM parsing failed: %s", exc)
        return None


def parse_srum(path: Path | str) -> SrumData | None:
    p = Path(path)
    try:
        from dissect.esedb import EseDB

        with open(p, "rb") as fh:
            db = EseDB(fh)
            return parse_srum_db(db)
    except Exception as exc:  # noqa: BLE001 - includes dirty-shutdown / InvalidDatabase / missing dependency
        log.warning("SRUM database %s could not be read: %s", p, exc)
        return None
