"""Raw events -> normalised events frame (docs/data-schema.md §4, without ``finding_ids``)."""

from __future__ import annotations

import json
import re
from typing import Any

import numpy as np
import pandas as pd

from windanal import ENTITIES
from windanal.allowlist import Allowlist
from windanal.catalog import PLACEHOLDER_RE, Catalog
from windanal.detect.common import norm_path

NULL_STRINGS = frozenset({"", "-", "(NULL)", "NULL"})
PCT_ONLY_RE = re.compile(r"^(?:%%\d+[\s,;]*)+$")
IP_ENTITIES = frozenset({"src_ip", "dst_ip"})
WINPS_IDS = (400, 403, 600, 800)
HOSTAPP_RE = re.compile(r"HostApplication=([^\r\n]*)")
ABS_QUOTED_RE = re.compile(r'^\s*"([A-Za-z]:\\[^"]+)"')
ABS_EXT_RE = re.compile(r"^\s*([A-Za-z]:\\.*?\.(?:exe|com|bat|cmd|scr|ps1|vbs|js|msi|dll))(?=\s|$|\")", re.I)
ABS_TOKEN_RE = re.compile(r"^\s*([A-Za-z]:\\\S*)")

BASE_COLUMNS = ["ts_utc", "ts_local", "local_date", "local_hour", "local_dow", "host", "channel", "provider",
                "event_id", "level", "record_id", "pid", "tid", "user_sid", "catalog_id", "category",
                "subcategory", "severity", "tags", "summary"]
TAIL_COLUMNS = ["data_json", "message", "allowlisted", "self_activity", "notable"]
DERIVED = ["image_name", "parent_name", "image_norm"]


def _clean(v: Any, ent: str) -> str | None:
    if v is None:
        return None
    if not isinstance(v, str):
        if isinstance(v, float) and v != v:
            return None
        v = str(v)
    s = v.strip()
    if s in NULL_STRINGS or PCT_ONLY_RE.match(s):
        return None
    if ent in IP_ENTITIES and s == "0x0":
        return None
    return v


def path_from_cmdline(cmd: Any) -> str | None:
    """Absolute executable path at the start of a command line (quoted or not), else None."""
    if not isinstance(cmd, str) or not cmd:
        return None
    for rx in (ABS_QUOTED_RE, ABS_EXT_RE, ABS_TOKEN_RE):
        m = rx.match(cmd)
        if m:
            return m.group(1).strip()
    return None


def _template_fill(tmpl: str, cols: dict[str, list[str | None]], m: int) -> list[str]:
    parts = PLACEHOLDER_RE.split(tmpl)  # literal, name, literal, name, ...
    seq: list[str | list[str | None]] = []
    for i, part in enumerate(parts):
        if i % 2 == 0:
            seq.append(part)
        else:
            seq.append(cols.get(part) or ["?"] * m)
    out = []
    for i in range(m):
        out.append("".join(x if isinstance(x, str) else (x[i] if x[i] is not None else "?") for x in seq))
    return out


def _first_line(msg: Any, limit: int = 160) -> str | None:
    if not isinstance(msg, str) or not msg:
        return None
    line = msg.strip().splitlines()[0] if msg.strip() else ""
    return line[:limit] or None


def normalize_events(raw: pd.DataFrame, catalog: Catalog, allowlist: Allowlist | None = None) -> pd.DataFrame:
    n = len(raw)
    raw = raw.reset_index(drop=True)
    entry_idx = catalog.classify(raw) if n else np.zeros(0, dtype=np.int64)
    entries = catalog.entries
    data_arr = raw["data"].to_numpy(dtype=object) if n else np.empty(0, dtype=object)
    user_sid = raw["user_sid"].to_numpy(dtype=object)
    pid_raw = pd.to_numeric(raw["pid"], errors="coerce").to_numpy(dtype=float) if n else np.zeros(0)
    tid_raw = pd.to_numeric(raw["tid"], errors="coerce").to_numpy(dtype=float) if n else np.zeros(0)
    prov_arr = raw["provider"].to_numpy(dtype=object)
    eid_arr = raw["event_id"].to_numpy()
    msg_arr = raw["message"].to_numpy(dtype=object)

    ent_arr = {e: np.full(n, None, dtype=object) for e in ENTITIES}
    summary = np.full(n, None, dtype=object)

    def system_value(key: str, pos: np.ndarray) -> list[Any]:
        if key == "@user_sid":
            return list(user_sid[pos])
        if key == "@pid":
            return [None if v != v else int(v) for v in pid_raw[pos]]
        if key == "@tid":
            return [None if v != v else int(v) for v in tid_raw[pos]]
        return list(prov_arr[pos])  # @provider

    for idx in np.unique(entry_idx):
        entry = entries[idx]
        pos = np.flatnonzero(entry_idx == idx)
        m = len(pos)
        datas = data_arr[pos]
        cols: dict[str, list[str | None]] = {}
        for ent, keys in entry.fields.items():
            vals: list[str | None] = [None] * m
            for key in keys:
                if key.startswith("@"):
                    cand = system_value(key, pos)
                else:
                    cand = [d.get(key) for d in datas]
                for i in range(m):
                    if vals[i] is None:
                        vals[i] = _clean(cand[i], ent)
                if all(v is not None for v in vals):
                    break
            cols[ent] = vals
            ent_arr[ent][pos] = np.array(vals, dtype=object)
        if entry.summary is not None:
            summary[pos] = np.array(_template_fill(entry.summary, cols, m), dtype=object)
        else:
            fl = [_first_line(x) for x in msg_arr[pos]]
            summary[pos] = np.array(
                [f"{prov_arr[p]} event {eid_arr[p]}" + (f": {f}" if f else "") for p, f in zip(pos, fl, strict=True)],
                dtype=object)

    # ---- hook (a): Windows PowerShell 400/403/600/800 detail blob -> HostApplication ----------------
    if n:
        ps_mask = ((raw["provider"] == "PowerShell") & (raw["channel"] == "Windows PowerShell")
                   & raw["event_id"].isin(WINPS_IDS)).to_numpy()
        for p in np.flatnonzero(ps_mask):
            blob = ent_arr["cmdline"][p]
            hostapp = None
            if isinstance(blob, str):
                m = HOSTAPP_RE.search(blob)
                hostapp = m.group(1).strip() if m and m.group(1).strip() else None
            ent_arr["cmdline"][p] = hostapp
            if hostapp:
                exe = path_from_cmdline(hostapp)
                if exe:
                    ent_arr["image"][p] = exe
    # ---- hook (b): image from the command line's leading absolute path ---------------------------
    img = ent_arr["image"]
    cmd = ent_arr["cmdline"]
    for p in np.flatnonzero([(img[i] is None and cmd[i] is not None) for i in range(n)]):
        exe = path_from_cmdline(cmd[p])
        if exe:
            img[p] = exe

    out = pd.DataFrame(index=pd.RangeIndex(n))
    out["ts_utc"] = raw["ts_utc"].astype("datetime64[ns, UTC]")
    # local wall-clock fields come from ts_local (which carries the host UTC offset at that instant)
    tl = raw["ts_local"].astype("str") if n else pd.Series(dtype="str")
    out["ts_local"] = raw["ts_local"].where(raw["ts_local"].notna(), None)
    lt = tl.where(raw["ts_local"].notna(), raw["ts_utc"].dt.strftime("%Y-%m-%dT%H:%M:%S") if n else tl)
    out["local_date"] = lt.str[:10].astype("str")
    hour = pd.to_numeric(lt.str[11:13], errors="coerce").fillna(0).astype("int64")
    out["local_hour"] = hour
    dates = pd.to_datetime(out["local_date"], format="%Y-%m-%d", errors="coerce")
    out["local_dow"] = dates.dt.day_of_week.fillna(0).astype("int64")
    for c in ("host", "channel", "provider"):
        out[c] = raw[c]
    out["event_id"] = pd.to_numeric(raw["event_id"], errors="coerce").fillna(0).astype("int64")
    out["level"] = pd.to_numeric(raw["level"], errors="coerce").fillna(0).astype("int64")
    out["record_id"] = pd.to_numeric(raw["record_id"], errors="coerce").fillna(-1).astype("int64")
    out["pid"] = pd.array(pd.to_numeric(raw["pid"], errors="coerce"), dtype="Int64")
    out["tid"] = pd.array(pd.to_numeric(raw["tid"], errors="coerce"), dtype="Int64")
    out["user_sid"] = raw["user_sid"]
    ids = np.array([e.id for e in entries], dtype=object)
    cats = np.array([e.category for e in entries], dtype=object)
    subs = np.array([e.subcategory for e in entries], dtype=object)
    sevs = np.array([e.severity for e in entries], dtype=object)
    out["catalog_id"] = pd.Series(ids[entry_idx], dtype="str") if n else pd.Series(dtype="str")
    out["category"] = pd.Series(cats[entry_idx], dtype="str") if n else pd.Series(dtype="str")
    out["subcategory"] = pd.Series(subs[entry_idx], dtype="str") if n else pd.Series(dtype="str")
    out["severity"] = pd.Series(sevs[entry_idx], dtype="str") if n else pd.Series(dtype="str")
    tag_lists = [entries[i].tags for i in range(len(entries))]
    out["tags"] = [tag_lists[i] for i in entry_idx]
    out["summary"] = pd.Series(summary, dtype="str")
    for e in ENTITIES:
        out[e] = pd.Series(ent_arr[e], dtype="str")

    base = out["image"].str.replace(r"^.*[\\/]", "", regex=True).str.lower()
    out["image_name"] = base
    out["parent_name"] = out["parent_image"].str.replace(r"^.*[\\/]", "", regex=True).str.lower()
    uniq = out["image"].dropna().unique()
    norm_map = {u: norm_path(u) for u in uniq}
    out["image_norm"] = out["image"].map(norm_map).astype("str")

    out["data_json"] = pd.Series([json.dumps(d, ensure_ascii=False) for d in data_arr], dtype="str", index=out.index)
    out["message"] = raw["message"]
    out["allowlisted"] = pd.Series(False, index=out.index)
    if allowlist is not None and n:
        out["allowlisted"] = allowlist.event_mask(out).astype(bool)
    out["self_activity"] = pd.Series(False, index=out.index)  # set by windanal.self_activity
    sev_hit = out["severity"].isin(["low", "medium", "high"]) | out["level"].isin([1, 2, 3])
    out["notable"] = (~out["allowlisted"]) & sev_hit

    cols = BASE_COLUMNS + list(ENTITIES) + DERIVED + TAIL_COLUMNS
    out = out[cols].sort_values("ts_utc", kind="stable").reset_index(drop=True)
    return out


def derive_tz_offsets(events: pd.DataFrame, manifest: dict[str, Any], start: pd.Timestamp) -> list[tuple[pd.Timestamp, int]]:
    """UTC instants at which the host's UTC offset changed, from the ``ts_local`` suffixes (ascending)."""
    fallback = int((manifest.get("timezone") or {}).get("current_utc_offset_minutes") or 0)
    if events.empty or events["ts_local"].isna().all():
        return [(start, fallback)]
    s = events["ts_local"].dropna()
    suf = s.str[-6:]
    ok = suf.str.match(r"^[+-]\d{2}:\d{2}$")
    s, suf = s[ok], suf[ok]
    if s.empty:
        return [(start, fallback)]
    sign = np.where(suf.str[0] == "-", -1, 1)
    mins = sign * (pd.to_numeric(suf.str[1:3]).to_numpy() * 60 + pd.to_numeric(suf.str[4:6]).to_numpy())
    ts = events.loc[s.index, "ts_utc"].array
    order = np.argsort(ts, kind="stable")
    mins, ts = mins[order], ts[order]
    change = np.concatenate([[True], mins[1:] != mins[:-1]])
    result = [(pd.Timestamp(t), int(mm)) for t, mm in zip(ts[change], mins[change], strict=True)]
    result[0] = (min(start, result[0][0]), result[0][1])
    return result
