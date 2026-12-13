"""activity section: active hours, daily state segments, heatmap, top apps, networks."""

from __future__ import annotations

from collections import defaultdict
from typing import Any

import numpy as np
import pandas as pd

from windanal.context import AnalysisContext
from windanal.detect.baseline import smallest_hour_band, user_activity_events
from windanal.detect.common import norm_path
from windanal.detect.rarity import PLACEHOLDER_NETWORKS
from windanal.features._util import iso, process_names, tag_mask, tag_rows
from windanal.features.network_kind import net_kind

INTERACTIVE = {"2", "7", "10", "11"}
TOP_APPS = 25


def active_hours(ctx: AnalysisContext) -> dict[str, Any]:
    cfg = ctx.settings["active_hours"]
    cov = float(cfg.get("coverage", 0.95))
    if cfg.get("mode") == "fixed":
        fx = cfg.get("fixed", {})
        return {"start": int(fx.get("start", 8)), "end": int(fx.get("end", 18)), "coverage": cov, "source": "fixed"}
    ua = user_activity_events(ctx)
    hours = ua["local_hour"].astype(int).tolist() if not ua.empty else []
    start, end = smallest_hour_band(hours, cov)
    return {"start": int(start), "end": int(end), "coverage": cov, "source": "learned"}


# ---- state machine ---------------------------------------------------------------------------
def _state_events(ctx: AnalysisContext) -> list[tuple[pd.Timestamp, str]]:
    ev = ctx.events
    off = tag_mask(ctx, "shutdown", "unexpected_shutdown")
    sleep = tag_mask(ctx, "sleep")
    boot = tag_mask(ctx, "boot", "wake")
    act = tag_mask(ctx, "session_logon", "session_unlock", "session_reconnect")
    lt = ev["logon_type"].isin(INTERACTIVE).to_numpy() & tag_mask(ctx, "logon_success")
    act = act | lt
    locked = tag_mask(ctx, "session_lock", "session_disconnect")
    logoff = tag_mask(ctx, "session_logoff", "logoff")
    state = np.full(len(ev), "", dtype=object)
    # later assignments have lower priority (applied in reverse)
    for mask, name in ((logoff, "unknown"), (locked, "locked"), (act, "active"), (boot, "unknown"),
                       (sleep, "sleep"), (off, "off")):
        state[mask] = name
    sel = state != ""
    return list(zip(ev["ts_utc"][sel], state[sel], strict=True))


def build_segments(ctx: AnalysisContext) -> list[tuple[pd.Timestamp, pd.Timestamp, str]]:
    start, end = ctx.window_start, ctx.window_end
    segs: list[tuple[pd.Timestamp, pd.Timestamp, str]] = []
    cur_t, cur_s = start, "unknown"
    for t, st in _state_events(ctx):
        t = min(max(t, start), end)
        if st == cur_s:
            continue
        if t > cur_t:
            segs.append((cur_t, t, cur_s))
            cur_t = t
        cur_s = st
    if end > cur_t:
        segs.append((cur_t, end, cur_s))
    return _merge(_apply_evidence(ctx, _merge(segs)))


def _merge(segs):
    merged: list[tuple[pd.Timestamp, pd.Timestamp, str]] = []
    for a, b, st in segs:
        if b <= a:
            continue
        if merged and merged[-1][2] == st and merged[-1][1] == a:
            merged[-1] = (merged[-1][0], b, st)
        else:
            merged.append((a, b, st))
    return merged


def _evidence_intervals(ctx: AnalysisContext, idle: pd.Timedelta) -> list[tuple[pd.Timestamp, pd.Timestamp]]:
    """Intervals in which someone was demonstrably using the machine, sorted and merged.

    A user-activity event at t counts for [t, t + idle]. SRUM App Timeline rows with keyboard/mouse input
    are hourly records written at the end of the hour, so they count for the hour before their timestamp.
    In-focus time alone is not evidence: a window keeps the focus all night on a machine that stays on and
    unlocked (on real data focus time is flat across all 24 hours; input time follows the day)."""
    iv: list[tuple[pd.Timestamp, pd.Timestamp]] = []
    ua = user_activity_events(ctx)
    if not ua.empty:
        iv += [(t, t + idle) for t in ua["ts_utc"]]
    srum = ctx.srum
    tl = srum.app_timeline if srum is not None else None
    if tl is not None and not tl.empty:
        if "user_input_ms" in tl.columns:
            # a few seconds of input spread over a night is not someone at the keyboard (controller/mouse noise)
            min_ms = 1000.0 * float(ctx.settings["active_hours"].get("min_input_seconds", 10))
            touched = pd.to_numeric(tl["user_input_ms"], errors="coerce").fillna(0) >= max(min_ms, 1.0)
            hour = pd.Timedelta(hours=1)
            iv += [(t - hour, t) for t in tl.loc[touched, "ts_utc"].drop_duplicates()]
    iv.sort()
    out: list[tuple[pd.Timestamp, pd.Timestamp]] = []
    for a, b in iv:
        if out and a <= out[-1][1]:
            out[-1] = (out[-1][0], max(out[-1][1], b))
        else:
            out.append((a, b))
    return out


def _apply_evidence(ctx: AnalysisContext, segs):
    """An open session is not proof that anyone is there. Inside 'active' and 'unknown' stretches, only
    the time covered by user-activity evidence (plus `idle_minutes` after the session start) is active;
    the rest is unknown. Without lock/logoff events (Security log) a session would otherwise stay active
    all night; and activity seen while the state is unknown (logon before the window) still counts."""
    idle = pd.Timedelta(minutes=float(ctx.settings["active_hours"].get("idle_minutes", 60)))
    ev = _evidence_intervals(ctx, idle)
    out: list[tuple[pd.Timestamp, pd.Timestamp, str]] = []
    j = 0
    for a, b, st in segs:
        if st not in {"active", "unknown"}:
            out.append((a, b, st))
            continue
        cover = [(a, min(a + idle, b))] if st == "active" else []
        while j < len(ev) and ev[j][1] <= a:
            j += 1
        k = j
        while k < len(ev) and ev[k][0] < b:
            cover.append((max(ev[k][0], a), min(ev[k][1], b)))
            k += 1
        cover.sort()
        cur = a
        for ca, cb in cover:
            if cb <= cur:
                continue
            if ca > cur:
                out.append((cur, ca, "unknown"))
            out.append((max(ca, cur), cb, "active"))
            cur = cb
        if cur < b:
            out.append((cur, b, "unknown"))
    return out


def _split(ctx: AnalysisContext, a: pd.Timestamp, b: pd.Timestamp, unit: str):
    """Yield (piece_start_utc, piece_end_utc, local_start_naive) cut at local midnight ('day') or local hour."""
    step = pd.Timedelta(days=1) if unit == "day" else pd.Timedelta(hours=1)
    cur = a
    while cur < b:
        off = pd.Timedelta(minutes=ctx.local_offset_minutes(cur))
        local = (cur + off).tz_localize(None)
        nxt_local = (local.floor("D") if unit == "day" else local.floor("h")) + step
        nxt = min((nxt_local - off).tz_localize("UTC"), b)
        if nxt <= cur:  # safety against offset jumps
            nxt = b
        yield cur, nxt, local
        cur = nxt


def daily_and_heat(ctx: AnalysisContext, segs) -> tuple[list[dict[str, Any]], list[list[Any]]]:
    per_day: dict[str, list[tuple[pd.Timestamp, pd.Timestamp, str]]] = defaultdict(list)
    for a, b, st in segs:
        for ps, pe, local in _split(ctx, a, b, "day"):
            per_day[local.strftime("%Y-%m-%d")].append((ps, pe, st))
    daily = []
    for date in sorted(per_day):
        parts = per_day[date]
        act = [p for p in parts if p[2] == "active"]
        daily.append({
            "date": date,
            "first_activity_utc": iso(act[0][0]) if act else None,
            "last_activity_utc": iso(act[-1][1]) if act else None,
            "active_minutes": round(sum((p[1] - p[0]).total_seconds() for p in act) / 60.0, 1),
            "segments": [{"start_utc": iso(p[0]), "end_utc": iso(p[1]), "state": p[2]} for p in parts],
        })
    # heatmap: active minutes per (dow, local hour) / number of such weekdays in the window
    acc = np.zeros((7, 24))
    for a, b, st in segs:
        if st != "active":
            continue
        for ps, pe, local in _split(ctx, a, b, "hour"):
            acc[local.day_of_week, local.hour] += (pe - ps).total_seconds() / 60.0
    dow_days = np.zeros(7)
    for date in per_day:
        dow_days[pd.Timestamp(date).day_of_week] += 1
    values = []
    for d in range(7):
        if dow_days[d] == 0:
            continue
        for h in range(24):
            v = acc[d, h] / dow_days[d]
            if v > 0:
                values.append([d, h, round(float(v), 2)])
    return daily, values


# ---- top apps / networks ----------------------------------------------------------------------
def top_apps(ctx: AnalysisContext) -> list[dict[str, Any]]:
    procs = tag_rows(ctx, "process_start")
    launches: dict[str, int] = {}
    if not procs.empty:
        launches = process_names(procs).dropna().value_counts().to_dict()
    srum = ctx.srum
    out: list[dict[str, Any]] = []
    if srum is not None and srum.app_timeline is not None and not srum.app_timeline.empty:
        tl = srum.app_timeline
        tl = tl[(tl["ts_utc"] >= ctx.window_start) & (tl["ts_utc"] <= ctx.window_end)]
        g = tl.groupby("app")[["in_focus_ms"]].sum(min_count=1)
        g = g.assign(focus=g["in_focus_ms"]).dropna(subset=["focus"])
        g = g[g["focus"] > 0]
        for app, r in g.sort_values("focus", ascending=False).head(TOP_APPS).iterrows():
            nm = str(app).replace("/", "\\").rsplit("\\", 1)[-1]
            fg = round(float(r["focus"]) / 1000.0, 1) if r["focus"] == r["focus"] else None
            out.append({"app": str(app), "foreground_seconds": fg,
                        "launches": int(launches.get(nm, 0)), "source": "srum"})
        if out:
            return out
    if srum is not None and srum.app_usage is not None and not srum.app_usage.empty:
        au = srum.app_usage
        au = au[(au["ts_utc"] >= ctx.window_start) & (au["ts_utc"] <= ctx.window_end)]
        g = au.groupby("app")["foreground_cycle_time"].sum().sort_values(ascending=False)
        for app, cyc in g.head(TOP_APPS).items():
            if not cyc or cyc <= 0:
                continue
            nm = str(app).replace("/", "\\").rsplit("\\", 1)[-1]
            # SRUM stores CPU cycles, not seconds: do not fake a duration
            out.append({"app": str(app), "foreground_seconds": None, "launches": int(launches.get(nm, 0)),
                        "source": "srum"})
        if out:
            return out
    if launches:
        for nm, c in list(launches.items())[:TOP_APPS]:
            out.append({"app": nm, "foreground_seconds": None, "launches": int(c), "source": "events"})
    return out


def networks(ctx: AnalysisContext) -> list[dict[str, Any]]:
    rows = tag_rows(ctx, "net_connect", "vpn_connect")
    if rows.empty:
        return []
    name = rows["ssid"].fillna(rows["network_name"])
    kind = net_kind(rows)
    df = pd.DataFrame({"name": name, "kind": kind, "ts": rows["ts_utc"]}).dropna(subset=["name"])
    df = df[~df["name"].astype(str).str.fullmatch(PLACEHOLDER_NETWORKS)]
    out = []
    for (nm, kd), g in df.groupby(["name", "kind"]):
        out.append({"name": str(nm), "kind": kd, "first_seen_utc": iso(g["ts"].min()),
                    "last_seen_utc": iso(g["ts"].max()), "connects": int(len(g))})
    out.sort(key=lambda r: r["connects"], reverse=True)
    return out


def build(ctx: AnalysisContext) -> dict[str, Any]:
    ah = active_hours(ctx)
    ctx.features["activity"] = {"active_hours": ah}  # detectors read this; completed below
    segs = build_segments(ctx)
    ctx.cache["segments"] = segs
    daily, heat = daily_and_heat(ctx, segs)
    return {
        "heatmap": {"metric": "active_minutes", "values": heat},
        "active_hours": ah,
        "daily": daily,
        "top_apps": top_apps(ctx),
        "networks": networks(ctx),
    }


__all__ = ["build", "norm_path"]
