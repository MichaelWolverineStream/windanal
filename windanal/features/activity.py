"""activity section: usual hours, daily state segments, heatmap, top apps, networks."""

from __future__ import annotations

import bisect
from collections import defaultdict
from typing import Any

import numpy as np
import pandas as pd

from windanal.context import AnalysisContext
from windanal.detect.baseline import user_activity_events
from windanal.detect.common import norm_path
from windanal.detect.rarity import PLACEHOLDER_NETWORKS
from windanal.features._util import iso, process_names, tag_mask, tag_rows
from windanal.features.network_kind import net_kind

INTERACTIVE = {"2", "7", "10", "11"}
TOP_APPS = 25


# ---- usual hours -------------------------------------------------------------------------------
def hour_ranges(hours: list[int]) -> list[tuple[int, int]]:
    """[8, 9, 10, 20, 21, 22, 23, 0] -> [(8, 11), (20, 1)]: contiguous [start, end) runs, wrapping at midnight."""
    hs = sorted(set(int(h) % 24 for h in hours))
    if not hs:
        return []
    if len(hs) == 24:
        return [(0, 24)]
    runs: list[list[int]] = []
    for h in hs:
        if runs and h == runs[-1][1]:
            runs[-1][1] = h + 1
        else:
            runs.append([h, h + 1])
    if len(runs) > 1 and runs[0][0] == 0 and runs[-1][1] == 24:
        runs[0][0] = runs.pop()[0]
    return sorted((a, b % 24) for a, b in runs)


def format_hour_ranges(hours: list[int]) -> str:
    """[8..21] -> '08:00–22:00'; several runs are joined with ' and '."""
    return " and ".join(f"{a:02d}:00–{b:02d}:00" if (a, b) != (0, 24) else "all day" for a, b in hour_ranges(hours))


def evidence_points(ctx: AnalysisContext, segs) -> pd.DataFrame:
    """Signs of a person at the machine that fall inside 'active' time: user-activity events and SRUM hours
    with human keyboard/mouse input (placed in the middle of their hour). Columns: ts_utc, local_date,
    local_hour, kind (logon | unlock | program | powershell | input), remote, row (events index or -1), app."""
    if "evidence_points" in ctx.cache:
        return ctx.cache["evidence_points"]
    rows: list[tuple] = []
    ua = user_activity_events(ctx)
    if not ua.empty:
        tags = ua["tags"]
        lt = ua["logon_type"].astype("string") if "logon_type" in ua.columns else pd.Series(pd.NA, index=ua.index)
        for idx, t, tg, ltype in zip(ua.index, ua["ts_utc"], tags, lt, strict=True):
            tg = set(tg) if tg is not None else set()
            if "session_unlock" in tg or "session_reconnect" in tg:
                kind = "unlock"
            elif "session_logon" in tg or "logon_success" in tg:
                kind = "logon"
            elif "ps_engine_start" in tg:
                kind = "powershell"
            else:
                kind = "program"
            rows.append((t, kind, str(ltype) == "10", int(idx), None))
    for t, app in _srum_input_hours(ctx):
        rows.append((t - pd.Timedelta(minutes=30), "input", False, -1, app))
    df = pd.DataFrame(rows, columns=["ts_utc", "kind", "remote", "row", "app"])
    if not df.empty:
        df = df.sort_values("ts_utc", kind="stable").reset_index(drop=True)
        act = [(a, b) for a, b, st in segs if st == "active"]
        starts = [a for a, _ in act]
        keep = []
        for t in df["ts_utc"]:
            i = bisect.bisect_right(starts, t) - 1
            keep.append(i >= 0 and act[i][0] <= t < act[i][1])
        df = df[np.asarray(keep, dtype=bool)].reset_index(drop=True)
    if df.empty:
        df = pd.DataFrame(columns=["ts_utc", "kind", "remote", "row", "app", "local_date", "local_hour"])
    else:
        local = [t + pd.Timedelta(minutes=ctx.local_offset_minutes(t)) for t in df["ts_utc"]]
        df["local_date"] = [lt.strftime("%Y-%m-%d") for lt in local]
        df["local_hour"] = [lt.hour for lt in local]
    ctx.cache["evidence_points"] = df
    return df


def usual_hours(ctx: AnalysisContext, segs) -> dict[str, Any]:
    """Per local hour: on what share of the days with any use was the PC in use (>= ``min_active_minutes``
    of active time, as in the daily bars) in that hour.

    Counted per day (an hour either had use on a day or not), never by event volume, so one busy afternoon
    cannot redefine the routine. ``usual`` = the fewest hours that hold ``usual_coverage`` of all used
    day-hours (ties included); ``rare`` = hours used on fewer than ``rare_share`` of the days that are not
    next to a usual hour (a dip at dinner time is not unusual); the rest are ``occasional``. Fixed mode marks
    its band usual and the rest rare."""
    cfg = ctx.settings["active_hours"]
    cov, r_share = float(cfg.get("usual_coverage", 0.9)), float(cfg.get("rare_share", 0.1))
    min_days, min_min = int(cfg.get("min_days", 7)), float(cfg.get("min_active_minutes", 5))
    thresholds = {"usual_coverage": cov, "rare_share": r_share, "min_days": min_days}
    minutes: dict[tuple[str, int], float] = defaultdict(float)
    for a, b, st in segs:
        if st != "active":
            continue
        for ps, pe, local in _split(ctx, a, b, "hour"):
            minutes[(local.strftime("%Y-%m-%d"), local.hour)] += (pe - ps).total_seconds() / 60.0
    cells = {k for k, v in minutes.items() if v >= min_min}
    observed = len({d for d, _ in cells})
    days_by_hour = [0] * 24
    for _, h in cells:
        days_by_hour[h] += 1
    share = [round(c / observed, 3) if observed else 0.0 for c in days_by_hour]
    out = {"share_by_hour": share, "days_by_hour": days_by_hour, "days_observed": observed, "thresholds": thresholds}
    if cfg.get("mode") == "fixed":
        fx = cfg.get("fixed", {})
        s, e = int(fx.get("start", 8)), int(fx.get("end", 18))
        usual = [h for h in range(24) if (s <= h < e if s <= e else (h >= s or h < e))]
        return {"source": "fixed", **out, "usual": usual, "occasional": [],
                "rare": [h for h in range(24) if h not in usual], "enough_data": True}
    usual: list[int] = []
    total, acc, last = sum(share), 0.0, None
    for h in sorted(range(24), key=lambda x: (-share[x], x)):
        if share[h] <= 0 or (acc >= cov * total and share[h] != last):
            break
        usual.append(h)
        acc, last = acc + share[h], share[h]
    near = {(h + d) % 24 for h in usual for d in (-1, 0, 1)}
    rare = [h for h in range(24) if share[h] < r_share and h not in near]
    return {"source": "learned", **out, "usual": sorted(usual),
            "occasional": [h for h in range(24) if h not in usual and h not in rare], "rare": rare,
            "enough_data": observed >= min_days, "thresholds": thresholds}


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


def _machine_input(tl: pd.DataFrame, inp: pd.Series, min_hours: int, max_spread: float) -> pd.Series:
    """Rows whose input looks generated by a program: one app reporting near-identical input in
    ``min_hours``+ consecutive hourly records (e.g. Discord logging ~370 s every hour all night with no focus)."""
    out = pd.Series(False, index=tl.index)
    if min_hours < 2 or tl.empty:
        return out
    rows = pd.DataFrame({"app": tl["app"], "ts": tl["ts_utc"], "inp": inp})[inp > 0]
    for _, g in rows.sort_values("ts").groupby("app", sort=False):
        if len(g) < min_hours:
            continue
        gap = g["ts"].diff().dt.total_seconds().div(60).fillna(0).to_numpy()
        vals = g["inp"].to_numpy()
        start = 0
        for i in range(1, len(g) + 1):
            if i < len(g) and 50 <= gap[i] <= 70:
                continue
            run = vals[start:i]
            if len(run) >= min_hours:
                # sliding windows: flag every window of min_hours with a small spread
                for j in range(len(run) - min_hours + 1):
                    w = run[j:j + min_hours]
                    med = float(np.median(w))
                    if med > 0 and (w.max() - w.min()) / med <= max_spread:
                        out.loc[g.index[start + j:start + j + min_hours]] = True
            start = i
    return out


def _srum_input_hours(ctx: AnalysisContext) -> list[tuple[pd.Timestamp, str]]:
    """(end of hour, app) of SRUM App Timeline records with human keyboard/mouse input.

    Records are hourly and written at the end of the hour. A few seconds of input spread over a night is not
    someone at the keyboard (controller/mouse noise), and input that a program generates (near-identical
    every hour) is not a person either. In-focus time alone is not evidence: a window keeps the focus all
    night on a machine that stays on and unlocked."""
    if "srum_input_hours" in ctx.cache:
        return ctx.cache["srum_input_hours"]
    out: list[tuple[pd.Timestamp, str]] = []
    srum = ctx.srum
    tl = srum.app_timeline if srum is not None else None
    if tl is not None and not tl.empty and "user_input_ms" in tl.columns:
        cfg = ctx.settings["active_hours"]
        min_ms = 1000.0 * float(cfg.get("min_input_seconds", 10))
        inp = pd.to_numeric(tl["user_input_ms"], errors="coerce").fillna(0)
        mi = cfg.get("machine_input") or {}
        machine = _machine_input(tl, inp, int(mi.get("min_hours", 3)), float(mi.get("max_spread", 0.05)))
        touched = tl[(inp >= max(min_ms, 1.0)) & ~machine]
        out = list(zip(touched["ts_utc"], touched["app"].astype(str), strict=True))
    ctx.cache["srum_input_hours"] = out
    return out


def _evidence_intervals(ctx: AnalysisContext, idle: pd.Timedelta) -> list[tuple[pd.Timestamp, pd.Timestamp]]:
    """Intervals in which someone was demonstrably using the machine, sorted and merged.

    A user-activity event at t counts for [t, t + idle]; a SRUM hour with human input counts for that hour
    (see ``_srum_input_hours``)."""
    iv: list[tuple[pd.Timestamp, pd.Timestamp]] = []
    ua = user_activity_events(ctx)
    if not ua.empty:
        iv += [(t, t + idle) for t in ua["ts_utc"]]
    hour = pd.Timedelta(hours=1)
    iv += [(t - hour, t) for t in sorted({t for t, _ in _srum_input_hours(ctx)})]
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
    segs = build_segments(ctx)
    ctx.cache["segments"] = segs
    uh = usual_hours(ctx, segs)
    ctx.features["activity"] = {"usual_hours": uh}  # detectors read this; completed below
    daily, heat = daily_and_heat(ctx, segs)
    return {
        "heatmap": {"metric": "active_minutes", "values": heat},
        "usual_hours": uh,
        "daily": daily,
        "top_apps": top_apps(ctx),
        "networks": networks(ctx),
    }


__all__ = ["build", "evidence_points", "format_hour_ranges", "hour_ranges", "norm_path", "usual_hours"]
