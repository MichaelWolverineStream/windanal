"""Statistical detectors: hourly volume spikes, off-hours activity, SRUM egress spikes.

Spikes and off-hours use *leave-one-day-out* baselines: each day is compared with the other days
of the window, so anomalies anywhere in the window are found (not only in the detection days).
"""

from __future__ import annotations

import numpy as np
import pandas as pd

from windanal.context import AnalysisContext, Evidence, Finding
from windanal.detect.common import active, evidence_from, program_key, with_tag
from windanal.detect.scoring import score
from windanal.stats import robust_z

SECURITY_CATEGORIES = frozenset({"auth", "persistence", "service", "security_product", "scripting",
                                 "firewall", "integrity"})
USER_ACTIVITY_TAGS = ("session_logon", "session_unlock", "session_reconnect", "ps_engine_start")
INTERACTIVE_LOGON_TYPES = frozenset({"2", "7", "10", "11"})
# Process starts that happen without anyone at the keyboard: launched by the task scheduler, services
# or WMI, or Windows background hosts. They run as the user but are not evidence of the user.
BACKGROUND_PARENTS = frozenset({"svchost.exe", "services.exe", "taskhostw.exe", "taskeng.exe", "wmiprvse.exe",
                                "wininit.exe", "smss.exe", "msiexec.exe", "trustedinstaller.exe", "tiworker.exe",
                                "mousocoreworker.exe", "usoclient.exe", "compattelrunner.exe"})
BACKGROUND_IMAGES = frozenset({"backgroundtaskhost.exe", "runtimebroker.exe", "conhost.exe", "dllhost.exe",
                               "taskhostw.exe", "searchprotocolhost.exe", "searchfilterhost.exe", "wmiprvse.exe",
                               "compattelrunner.exe", "mousocoreworker.exe", "smartscreen.exe", "sihost.exe",
                               "ctfmon.exe", "audiodg.exe", "werfault.exe", "wermgr.exe", "consent.exe"})
SERVICE_ACCOUNTS = frozenset({"SYSTEM", "LOCAL SERVICE", "NETWORK SERVICE", "ANONYMOUS LOGON", "-",
                              "LOKALER DIENST", "NETZWERKDIENST", "SYSTEMET", "LOKAL TJÄNST", "NÄTVERKSTJÄNST"})


# ---------------------------------------------------------------------------------------------
# hourly spikes
# ---------------------------------------------------------------------------------------------
def hourly_spikes(ctx: AnalysisContext) -> list[Finding]:
    """Hours whose event count is far above the same local hour on other days.

    Counted per (channel, category), because retention is per channel: a day on which a channel
    logged nothing at all is missing data, not a quiet day, so it is left out of that channel's
    history (a log that starts mid-window must not make its first busy hour look like a burst).
    A spike needs count >= min_count, count >= min_ratio x typical and robust z >= z. Spikes that
    overlap in time (one install touches several channels and categories) merge into one finding.
    """
    cfg = ctx.settings["detections"]["hourly_spike"]
    z_thr, min_count = float(cfg["z"]), int(cfg["min_count"])
    min_ratio = float(cfg.get("min_ratio", 5.0))
    max_findings = int(cfg.get("max_findings", 10))
    ev = active(ctx)
    if ev.empty:
        return []
    hours = pd.date_range(ctx.window_start.floor("h"), ctx.window_end.floor("h"), freq="h")
    offs = np.array([ctx.local_offset_minutes(h) for h in hours])
    local = hours + pd.to_timedelta(offs, unit="m")
    lhour, ldate = np.asarray(local.hour), np.asarray(local.date)
    pos = pd.Series(np.arange(len(hours)), index=hours)

    # days on which each channel logged anything (all events, allowlisted ones included)
    allv = ctx.events
    a_idx = pos.reindex(allv["ts_utc"].dt.floor("h")).to_numpy()
    ok = ~np.isnan(a_idx)
    logging_days: dict[str, set] = {}
    for ch, i in zip(allv["channel"].to_numpy()[ok], a_idx[ok].astype(int), strict=True):
        logging_days.setdefault(ch, set()).add(ldate[i])

    ev = ev.assign(_h=pos.reindex(ev["ts_utc"].dt.floor("h")).to_numpy())
    ev = ev[ev["_h"].notna()]
    counts = ev.groupby(["channel", "category", "_h"]).size()
    spikes: list[tuple[int, str, str, int, float, float]] = []  # (hour idx, channel, category, n, typical, z)
    for (ch, cat), sub in counts.groupby(level=[0, 1]):
        series = np.zeros(len(hours))
        series[sub.index.get_level_values(2).astype(int)] = sub.to_numpy()
        days = logging_days.get(ch, set())
        logging = np.array([d in days for d in ldate])
        for i in np.flatnonzero(series >= min_count):
            others = logging & (ldate != ldate[i])
            same = others & (lhour == lhour[i])
            hist = series[same] if same.sum() >= 5 else series[others]
            if len(hist) < 3:
                continue  # too little history to call anything unusual
            typical = float(np.median(hist))
            if series[i] < min_ratio * max(typical, 1.0):
                continue
            z = robust_z(float(series[i]), hist, min_sigma=max(2.0, 0.1 * typical))
            if z >= z_thr:
                spikes.append((int(i), str(ch), str(cat), int(series[i]), typical, z))
    if not spikes:
        return []

    findings: list[Finding] = []
    for cluster in _clusters(spikes):
        h0, h1 = min(c[0] for c in cluster), max(c[0] for c in cluster)
        t0, t1 = hours[h0], hours[h1] + pd.Timedelta(hours=1)
        pairs = {(c[1], c[2]) for c in cluster}
        rows = ev[(ev["_h"] >= h0) & (ev["_h"] <= h1)]
        rows = rows[[(c, k) in pairs for c, k in zip(rows["channel"], rows["category"], strict=True)]]
        by_cat: dict[str, int] = {}
        for c in cluster:
            by_cat[c[2]] = by_cat.get(c[2], 0) + c[3]
        cats = sorted(by_cat, key=lambda k: -by_cat[k])
        sec = [k for k in cats if k in SECURITY_CATEGORIES]
        warn_share = float(rows["level"].isin([1, 2, 3]).mean()) if len(rows) else 0.0
        sec_share = sum(by_cat[k] for k in sec) / max(1, sum(by_cat.values()))
        # low when the burst is mostly security-relevant or mostly warnings/errors; installs and updates
        # (a few logons inside thousands of servicing events) stay info
        sev = "low" if sec_share >= 0.5 or warn_share >= 0.5 else "info"
        top = rows.groupby(["provider", "event_id"]).size().sort_values(ascending=False)
        dom = top.index[0] if len(top) else (None, None)
        dom_rows = rows[(rows["provider"] == dom[0]) & (rows["event_id"] == dom[1])] if len(top) else rows
        zmax = max(c[5] for c in cluster)
        total = int(sum(by_cat.values()))
        parts = []
        for ch, cat in sorted(pairs, key=lambda pc: -sum(c[3] for c in cluster if (c[1], c[2]) == pc))[:4]:
            mine = [c for c in cluster if (c[1], c[2]) == (ch, cat)]
            parts.append(f"{sum(c[3] for c in mine)} {cat} in {ch} (typical {np.mean([c[4] for c in mine]):.0f}/h, "
                         f"z={max(c[5] for c in mine):.0f})")
        hrs = h1 - h0 + 1
        findings.append(Finding(
            rule="hourly_spike", title=f"Unusual burst of {', '.join(cats[:3])} events",
            severity=sev, category=(sec if sec_share >= 0.5 else cats)[0], entity=f"{dom[0]} {dom[1]}" if dom[0] else cats[0],
            score=score(sev, extra=min(15.0, zmax / 4), in_detection=t0 >= ctx.baseline_end),
            why=(f"{total} events in {hrs} h above the usual level for that hour of day: " + "; ".join(parts)
                 + (f"; +{len(pairs) - 4} more" if len(pairs) > 4 else "")
                 + (f". Dominant source {dom[0]} event {dom[1]} ({int(top.iloc[0])})." if len(top) else ".")
                 + ("" if sev == "low" else " Mostly informational events: typically installs or updates.")),
            t_start=t0, t_end=t1, count=total, evidence=evidence_from(dom_rows),
        ))
    findings.sort(key=lambda f: (-f.score, f.t_start))
    return roll_up(findings, max_findings, "hourly_spike", "other", "further bursts of events",
                   "Lower-scoring bursts, not listed individually")


def _clusters(spikes: list[tuple]) -> list[list[tuple]]:
    """Group spike hours (any channel/category) that are at most one hour apart."""
    out: list[list[tuple]] = []
    for sp in sorted(spikes, key=lambda x: x[0]):
        if out and sp[0] - max(c[0] for c in out[-1]) <= 1:
            out[-1].append(sp)
        else:
            out.append([sp])
    return out


# ---------------------------------------------------------------------------------------------
# off-hours activity
# ---------------------------------------------------------------------------------------------
def user_activity_events(ctx: AnalysisContext) -> pd.DataFrame:
    """Events that indicate a human using the machine (used for active hours + off-hours)."""
    ev = active(ctx)
    if ev.empty:
        return ev
    tagged = with_tag(ev, *USER_ACTIVITY_TAGS)
    logons = with_tag(ev, "logon_success")
    if not logons.empty and "logon_type" in logons.columns:
        logons = logons[logons["logon_type"].astype("string").isin(INTERACTIVE_LOGON_TYPES)]
    procs = with_tag(ev, "process_start")
    if not procs.empty:
        # Security-log events carry the actor in EventData (SubjectUserName -> `user`), not in the System
        # header SID, so use the entity and drop machine/service accounts.
        user = procs["user"].astype("string") if "user" in procs.columns else pd.Series(pd.NA, index=procs.index, dtype="string")
        sid = procs["user_sid"].astype("string") if "user_sid" in procs.columns else user
        human_sid = sid.str.startswith("S-1-5-21-", na=False) | sid.str.startswith("S-1-12-1-", na=False)
        human_user = user.notna() & ~user.str.upper().isin(SERVICE_ACCOUNTS) & ~user.str.endswith("$", na=False) \
            & ~user.str.match(r"(?i)^(dwm|umfd)-\d+$", na=False)
        procs = procs[human_sid | human_user]
        lower = (lambda c: procs[c].astype("string").str.lower()) if not procs.empty else None
        if lower is not None:
            bg = pd.Series(False, index=procs.index)
            if "parent_name" in procs.columns:
                bg |= lower("parent_name").isin(BACKGROUND_PARENTS).fillna(False)
            if "image_name" in procs.columns:
                bg |= lower("image_name").isin(BACKGROUND_IMAGES).fillna(False)
            procs = procs[~bg]
    out = pd.concat([tagged, logons, procs]).drop_duplicates(subset=["channel", "record_id"])
    return out.sort_values("ts_utc")


def learned_active_hours(ctx: AnalysisContext) -> tuple[int, int]:
    ah = (ctx.features.get("activity") or {}).get("active_hours")
    if ah:
        return int(ah["start"]), int(ah["end"])
    cfg = ctx.settings["active_hours"]
    if cfg.get("mode") == "fixed":
        return int(cfg["fixed"]["start"]), int(cfg["fixed"]["end"])
    ua = user_activity_events(ctx)
    return smallest_hour_band(ua["local_hour"].astype(int).tolist() if not ua.empty else [], float(cfg["coverage"]))


def smallest_hour_band(hours: list[int], coverage: float) -> tuple[int, int]:
    """Smallest contiguous [start, end) band of local hours (no wrap past midnight) holding ``coverage``."""
    if not hours:
        return 8, 18
    hist = np.bincount(np.asarray(hours, dtype=int), minlength=24).astype(float)
    total = hist.sum()
    best = (0, 24)
    for start in range(24):
        acc = 0.0
        for end in range(start + 1, 25):
            acc += hist[end - 1]
            if acc / total >= coverage:
                if end - start < best[1] - best[0]:
                    best = (start, end)
                break
    return best


def off_hours_activity(ctx: AnalysisContext) -> list[Finding]:
    ua = user_activity_events(ctx)
    if ua.empty:
        return []
    start, end = learned_active_hours(ctx)
    if end - start >= 24:
        return []
    lh = ua["local_hour"].astype(int)
    off = ua[(lh < start) | (lh >= end)]
    if off.empty:
        return []
    days_total = max(1, ua["local_date"].nunique())
    # how many distinct days had activity in each local hour (to tell habits from one-offs)
    hour_days = ua.groupby(ua["local_hour"].astype(int))["local_date"].nunique()
    findings: list[Finding] = []
    for day, rows in off.groupby("local_date"):
        hrs = sorted(set(rows["local_hour"].astype(int)))
        # one-off = this hour is active on at most 20% of other days
        rare_hours = [h for h in hrs if (hour_days.get(h, 0) - 1) <= max(1, 0.2 * (days_total - 1))]
        if not rare_hours:
            continue
        sel = rows[rows["local_hour"].astype(int).isin(rare_hours)]
        t0, t1 = sel["ts_utc"].min(), sel["ts_utc"].max()
        remote = ("logon_type" in sel.columns) and sel["logon_type"].astype("string").eq("10").any()
        sev = "medium" if remote else "low"
        findings.append(Finding(
            rule="off_hours_activity", title="User activity outside normal hours",
            severity=sev, category="auth", entity=str(day),
            attack=["T1078"],
            score=score(sev, off_hours=True, in_detection=t0 >= ctx.baseline_end, indicators=1 + int(remote)),
            why=(f"{len(sel)} user-activity events on {day} at local hour(s) {', '.join(f'{h:02d}' for h in rare_hours)}; "
                 f"learned active hours are {start:02d}:00–{end:02d}:00 and these hours are active on "
                 f"≤{max(1, int(0.2 * (days_total - 1)))} of {days_total} days."),
            t_start=t0, t_end=t1, count=len(sel), evidence=evidence_from(sel),
        ))
    return findings


# ---------------------------------------------------------------------------------------------
# SRUM egress
# ---------------------------------------------------------------------------------------------
def egress_spikes(ctx: AnalysisContext) -> list[Finding]:
    """New apps that send data, and hours in which an app sent more than on any other day.

    History is the whole SRUM retention (typically 30-60 days), not just the collection window.
    Apps are identified by ``program_key`` so auto-updates (new version folders) are not "new"."""
    if ctx.srum is None or ctx.srum.network_usage is None or ctx.srum.network_usage.empty:
        return []
    cfg = ctx.settings["detections"]["egress_spike"]
    z_thr, min_bytes = float(cfg["z"]), float(cfg["min_bytes"])
    peak_ratio, min_days = float(cfg.get("peak_ratio", 1.0)), int(cfg.get("min_days", 5))
    max_findings = int(cfg.get("max_findings", 10))
    full = ctx.srum.network_usage
    hourly = (full.assign(hour=full["ts_utc"].dt.floor("h"),
                          key=full["app"].map(lambda a: program_key(a) or a))
              .groupby(["key", "hour"]).agg(bytes_sent=("bytes_sent", "sum"), app=("app", "last")).reset_index())
    in_window = (hourly["hour"] >= ctx.window_start.floor("h")) & (hourly["hour"] <= ctx.window_end)
    if not in_window.any():
        return []
    new_apps: list[Finding] = []
    spikes: list[Finding] = []
    for key, grp in hourly.groupby("key"):
        app = str(grp["app"].iloc[-1])
        if ctx.allowlist is not None and (ctx.allowlist.known_good_program(app) or ctx.allowlist.known_good_program(key)):
            continue
        win = grp[in_window.loc[grp.index]]
        if win.empty:
            continue
        first = grp["hour"].min()
        sent_in_window = float(win["bytes_sent"].sum())
        if first >= ctx.baseline_end:
            if sent_in_window >= min_bytes:
                new_apps.append(Finding(
                    rule="new_app_egress", title="New application sending significant data",
                    severity="medium", category="network", entity=app, attack=["T1041"],
                    score=score("medium", in_detection=True, extra=min(15.0, sent_in_window / min_bytes)),
                    why=(f"{app} first appears in SRUM at {first:%Y-%m-%d %H:%M} UTC (detection window; SRUM history "
                         f"starts {hourly['hour'].min():%Y-%m-%d}) and sent {_fmt_bytes(sent_in_window)} since."),
                    t_start=first, t_end=grp["hour"].max() + pd.Timedelta(hours=1), count=len(win),
                    evidence=[Evidence("srum", app)],
                ))
            continue
        days = grp["hour"].dt.date
        hits = []
        for idx, row in win[win["bytes_sent"] >= min_bytes].iterrows():
            others = grp.loc[days != days.loc[idx], "bytes_sent"].astype(float).values
            if days[days != days.loc[idx]].nunique() < min_days:
                continue
            prior_peak = float(others.max())
            floor = max(5_000_000.0, float(np.median(others)) * 0.5)
            z = robust_z(float(row["bytes_sent"]), others, min_sigma=floor)
            if z >= z_thr and float(row["bytes_sent"]) > peak_ratio * prior_peak:
                hits.append((row["hour"], float(row["bytes_sent"]), z, prior_peak, float(np.median(others))))
        for cl in _hour_clusters(hits):
            t0, t1 = cl[0][0], cl[-1][0] + pd.Timedelta(hours=1)
            peak = max(cl, key=lambda h: h[1])
            total = sum(h[1] for h in cl)
            sev = "medium" if t1 > ctx.baseline_end else "low"
            spikes.append(Finding(
                rule="egress_spike", title="Unusual outbound data volume for an application",
                severity=sev, category="network", entity=app, attack=["T1048"],
                score=score(sev, in_detection=t1 > ctx.baseline_end, extra=min(15.0, peak[2] / 2)),
                why=(f"{app} sent {_fmt_bytes(total)} in {len(cl)} h from {t0:%Y-%m-%d %H:%M} UTC (peak "
                     f"{_fmt_bytes(peak[1])} in one hour). That exceeds its largest hour on any other day in the SRUM "
                     f"history ({_fmt_bytes(peak[3])}); its typical active hour is {_fmt_bytes(peak[4])} "
                     f"(robust z={peak[2]:.0f})."),
                t_start=t0, t_end=t1, count=len(cl), evidence=[Evidence("srum", app)],
            ))
    spikes.sort(key=lambda f: (-f.score, f.t_start))
    return new_apps + roll_up(spikes, max_findings, "egress_spike", "network", "further egress spikes",
                              "Lower-scoring egress spikes, not listed individually")


def _hour_clusters(hits: list[tuple]) -> list[list[tuple]]:
    """Group (hour, ...) tuples whose hours are at most one hour apart."""
    out: list[list[tuple]] = []
    for h in sorted(hits, key=lambda x: x[0]):
        if out and h[0] - out[-1][-1][0] <= pd.Timedelta(hours=1):
            out[-1].append(h)
        else:
            out.append([h])
    return out


def roll_up(findings: list[Finding], max_n: int, rule: str, category: str, noun: str, lead: str) -> list[Finding]:
    """Keep the ``max_n`` highest-scoring findings (already sorted); fold the rest into one info finding."""
    if len(findings) <= max_n:
        return findings
    rest = findings[max_n:]
    return findings[:max_n] + [Finding(
        rule=rule, title=f"{len(rest)} {noun}", severity="info", category=category, entity="(multiple)",
        score=score("info"),
        why=(f"{lead} (see the timeline): "
             + ", ".join(f"{f.t_start:%m-%d %H:%M} {f.entity}" for f in sorted(rest, key=lambda f: f.t_start)[:12])
             + (" …" if len(rest) > 12 else "")),
        t_start=min(f.t_start for f in rest), t_end=max(f.t_end for f in rest), count=sum(f.count for f in rest),
    )]


def _fmt_bytes(n: float) -> str:
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if abs(n) < 1024 or unit == "TB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} TB"
