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
from windanal.srum import UNATTRIBUTED_PREFIX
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
# -NonInteractive (any prefix from -noni) or -WindowStyle Hidden (-w/-wi.../-windowstyle with h/hid/.../hidden)
NONINTERACTIVE_PS = r"(?i)\s-noni\w*|\s-w(?:i\w*)?\s+['\"]?h(?:i|id|idd|idde|idden)?\b"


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
    if not out.empty and "cmdline" in out.columns:
        # PowerShell started non-interactive or with a hidden window is a script running by itself (updaters,
        # scheduled jobs, editor tooling), not someone at the keyboard
        cmd = out["cmdline"].astype("string")
        ps = cmd.str.contains(r"(?i)\b(?:powershell|pwsh)(?:\.exe)?\b", regex=True, na=False)
        out = out[~(ps & cmd.str.contains(NONINTERACTIVE_PS, regex=True, na=False))]
    return out.sort_values("ts_utc")


def off_hours_activity(ctx: AnalysisContext) -> list[Finding]:
    """Use of the PC at hours it is rarely used (``activity.usual_hours.rare``).

    Signs of use (``features.activity.evidence_points``) in rare hours that are at most two hours apart form
    one episode (a night). An episode needs a sign-in, an unlock or keyboard/mouse input, or at least three
    signs (program starts), so a single stray program start is not a finding. Nothing is raised while the
    history is too short to know what is usual (``min_days``)."""
    from windanal.features.activity import build_segments, evidence_points, format_hour_ranges, usual_hours

    segs = ctx.cache.get("segments")
    if segs is None:
        segs = build_segments(ctx)
    uh = (ctx.features.get("activity") or {}).get("usual_hours") or usual_hours(ctx, segs)
    rare = set(uh.get("rare") or [])
    if not uh.get("enough_data") or not rare or len(rare) == 24:
        return []
    pts = evidence_points(ctx, segs)
    pts = pts[pts["local_hour"].isin(rare)] if not pts.empty else pts
    if pts.empty:
        return []
    n_days, days_by_hour = int(uh.get("days_observed") or 0), uh.get("days_by_hour") or [0] * 24
    usual_txt = format_hour_ranges(uh.get("usual") or []) or "at no particular time"
    episodes: list[pd.DataFrame] = []
    start = 0
    gaps = pts["ts_utc"].diff().gt(pd.Timedelta(hours=2)).to_numpy()
    for i in range(1, len(pts) + 1):
        if i == len(pts) or gaps[i]:
            episodes.append(pts.iloc[start:i])
            start = i
    findings: list[Finding] = []
    for ep in episodes:
        kinds = ep["kind"].value_counts().to_dict()
        if not ({"logon", "unlock", "input"} & set(kinds)) and len(ep) < 3:
            continue
        remote = bool(ep["remote"].any())
        sev = "medium" if remote else "low"
        t0, t1 = ep["ts_utc"].min(), ep["ts_utc"].max()
        l0 = t0 + pd.Timedelta(minutes=ctx.local_offset_minutes(t0))
        l1 = t1 + pd.Timedelta(minutes=ctx.local_offset_minutes(t1))
        what = []
        if remote:
            what.append("a remote sign-in (Remote Desktop)")
        elif kinds.get("logon"):
            what.append("a sign-in" if kinds["logon"] == 1 else f"{kinds['logon']} sign-ins")
        if kinds.get("unlock"):
            what.append("unlocking the screen")
        if kinds.get("input"):
            apps = sorted({str(a).replace("/", "\\").rsplit("\\", 1)[-1] for a in ep["app"].dropna()})
            what.append("keyboard/mouse input in " + ", ".join(apps[:3]) + (" and more" if len(apps) > 3 else ""))
        if kinds.get("program") or kinds.get("powershell"):
            k = kinds.get("program", 0) + kinds.get("powershell", 0)
            what.append(f"{k} program start{'s' if k != 1 else ''}")
        hours = sorted(set(ep["local_hour"].astype(int)))
        most = max(days_by_hour[h] for h in hours)
        rows = ctx.events.loc[[int(r) for r in ep["row"] if int(r) >= 0]]
        evidence = evidence_from(rows) if not rows.empty else []
        for app in sorted(set(ep["app"].dropna()))[:3]:
            evidence.append(Evidence("srum", str(app)))
        when = (f"{l0:%a %d %b} from {l0:%H:%M} to {l1:%H:%M}" if l0.date() == l1.date()
                else f"{l0:%a %d %b %H:%M} to {l1:%a %d %b %H:%M}")
        findings.append(Finding(
            rule="off_hours_activity",
            title="Remote sign-in at an unusual time" if remote else "PC used at an unusual time",
            severity=sev, category="auth", entity=f"{l0:%Y-%m-%d %H:%M}–{l1:%H:%M}", attack=["T1078"],
            score=score(sev, off_hours=True, in_detection=t0 >= ctx.baseline_end, indicators=1 + int(remote)),
            why=(f"The PC was used on {when} ({', '.join(what)}). It is rarely used at that time: "
                 f"{', '.join(f'{h:02d}:00' for h in hours)} had use on at most {most} of {n_days} days with use. "
                 f"It is usually used {usual_txt}."),
            t_start=t0, t_end=t1, count=len(ep), evidence=evidence,
        ))
    return findings


# ---------------------------------------------------------------------------------------------
# SRUM egress
# ---------------------------------------------------------------------------------------------
def _app_label(app: str) -> str:
    if app.startswith(UNATTRIBUTED_PREFIX):
        return f"Traffic that Windows recorded without a program name (SRUM id {app[len(UNATTRIBUTED_PREFIX):].rstrip(')')})"
    return app


def _local(ctx: AnalysisContext, t: pd.Timestamp) -> pd.Timestamp:
    return (t + pd.Timedelta(minutes=ctx.local_offset_minutes(t))).tz_localize(None)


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
                    why=(f"{_app_label(app)} first appears in the app network history on {_local(ctx, first):%a %d %b %H:%M} "
                         f"(the history starts {_local(ctx, hourly['hour'].min()):%d %b}) and has sent "
                         f"{_fmt_bytes(sent_in_window)} since."),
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
                why=(f"{_app_label(app)} sent {_fmt_bytes(total)} in "
                     + ("one hour" if len(cl) == 1 else f"{len(cl)} hours")
                     + f" from {_local(ctx, t0):%a %d %b %H:%M}"
                     + (f" (peak {_fmt_bytes(peak[1])} in one hour)" if len(cl) > 1 else "")
                     + f". Its biggest hour on any other day was {_fmt_bytes(peak[3])}; a typical hour is "
                     f"{_fmt_bytes(peak[4])}."),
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
