"""dashboard_data.summary: the plain-language front page (docs/data-schema.md §5).

What a PC owner reads first: how the PC is normally used, the few things that stood out (grouped, in plain
words, with why they might be fine and what to check), what windanal itself did, and what the report cannot
see. Everything else stays in the detailed views. Pure function of the analysis results; the static
summary.html and the dashboard's Summary view both render it.
"""

from __future__ import annotations

import re
from collections import Counter
from typing import Any

import pandas as pd

from windanal.context import AnalysisContext, Finding
from windanal.detect.rule_docs import load_rule_docs
from windanal.features.activity import format_hour_ranges
from windanal.srum import UNATTRIBUTED_PREFIX

LEVELS = {"high": "check", "medium": "look", "low": "routine", "info": "info"}
LEVEL_WORDS = {"check": "Check this", "look": "Worth a look", "routine": "Likely routine", "info": "For reference"}
LEVEL_RANK = {"check": 0, "look": 1, "routine": 2, "info": 3}
# bursts of log volume and PowerShell's own keyword warnings say little on their own: Details only
DETAILS_ONLY = frozenset({"hourly_spike", "powershell_autoflagged"})
RECURRING_DAYS = 5  # seen on this many days, starting in the baseline: a habit of this PC, not news
MAX_ITEMS = 10  # check + worth a look
MAX_ROUTINE = 6
PROCESS_RULES = frozenset({"suspicious_powershell", "lolbin", "office_spawns_shell", "exec_from_user_writable",
                           "first_seen_program", "first_seen_parent_child", "av_detection"})
# rules whose finding titles are already plain and specific (the item's time says when)
OWN_TITLES = frozenset({"brute_force", "off_hours_activity"})
SHELL_APPS = re.compile(r"(?i)^(explorer|applicationframehost|conhost|searchhost|shellexperiencehost|"
                        r"startmenuexperiencehost|textinputhost|lockapp|systemsettings|dwm|sihost|"
                        r"windowsterminal|openconsole)(\.exe)?$")
APP_NAMES = {"msedge": "Microsoft Edge", "chrome": "Google Chrome", "firefox": "Firefox", "discord": "Discord",
             "code": "VS Code", "ssms": "SQL Server Management Studio", "obs64": "OBS Studio", "spotify": "Spotify",
             "teams": "Microsoft Teams", "ms-teams": "Microsoft Teams", "outlook": "Outlook", "winword": "Word",
             "excel": "Excel", "powerpnt": "PowerPoint", "steam": "Steam", "slack": "Slack", "zoom": "Zoom",
             "vlc": "VLC", "notepad": "Notepad", "notepad++": "Notepad++", "emeditor": "EmEditor"}


# ---- helpers -------------------------------------------------------------------------------------------------
def _local(ctx: AnalysisContext, t: Any) -> pd.Timestamp | None:
    if t is None or (isinstance(t, float) and pd.isna(t)):
        return None
    ts = pd.Timestamp(t)
    if pd.isna(ts):
        return None
    ts = ts.tz_localize("UTC") if ts.tzinfo is None else ts.tz_convert("UTC")
    return (ts + pd.Timedelta(minutes=ctx.local_offset_minutes(ts))).tz_localize(None)


def _when(ctx: AnalysisContext, t0: Any, t1: Any = None) -> str:
    a, b = _local(ctx, t0), _local(ctx, t1)
    if a is None:
        return ""
    if b is None or b <= a + pd.Timedelta(minutes=1):
        return f"{a:%a %d %b, %H:%M}"
    if a.date() == b.date():
        return f"{a:%a %d %b, %H:%M}–{b:%H:%M}"
    return f"{a:%d %b} – {b:%d %b}"


def _fmt_bytes(n: float) -> str:
    v, units = float(n), ["B", "KB", "MB", "GB", "TB"]
    i = 0
    while v >= 1024 and i < len(units) - 1:
        v /= 1024
        i += 1
    return f"{v:.0f} {units[i]}" if i == 0 or v >= 100 else f"{v:.1f} {units[i]}"


def short_entity(entity: Any) -> str:
    """Readable short name: the program of a command line plus its arguments, the last part of a path or task
    name; SRUM placeholders in words; whitespace collapsed."""
    s = re.sub(r"\s+", " ", str(entity or "")).strip()
    if s.startswith(UNATTRIBUTED_PREFIX):
        return "traffic without a program name"
    m = re.match(r'(?i)^"([a-z]:\\[^"]+)"\s*(.*)$', s)  # "C:\...\pwsh.exe" -NoProfile ...
    m = m or re.match(r"(?i)^([a-z]:\\.*?\.(?:exe|com|bat|cmd|ps1|dll|sys|msi|scr))(?:\s+(.*))?$", s)
    if m:
        s = (m.group(1).rsplit("\\", 1)[-1] + " " + (m.group(2) or "")).strip()
    elif re.match(r"(?i)^[a-z]:\\", s) or (s.startswith("\\") and not s.startswith("\\\\")):
        s = s.rstrip("\\").rsplit("\\", 1)[-1] or s
    return s if len(s) <= 60 else s[:57] + "…"


def app_name(app: str) -> str:
    base = str(app).replace("/", "\\").rsplit("\\", 1)[-1]
    m = re.search(r"\(([^)]+\.exe)\)$", base)  # packaged: "pkg (exe)"
    exe = (m.group(1) if m else base).lower()
    stem = exe[:-4] if exe.endswith(".exe") else exe
    return APP_NAMES.get(stem, stem)


def _recurring(f: Finding) -> tuple[int, str | None]:
    """(days the finding occurred on, first local day) from its per-day occurrence counts."""
    occ = f.occurrences or {}
    days = sorted(d for d, n in occ.items() if n)
    return len(days), (days[0] if days else None)


LAUNCH_HOPS = frozenset({"cmd.exe", "conhost.exe", "pwsh.exe", "powershell.exe", "bash.exe", "sh.exe", "wsl.exe"})


def _started_by(trees: dict[str, Any], fids: list[str]) -> str | None:
    """Most common launcher of the processes a group of findings points at: the first ancestor that is not a
    shell (cmd, PowerShell, bash), so 'claude.exe' rather than the cmd.exe it went through."""
    names: Counter[str] = Counter()
    base = lambda n: str(n.get("image") or "").replace("/", "\\").rsplit("\\", 1)[-1].lower()  # noqa: E731
    for fid in fids:
        tree = trees.get(fid) or {}
        nodes = {n["id"]: n for n in tree.get("nodes") or []}
        for n in nodes.values():
            if not n.get("focus") or n.get("parent") not in nodes:
                continue
            cur, first = nodes[n["parent"]], None
            for _ in range(6):
                first = first or base(cur)
                if base(cur) not in LAUNCH_HOPS or cur.get("parent") not in nodes:
                    break
                cur = nodes[cur["parent"]]
            name = base(cur) if base(cur) not in LAUNCH_HOPS else first
            if name:
                names[name] += 1
    return names.most_common(1)[0][0] if names else None


SENT_RE = re.compile(r"sent ([\d.]+ [KMGT]?B)")


def _group_what(rule: str, fs: list[Finding]) -> str:
    if rule == "suspicious_powershell":
        total = sum(int(f.count or 1) for f in fs)
        return f"{len(fs)} different commands, run {total} times in all."
    if rule in ("egress_spike", "new_app_egress"):
        parts = []
        for f in fs:
            m = SENT_RE.search(f.why or "")
            parts.append(short_entity(f.entity) + (f" sent {m.group(1)}" if m else ""))
        same = len({f.t_start for f in fs}) == 1
        return "; ".join(parts) + (". All in the same hour, so probably one and the same upload." if same else ".")
    names = list(dict.fromkeys(short_entity(x.entity) for x in fs))
    return ", ".join(names[:4]) + (f" and {len(names) - 4} more" if len(names) > 4 else "") + "."


def _what(f: Finding) -> str:
    if f.rule == "suspicious_powershell" and f.entity:
        return f"{f.why} Command: {short_entity(f.entity)}"
    return f.why


# ---- sections ------------------------------------------------------------------------------------------------
def _usual_use(ctx: AnalysisContext, activity: dict[str, Any]) -> dict[str, Any]:
    uh = activity.get("usual_hours") or {}
    daily = activity.get("daily") or []
    used = [d for d in daily if (d.get("active_minutes") or 0) > 0]
    days_total = int(round((ctx.window_end - ctx.window_start) / pd.Timedelta(days=1))) or len(daily)
    usual_text = format_hour_ranges(uh.get("usual") or [])
    avg_min = round(sum(d["active_minutes"] for d in used) / len(used)) if used else 0
    apps = []
    for a in activity.get("top_apps") or []:
        name = app_name(a["app"])
        if SHELL_APPS.match(name) or SHELL_APPS.match(str(a["app"]).rsplit("\\", 1)[-1]) or name in [x["name"] for x in apps]:
            continue
        hours = round((a.get("foreground_seconds") or 0) / 3600.0, 1) if a.get("foreground_seconds") else None
        apps.append({"name": name, "app": a["app"], "hours": hours, "launches": a.get("launches")})
        if len(apps) == 5:
            break
    nets = [{"name": n["name"], "kind": n["kind"], "connects": n["connects"]} for n in activity.get("networks") or []]
    sent = recv = None
    srum = ctx.srum
    nu = srum.network_usage if srum is not None else None
    if nu is not None and not nu.empty:
        w = nu[(nu["ts_utc"] >= ctx.window_start) & (nu["ts_utc"] <= ctx.window_end)]
        if not w.empty:
            day = w["ts_utc"].map(lambda t: _local(ctx, t).date())
            per_day = w.assign(day=day).groupby("day")[["bytes_sent", "bytes_recv"]].sum()
            per_day = per_day[(per_day["bytes_sent"] + per_day["bytes_recv"]) > 0]
            if not per_day.empty:
                sent, recv = float(per_day["bytes_sent"].median()), float(per_day["bytes_recv"].median())
    sentences = []
    if uh.get("enough_data") and usual_text:
        sentences.append(f"This PC was in use on {len(used)} of the {days_total} days in this report, usually "
                         f"{usual_text}, for about {_fmt_duration(avg_min)} on a day it was used.")
    elif used:
        sentences.append(f"This PC was in use on {len(used)} of the {days_total} days in this report; that is too "
                         f"little history to say which hours are usual.")
    else:
        sentences.append("The logs show no sign of anyone using this PC in this period.")
    if apps:
        names = [a["name"] for a in apps[:3]]
        sentences.append("Most screen time went to " + (", ".join(names[:-1]) + " and " + names[-1] if len(names) > 1
                                                         else names[0]) + ".")
    if nets:
        top = nets[0]
        kind = {"wifi": "Wi-Fi", "wired": "cable", "vpn": "VPN"}.get(top["kind"], top["kind"])
        others = len(nets) - 1
        sentences.append(f"It was mostly connected to “{top['name']}” ({kind})"
                         + (f"; {others} other network{'s' if others != 1 else ''} appear{'' if others != 1 else 's'} "
                            f"a few times." if others else "."))
    if sent is not None:
        sentences.append(f"On a typical day it sent about {_fmt_bytes(sent)} and received about {_fmt_bytes(recv)}.")
    return {"days_used": len(used), "days_total": days_total, "usual_hours": uh.get("usual") or [],
            "usual_text": usual_text, "enough_data": bool(uh.get("enough_data")), "avg_active_minutes": avg_min,
            "top_apps": apps, "networks": nets[:5], "typical_sent_bytes": sent, "typical_recv_bytes": recv,
            "sentences": sentences}


def _fmt_duration(minutes: float) -> str:
    h, m = divmod(int(round(minutes)), 60)
    return f"{h} h {m:02d} min" if h else f"{m} min"


def _items(ctx: AnalysisContext, findings: list[Finding], trees: dict[str, Any]) -> tuple[list[dict], dict[str, int]]:
    docs = load_rule_docs()
    base_day = _local(ctx, ctx.baseline_end)
    hidden: Counter[str] = Counter()
    groups: dict[tuple[str, str], list[Finding]] = {}
    for f in findings:
        level = LEVELS.get(f.severity, "info")
        if f.rule in DETAILS_ONLY or level == "info":
            hidden["for_reference"] += 1
            continue
        days, first = _recurring(f)
        if level != "check" and days >= RECURRING_DAYS and first is not None and base_day is not None \
                and first < base_day.strftime("%Y-%m-%d"):
            hidden["regular"] += 1
            continue
        groups.setdefault((f.rule, level), []).append(f)
    items = []
    for (rule, level), fs in groups.items():
        fs.sort(key=lambda x: -float(x.score))
        doc = docs.get(rule) or {}
        plain = doc.get("plain") or {}
        lead = fs[0]
        if len(fs) == 1:
            title = (lead.title if rule in OWN_TITLES else
                     str(plain.get("one") or lead.title).replace("{short}", short_entity(lead.entity)).replace("{n}", "1"))
            what = _what(lead)
        else:
            title = str(plain.get("many") or lead.title).replace("{n}", str(len(fs))).replace("{short}", "")
            what = _group_what(rule, fs)
        title = re.sub(r":\s*$", "", title.strip())
        t0 = min((x.t_start for x in fs if x.t_start is not None), default=None)
        t1 = max((x.t_end for x in fs if x.t_end is not None), default=None)
        days, first = _recurring(lead) if len(fs) == 1 else (0, None)
        fids = [x.id for x in fs if x.id]
        item = {
            "level": level, "level_text": LEVEL_WORDS[level], "rule": rule, "title": title, "what": what,
            "when": _when(ctx, t0, t1 if len(fs) > 1 or rule in {"off_hours_activity", "brute_force"} else None),
            "t_start": _iso(t0), "t_end": _iso(t1), "count": len(fs), "findings": fids,
            "started_by": _started_by(trees, fids) if rule in PROCESS_RULES else None,
            "seen": (f"Seen on {days} days since {pd.Timestamp(first):%d %b}." if days >= 3 and first else None),
            "why": plain.get("why") or doc.get("summary") or "", "fine": plain.get("fine") or "",
            "check": list(plain.get("check") or []), "score": round(max(float(x.score) for x in fs), 1),
        }
        items.append(item)
    items.sort(key=lambda i: (LEVEL_RANK[i["level"]], -i["score"]))
    important = [i for i in items if i["level"] in ("check", "look")]
    routine = [i for i in items if i["level"] == "routine"]
    hidden["more_important"] = max(0, len(important) - MAX_ITEMS)
    hidden["more_routine"] = max(0, len(routine) - MAX_ROUTINE)
    return important[:MAX_ITEMS] + routine[:MAX_ROUTINE], dict(hidden)


def _iso(t: Any) -> str | None:
    if t is None:
        return None
    ts = pd.Timestamp(t)
    ts = ts.tz_localize("UTC") if ts.tzinfo is None else ts.tz_convert("UTC")
    return ts.strftime("%Y-%m-%dT%H:%M:%S.") + f"{ts.microsecond // 1000:03d}Z"


def _windanal_note(ctx: AnalysisContext) -> dict[str, Any] | None:
    s = ctx.cache.get("self_activity") or {}
    runs, tel, sysmon = s.get("collector_runs") or [], s.get("telemetry_changes") or [], s.get("sysmon_setup")
    if not (s.get("events") or runs or tel or sysmon):
        return None
    parts = []
    if runs:
        parts.append(f"the collector ran {len(runs)} time{'s' if len(runs) != 1 else ''}")
    if tel:
        parts.append(f"the logging setup script changed settings {len(tel)} time{'s' if len(tel) != 1 else ''}")
    if sysmon:
        parts.append(f"Sysmon was installed with windanal's configuration ({_when(ctx, sysmon.get('time_utc'))})")
    times = [_local(ctx, r.get("start_utc")) for r in runs] + [_local(ctx, t.get("time_utc")) for t in tel]
    times = [t for t in times if t is not None]
    span = ""
    if times:
        a, b = min(times), max(times)
        span = f" on {a:%d %b}" if a.date() == b.date() else f" between {a:%d %b} and {b:%d %b}"
    text = ("windanal itself left traces here" + span + ": " + "; ".join(parts) + ". "
            if parts else "windanal itself left traces here. ")
    text += f"These {s.get('events', 0):,} events are not counted as use of the PC and raise no findings."
    return {"text": text, "events": int(s.get("events") or 0), "collector_runs": len(runs),
            "telemetry_changes": len(tel), "sysmon_setup": sysmon}


BLIND = {
    "security_log": "Sign-ins and other security events could not be read (run the collector as administrator).",
    "process_auditing": "Windows did not record which programs started, so program use comes only from other traces.",
    "cmdline_auditing": "Windows did not record the full commands programs were started with.",
    "script_block_logging": "The content of PowerShell scripts was not recorded.",
    "srum": "Per-program network and screen-time history (SRUM) was not available (needs administrator).",
    "baseline": "The report covers too few days to learn what is normal for this PC.",
    "dns_log": "Look-ups of web addresses were not recorded.",
    "task_scheduler_log": "Scheduled-task activity was not recorded.",
    "firewall_logging": "Blocked network connections were not recorded.",
    "prefetch": "The list of recently run programs (Prefetch) was not available.",
    "wfp_auditing": "Individual network connections are not recorded, so it is not known which servers programs talked to.",
    "sysmon": "Sysmon (optional, more detail on programs and connections) is not installed.",
}
BLIND_ORDER = ["security_log", "process_history", "retention", "srum", "process_auditing", "cmdline_auditing",
               "script_block_logging", "baseline", "dns_log", "task_scheduler_log", "firewall_logging", "prefetch",
               "wfp_auditing", "sysmon"]


def _blind_spots(ctx: AnalysisContext, capabilities: dict[str, Any]) -> list[str]:
    found: dict[str, str] = {}
    for it in capabilities.get("items") or []:
        if it.get("status") == "ok":
            continue
        key = it.get("key")
        if key == "retention":
            logs = str(it.get("detail") or "").split(":", 1)[-1].strip()
            found[key] = ("Some logs are small and only reach back a few days" + (f" ({logs})" if logs else "")
                          + ", so older activity in them is gone.")
        elif key in BLIND:
            found[key] = BLIND[key]
    ev = ctx.events
    if not ev.empty and "process_auditing" not in found:
        starts = ev[((ev["channel"] == "Security") & (ev["event_id"] == 4688))
                    | ((ev["channel"] == "Microsoft-Windows-Sysmon/Operational") & (ev["event_id"] == 1))]["ts_utc"]
        if not starts.empty and starts.min() > ctx.window_start + pd.Timedelta(days=2):
            first = _local(ctx, starts.min())
            found["process_history"] = (f"Program starts have only been recorded since {first:%a %d %b}, so there is no "
                                        f"history yet to tell new programs from old habits.")
    return [found[k] for k in BLIND_ORDER if k in found][:3]


def _headline(items: list[dict]) -> str:
    c = Counter(i["level"] for i in items)
    if not c["check"] and not c["look"]:
        return "Nothing stood out that needs a closer look."
    parts = []
    if c["check"]:
        parts.append(f"{c['check']} thing{'s' if c['check'] != 1 else ''} to check")
    if c["look"]:
        parts.append(f"{c['look']} worth a look")
    return " and ".join(parts) + "."


def build_summary(ctx: AnalysisContext, findings: list[Finding], data: dict[str, Any]) -> dict[str, Any]:
    items, hidden = _items(ctx, findings, data.get("process_trees") or {})
    a, b = _local(ctx, ctx.window_start), _local(ctx, ctx.window_end)
    days = int(round((ctx.window_end - ctx.window_start) / pd.Timedelta(days=1)))
    return {
        "headline": _headline(items),
        "period": f"{a:%d %b %Y} – {b:%d %b %Y} ({days} days)" if a is not None and b is not None else "",
        "usual_use": _usual_use(ctx, data.get("activity") or {}),
        "items": items,
        "hidden": hidden,
        "windanal": _windanal_note(ctx),
        "blind_spots": _blind_spots(ctx, data.get("capabilities") or {}),
        "levels": LEVEL_WORDS,
    }


__all__ = ["LEVEL_WORDS", "app_name", "build_summary", "short_entity"]
