"""capabilities: what logging was available, and which analyses are blind without it."""

from __future__ import annotations

from typing import Any

import pandas as pd

from windanal.context import AnalysisContext

AUDIT_PROCESS = "{0CCE922B-69AE-11D9-BED3-505054503030}"
AUDIT_WFP = "{0CCE9226-69AE-11D9-BED3-505054503030}"
RETENTION_CHANNELS = [
    "Security", "System", "Application", "Microsoft-Windows-PowerShell/Operational",
    "Microsoft-Windows-Windows Defender/Operational", "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational",
    "Microsoft-Windows-WMI-Activity/Operational", "Microsoft-Windows-Bits-Client/Operational",
]
TRUTHY = {True, "True", "true", "Enabled", "enabled", "1"}


def _item(key: str, label: str, status: str, detail: str, impact: str) -> dict[str, Any]:
    return {"key": key, "label": label, "status": status, "detail": detail, "impact": impact}


def _channel(ctx: AnalysisContext, name: str) -> dict[str, Any] | None:
    for c in ctx.manifest.get("channels", []):
        if c.get("name") == name:
            return c
    return None


def _has_event(ctx: AnalysisContext, provider_part: str, event_id: int) -> bool:
    ev = ctx.events
    return bool(((ev["event_id"] == event_id) & ev["provider"].str.contains(provider_part, regex=False, na=False)).any())


def _audit_entry(tel: dict[str, Any], guid: str) -> dict[str, Any] | None:
    for a in tel.get("audit_policy") or []:
        if str(a.get("guid", "")).upper() == guid.upper():
            return a
    return None


def _setting(entry: dict[str, Any] | None) -> bool | None:
    """auditpol /backup "Setting Value": 0 none, 1 success, 2 failure, 3 both (numeric, locale independent)."""
    if not entry:
        return None
    try:
        return (int(entry.get("setting_value")) & 1) == 1
    except (TypeError, ValueError):
        return None


def channel_covers_window(ctx: AnalysisContext, ch: dict[str, Any]) -> bool:
    if ch.get("status") not in ("collected", "empty"):
        return False
    oldest = pd.to_datetime(ch.get("oldest_utc"), utc=True, errors="coerce")
    if pd.isna(oldest):
        # an empty readable log has no retention problem; a populated one without oldest_utc is unknown
        return ch.get("status") == "empty"
    return bool(oldest <= ctx.window_start)


def baseline_item(ctx: AnalysisContext) -> dict[str, Any]:
    """Is there a baseline period before the detection window long enough for first-seen/rarity rules?"""
    day = pd.Timedelta(days=1)
    base_days = max(0.0, (ctx.baseline_end - ctx.window_start) / day)
    det_days = (ctx.window_end - ctx.baseline_end) / day
    need = float(ctx.settings["baseline"]["min_coverage_days"])
    if base_days >= need:
        return _item("baseline", "Baseline period", "ok",
                     f"{base_days:.1f} baseline day(s), then a {det_days:g}-day detection window",
                     "First-seen and rarity detections compare the detection window against the baseline.")
    return _item("baseline", "Baseline period", "missing" if base_days == 0 else "partial",
                 f"{base_days:.1f} baseline day(s) before the {det_days:g}-day detection window; "
                 f"first-seen rules need {need:g} (baseline.min_coverage_days)",
                 "First-seen and rarity detections stay silent: there is no normal period to compare against. "
                 "Collect more days (-Days >= detection_days + min_coverage_days) or lower baseline.detection_days "
                 "in config/settings.yaml.")


def build(ctx: AnalysisContext) -> dict[str, Any]:
    m = ctx.manifest
    tel = m.get("telemetry") or {}
    items: list[dict[str, Any]] = []
    elevated = bool((m.get("mode") or {}).get("elevated"))

    sec = _channel(ctx, "Security")
    st = (sec or {}).get("status")
    if st == "collected":
        items.append(_item("security_log", "Security log readable", "ok",
                           f"{sec.get('events_in_window', 0)} events in window", "Authentication and audit analysis available."))
    elif st == "empty":
        items.append(_item("security_log", "Security log readable", "partial", "readable but no events in the window",
                           "Logon, process-creation and account-change analyses have no data."))
    else:
        items.append(_item("security_log", "Security log readable", "missing", f"status: {st or 'not collected'}",
                           "Blind to logons/failures/brute force, process creation (4688), account and group changes, "
                           "audit policy changes and log clearing. Re-run the collector elevated."))

    pol = _audit_entry(tel, AUDIT_PROCESS)
    has4688 = _has_event(ctx, "Security-Auditing", 4688)
    pol_on = _setting(pol)  # True / False / None (unknown)
    if has4688 and pol_on is False:
        n = int(((ctx.events["event_id"] == 4688)
                 & ctx.events["provider"].str.contains("Security-Auditing", regex=False, na=False)).sum())
        items.append(_item("process_auditing", "Process Creation auditing", "partial",
                           f"policy: No Auditing; {n} event(s) 4688 in the window (typically early-boot processes "
                           "logged before the policy loads)",
                           "Enable 'Audit Process Creation' to record every process start; until then program history is "
                           "incomplete."))
    elif has4688 or pol_on:
        items.append(_item("process_auditing", "Process Creation auditing", "ok",
                           "policy enabled" if pol_on else "event 4688 present in the window",
                           "Process-start history, parent/child chains and first-seen program detection available."))
    elif tel.get("audit_policy") is None:
        items.append(_item("process_auditing", "Process Creation auditing", "missing",
                           "unknown: audit policy unreadable (collection not elevated) and no 4688 events",
                           "Program execution history is limited to Shell-Core/Task Scheduler/SRUM evidence; "
                           "first-seen program and LOLBin detection are mostly blind."))
    else:
        items.append(_item("process_auditing", "Process Creation auditing", "missing",
                           ("policy: No Auditing" if pol_on is False else "policy entry not found")
                           + "; no 4688 events in window",
                           "Enable 'Audit Process Creation' to record every process start; until then program history is "
                           "incomplete."))

    cmd = tel.get("process_cmdline_auditing")
    cmd_seen = bool(has4688 and (ctx.events.loc[ctx.events["event_id"].eq(4688), "cmdline"].notna().mean() > 0.5))
    if cmd is True or cmd_seen:
        items.append(_item("cmdline_auditing", "Command-line auditing", "ok", "command lines are recorded",
                           "Command-line based LOLBin / PowerShell detections available."))
    else:
        items.append(_item("cmdline_auditing", "Command-line auditing", "missing",
                           "policy not enabled" if cmd is False else "unknown",
                           "Process events carry no command line: suspicious arguments (encoded PowerShell, LOLBin "
                           "download cradles) cannot be detected."))

    sbl = tel.get("script_block_logging")
    has4104 = _has_event(ctx, "PowerShell", 4104)
    if sbl is True or (has4104 and sbl is None):
        items.append(_item("script_block_logging", "PowerShell script block logging", "ok",
                           "enabled" if sbl else "event 4104 present", "PowerShell script content is analysed."))
    elif has4104:
        items.append(_item("script_block_logging", "PowerShell script block logging", "partial",
                           "policy not enabled; only blocks PowerShell flags as suspicious are logged (4104 warnings)",
                           "Ordinary script content is not recorded; only auto-flagged script blocks can be analysed."))
    else:
        items.append(_item("script_block_logging", "PowerShell script block logging", "missing",
                           "not enabled", "PowerShell script content is invisible; only engine start/stop events are seen."))

    for key, label, name, impact in (
        ("dns_log", "DNS-Client operational log", "Microsoft-Windows-DNS-Client/Operational",
         "DNS lookups are not recorded: destination analysis lacks domain names and DGA-style lookup detection is blind."),
        ("task_scheduler_log", "TaskScheduler operational log", "Microsoft-Windows-TaskScheduler/Operational",
         "Scheduled task creation/runs are not logged: new-task persistence and task-launched programs are mostly blind."),
    ):
        ch = _channel(ctx, name)
        s_ = (ch or {}).get("status")
        if s_ == "collected":
            items.append(_item(key, label, "ok", f"{ch.get('events_in_window', 0)} events", "Available."))
        elif s_ == "empty":
            items.append(_item(key, label, "partial", "enabled but no events in window", impact))
        else:
            items.append(_item(key, label, "missing", f"status: {s_ or 'not present'}", impact))

    fwl = tel.get("firewall_logging")
    if fwl:
        logging_on = any(p.get("enabled") in TRUTHY and (p.get("log_allowed") in TRUTHY or p.get("log_blocked") in TRUTHY)
                         for p in fwl)
        items.append(_item("firewall_logging", "Firewall packet logging", "ok" if logging_on else "missing",
                           "packet logging enabled" if logging_on else "dropped/allowed packet logging is off",
                           "Blocked/allowed connections are not logged; network scan and exfil attempts left no trace."
                           if not logging_on else "Available."))
    else:
        items.append(_item("firewall_logging", "Firewall packet logging", "missing", "unknown",
                           "Firewall packet logs are not available to the analysis."))

    sm = tel.get("sysmon") or {}
    if sm.get("installed") and sm.get("channel_readable"):
        items.append(_item("sysmon", "Sysmon", "ok", "installed and readable", "Rich process/network/DNS telemetry available."))
    elif sm.get("installed"):
        items.append(_item("sysmon", "Sysmon", "partial", "installed but channel not readable",
                           "Sysmon data exists but could not be read."))
    else:
        items.append(_item("sysmon", "Sysmon", "missing", "not installed",
                           "No per-connection network or detailed process telemetry; relies on built-in logs and SRUM."))

    sr = tel.get("srum") or {}
    if sr.get("status") == "copied":
        items.append(_item("srum", "SRUM database", "partial" if sr.get("recovered") else "ok",
                           "copied and recovered" if sr.get("recovered") else "copied",
                           "Per-app network usage and foreground time available."))
    else:
        items.append(_item("srum", "SRUM database", "missing", f"status: {sr.get('status', 'skipped')}",
                           "Per-app network egress, foreground time and app history are unavailable (needs an elevated "
                           "collection)."))

    pf = tel.get("prefetch") or {}
    if ctx.snapshot_ok("prefetch") and ctx.snapshot_items("prefetch"):
        items.append(_item("prefetch", "Prefetch", "ok", f"{len(ctx.snapshot_items('prefetch'))} entries",
                           "Executed program names available."))
    else:
        why = "disabled" if pf.get("enabled") is False else f"status: {pf.get('status', 'skipped')}"
        items.append(_item("prefetch", "Prefetch", "missing", why,
                           "Historic program execution evidence from Prefetch is unavailable."))

    wfp = _audit_entry(tel, AUDIT_WFP)
    if _has_event(ctx, "Security-Auditing", 5156):
        items.append(_item("wfp_auditing", "Filtering Platform auditing", "ok", "event 5156 present",
                           "Per-connection network evidence available."))
    elif tel.get("audit_policy") is None:
        items.append(_item("wfp_auditing", "Filtering Platform auditing", "missing", "unknown (not elevated)",
                           "Per-connection network events (5156) are not available: outbound destination history is blind."))
    else:
        on = _setting(wfp)
        items.append(_item("wfp_auditing", "Filtering Platform auditing", "partial" if on else "missing",
                           ("policy enabled" if on else "policy: No Auditing" if on is False else "policy entry not found")
                           + "; no 5156 events",
                           "Per-connection network events are not recorded."))

    short = []
    for name in RETENTION_CHANNELS:
        ch = _channel(ctx, name)
        if ch is None or ch.get("status") in ("denied", "disabled", "error", "skipped"):
            continue  # reported through other items / channel coverage
        if not channel_covers_window(ctx, ch):
            short.append(name.split("/")[0].replace("Microsoft-Windows-", ""))
    if short:
        items.append(_item("retention", "Log retention covers the window", "partial" if len(short) < 4 else "missing",
                           "window not fully covered by: " + ", ".join(short),
                           "Older events were already overwritten: baselines for these logs are shorter than the window, "
                           "so first-seen detections there are less reliable."))
    else:
        items.append(_item("retention", "Log retention covers the window", "ok", "key logs reach back to the window start",
                           "Full baseline available."))
    items.append(baseline_item(ctx))
    return {"elevated": elevated, "items": items}
