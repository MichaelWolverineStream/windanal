"""Recognise windanal's own footprint in the logs (events column ``self_activity``).

Running the collector, ``Enable-WindanalTelemetry.ps1`` or the collector's Pester tests leaves process starts,
script blocks, audit-policy and firewall-setting changes and a Sysmon install behind. None of that says anything
about how the machine is normally used, so these events are excluded from detections and from user-activity
evidence (like allowlisted events, they still count in the timeline) and summarised as one note.

An event is windanal's own when any of these holds:

- it is the start of a PowerShell process running ``collector\\Invoke-WindanalCollect.ps1`` or
  ``collector\\Enable-WindanalTelemetry.ps1`` (``-File`` or ``& <path>``), or of any descendant of one
  (Sysmon 1 / Security 4688 lineage);
- a Sysmon, PowerShell or Security event was emitted by / names (``ProcessGuid``, ``CallerProcessId``,
  ``ProcessId``) one of those processes;
- a Windows PowerShell engine event (400/403/600/800) whose ``HostApplication`` is such a command line;
- a script block (4104-4106) from a file inside a windanal folder (``Path``);
- a PowerShell event from a recorded collector run (``history.collections``: process id + time span);
- an audit-policy (4719) or firewall-setting change within ``TELEMETRY_SLACK`` of a telemetry apply
  (``history.telemetry`` backups, or an ``Enable-WindanalTelemetry.ps1`` start that is not -ShowPlan/-WhatIf);
- Sysmon loading a configuration file from a windanal folder, and the Sysmon service/driver installs and
  state changes around it (the user installed Sysmon with windanal's config).

The collector writes ``collector.pid``, ``collector.repo_root`` and ``history`` into the manifest. For older
collections the history is read from sibling run folders and ``<output>\\telemetry`` backups of the same host.
"""

from __future__ import annotations

import json
import logging
import ntpath
import re
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd

from windanal.context import AnalysisContext
from windanal.features.lineage import PS_CHANNELS, SYSMON_CHANNEL, Lineage, Proc, _base, _pid
from windanal.stats import iso_utc

log = logging.getLogger(__name__)

SCRIPT_RE = re.compile(
    r"(?i)(?:-f(?:ile)?\s+|&\s*)[\"']?(?P<path>[^\"'\r\n]*?collector[\\/]"
    r"(?P<script>Invoke-WindanalCollect|Enable-WindanalTelemetry)\.ps1)"
)
PS_HOSTS = frozenset({"pwsh.exe", "powershell.exe"})
# native tools the collector / telemetry script run; started by PowerShell inside a known windanal run
WINDANAL_TOOLS = frozenset({"auditpol.exe", "wevtutil.exe", "esentutl.exe", "icacls.exe", "csc.exe", "cvtres.exe"})
PS_ENGINE_IDS = frozenset({400, 403, 600, 800})
SCRIPT_BLOCK_IDS = frozenset({4104, 4105, 4106})
SYSMON_SERVICE_RE = re.compile(r"(?i)^sysmon(64)?(drv)?$|^sysmondrv$")
TELEMETRY_SLACK = pd.Timedelta(minutes=5)
RUN_SLACK = pd.Timedelta(minutes=2)  # the collector resets folder ACLs after measuring its duration
SYSMON_SLACK = pd.Timedelta(minutes=10)
MAX_PROC_AGE = pd.Timedelta(hours=2)  # attribute an event to a windanal process at most this long after its start
MAX_SELF_PROCS = 50_000


def _data(raw: Any) -> dict[str, Any]:
    try:
        return json.loads(raw) if isinstance(raw, str) and raw else {}
    except ValueError:
        return {}


def _ts(v: Any) -> pd.Timestamp | None:
    try:
        t = pd.Timestamp(v)
    except (TypeError, ValueError):
        return None
    if pd.isna(t):
        return None
    return t.tz_localize("UTC") if t.tzinfo is None else t.tz_convert("UTC")


def _repo_root(script_path: str, cwd: str | None) -> str | None:
    """'C:\\r\\tests\\..\\collector\\X.ps1' -> 'c:\\r'; relative paths are resolved against ``cwd``."""
    p = script_path.strip().strip("\"'").replace("/", "\\")
    if not ntpath.isabs(p):
        if not cwd:
            return None
        p = ntpath.join(cwd, p)
    p = ntpath.normpath(p)
    parent = ntpath.dirname(ntpath.dirname(p))  # strip "\collector\X.ps1"
    return parent.lower().rstrip("\\") or None


# ---- history (manifest, or sibling folders for older collections) -----------------------------------------
def load_history(collection: Path | None, manifest: dict[str, Any]) -> dict[str, list[dict[str, Any]]]:
    hist = manifest.get("history")
    if isinstance(hist, dict):
        return {"collections": list(hist.get("collections") or []), "telemetry": list(hist.get("telemetry") or [])}
    out: dict[str, list[dict[str, Any]]] = {"collections": [], "telemetry": []}
    if collection is None or (manifest.get("mode") or {}).get("source") == "evtx":
        return out
    host = str((manifest.get("host") or {}).get("name") or "").lower()
    parent = Path(collection).resolve().parent
    try:
        siblings = [d for d in parent.iterdir() if d.is_dir() and d.resolve() != Path(collection).resolve()]
    except OSError:
        return out
    for d in siblings:
        mf = d / "manifest.json"
        try:
            if mf.is_file():
                m = json.loads(mf.read_text(encoding="utf-8-sig"))
                if (m.get("collector") or {}).get("name") != "windanal-collector":
                    continue
                if host and str((m.get("host") or {}).get("name") or "").lower() != host:
                    continue
                out["collections"].append({"start_utc": m.get("collected_utc"), "pid": (m.get("collector") or {}).get("pid"),
                                           "duration_seconds": m.get("duration_seconds")})
        except (OSError, ValueError):
            continue
    tdir = parent / "telemetry"
    if tdir.is_dir():
        for f in sorted(tdir.glob("telemetry-backup-*.json")):
            try:
                b = json.loads(f.read_text(encoding="utf-8-sig"))
            except (OSError, ValueError):
                continue
            if b.get("tool") != "windanal-telemetry":
                continue
            if host and str(b.get("computer") or "").lower() not in ("", host):
                continue
            out["telemetry"].append({"created_utc": b.get("createdUtc"), "file": f.name})
    return out


# ---- marking ------------------------------------------------------------------------------------------------
def _descendants(lin: Lineage, roots: list[Proc]) -> dict[int, Proc]:
    out: dict[int, Proc] = {p.id: p for p in roots}
    stack = list(roots)
    while stack and len(out) < MAX_SELF_PROCS:
        cur = stack.pop()
        for c in lin.children.get(cur.id, []):
            if c.id not in out:
                out[c.id] = c
                stack.append(c)
    return out


def _is_telemetry_apply(p: Proc) -> bool:
    m = SCRIPT_RE.search(p.cmdline or "")
    return bool(m) and m.group("script").lower() == "enable-windanaltelemetry" and not re.search(
        r"(?i)\s-(showplan|whatif)\b", p.cmdline or "")


def mark_self_activity(ctx: AnalysisContext, collection: Path | None = None, lineage: Lineage | None = None) -> None:
    """Set ``ctx.events['self_activity']`` and ``ctx.cache['self_activity']`` (summary for the report)."""
    ev = ctx.events
    n = len(ev)
    mask = np.zeros(n, dtype=bool)
    summary: dict[str, Any] = {"events": 0, "collector_runs": [], "telemetry_changes": [], "sysmon_setup": None}
    if n == 0:
        ev["self_activity"] = mask
        ctx.cache["self_activity"] = summary
        return
    history = load_history(collection, ctx.manifest)
    lin = lineage if lineage is not None else Lineage(ev)
    ctx.cache["lineage"] = lin
    channel = ev["channel"].to_numpy()
    eid = ev["event_id"].to_numpy()
    ts = ev["ts_utc"]
    keys = pd.Series(channel, index=ev.index).astype(str) + "#" + ev["record_id"].astype("int64").astype(str)

    # CurrentDirectory of Sysmon process starts resolves relative script paths (".\collector\...")
    cwd_by_key: dict[str, str] = {}
    sysmon1 = np.flatnonzero((channel == SYSMON_CHANNEL) & (eid == 1))
    for i in sysmon1:
        raw = ev["data_json"].iat[i]
        if isinstance(raw, str) and "windanal" in raw.lower():
            cwd = _data(raw).get("CurrentDirectory")
            if cwd:
                cwd_by_key[keys.iat[i]] = str(cwd)
    repos: set[str] = set()
    manifest_root = (ctx.manifest.get("collector") or {}).get("repo_root")
    if manifest_root:
        repos.add(str(manifest_root).replace("/", "\\").lower().rstrip("\\"))
    roots = []
    for p in lin.procs:
        if p.source == "inferred" or _base(p.image) not in PS_HOSTS or not p.cmdline:
            continue
        m = SCRIPT_RE.search(p.cmdline)
        if not m:
            continue
        roots.append(p)
        cwd = next((cwd_by_key[k] for k in p.keys if k in cwd_by_key), None)
        root = _repo_root(m.group("path"), cwd)
        if root:
            repos.add(root)

    runs = []
    for r in history["collections"]:
        t0 = _ts(r.get("start_utc"))
        if t0 is None:
            continue
        dur = float(r.get("duration_seconds") or 0) or 3600.0
        runs.append((_pid(r.get("pid")), t0, t0 + pd.Timedelta(seconds=dur)))
    applies = [t for t in (_ts(r.get("created_utc")) for r in history["telemetry"]) if t is not None]
    applies += [p.t for p in roots if p.t is not None and _is_telemetry_apply(p)]
    # windanal's helper tools, started by PowerShell during a known run (scripts run in-process from an open
    # shell have no logged root of their own)
    spans = [(a, b + RUN_SLACK) for _, a, b in runs] + [(t - TELEMETRY_SLACK, t + TELEMETRY_SLACK) for t in applies]
    tool_roots = [p for p in lin.procs if p.source != "inferred" and p.t is not None
                  and _base(p.image) in WINDANAL_TOOLS and _base(p.parent_image) in PS_HOSTS
                  and any(a <= p.t <= b for a, b in spans)]
    procs = _descendants(lin, roots + tool_roots)
    self_keys = {k for p in procs.values() for k in p.keys}
    self_guids = {p.guid.lower() for p in procs.values() if p.guid}
    self_ids = set(procs)
    mask |= keys.isin(self_keys).to_numpy()

    def attributed(pid: Any, t: pd.Timestamp) -> bool:
        p = lin.latest(_pid(pid), t)
        return p is not None and p.id in self_ids and p.t is not None and t - p.t <= MAX_PROC_AGE

    # PowerShell channels: emitting process, host command line, script file
    ps_idx = np.flatnonzero(np.isin(channel, list(PS_CHANNELS)) & ~mask)
    pid_col = ev["pid"]
    for i in ps_idx:
        t = ts.iat[i]
        e = int(eid[i])
        raw = ev["data_json"].iat[i]
        if self_ids and attributed(pid_col.iat[i], t):
            mask[i] = True
            continue
        if runs and pd.notna(pid_col.iat[i]):
            pid = int(pid_col.iat[i])
            if any(rp == pid and a <= t <= b for rp, a, b in runs):
                mask[i] = True
                continue
        if not isinstance(raw, str):
            continue
        if e in PS_ENGINE_IDS and channel[i] == "Windows PowerShell":
            low = raw.lower()
            if "windanal" in low and SCRIPT_RE.search(raw.replace("\\\\", "\\")):
                mask[i] = True
                continue
        if e in SCRIPT_BLOCK_IDS and repos:
            path = str(_data(raw).get("Path") or "").replace("/", "\\").lower()
            if path and any(path.startswith(r + "\\") for r in repos):
                mask[i] = True

    # Sysmon events of windanal processes (network, file, DNS, image load, termination, ...)
    if self_guids:
        sy_idx = np.flatnonzero((channel == SYSMON_CHANNEL) & (eid != 1) & ~mask)
        for i in sy_idx:
            raw = ev["data_json"].iat[i]
            if not isinstance(raw, str) or "ProcessGuid" not in raw:
                continue
            d = _data(raw)
            g = str(d.get("ProcessGuid") or d.get("SourceProcessGuid") or "").lower()
            if g and g in self_guids:
                mask[i] = True

    # Security events naming a windanal process (group enumeration 4798/4799, object access, ...)
    if self_ids:
        sec = (channel == "Security") & (eid != 4688) & ~mask
        raw_s = ev["data_json"].where(pd.Series(sec, index=ev.index), None)
        has = raw_s.str.contains('"CallerProcessId"|"ProcessId"', regex=True, na=False).to_numpy()
        for i in np.flatnonzero(has):
            d = _data(ev["data_json"].iat[i])
            pid = d.get("CallerProcessId") or d.get("ProcessId")
            if pid and attributed(pid, ts.iat[i]):
                mask[i] = True

    # telemetry applies: audit-policy and firewall-setting changes around them
    tags = ev["tags"]
    tag_audit = tags.map(lambda x: x is not None and "audit_policy_change" in x).to_numpy()
    tag_fw = tags.map(lambda x: x is not None and "fw_setting_change" in x).to_numpy()
    for t in sorted(applies):
        win = ((ts >= t - TELEMETRY_SLACK) & (ts <= t + TELEMETRY_SLACK)).to_numpy()
        a, f = win & tag_audit, win & tag_fw
        if a.any() or f.any():
            summary["telemetry_changes"].append({"time_utc": iso_utc(t), "audit_policy_changes": int(a.sum()),
                                                 "firewall_changes": int(f.sum())})
        mask |= a | f

    # Sysmon installed with windanal's configuration file
    if repos:
        cfg = np.flatnonzero((channel == SYSMON_CHANNEL) & (eid == 16))
        for i in cfg:
            d = _data(ev["data_json"].iat[i])
            path = str(d.get("Configuration") or "").replace("/", "\\").lower()
            if not path or not any(path.startswith(r + "\\") for r in repos):
                continue
            t = ts.iat[i]
            near = ((ts >= t - SYSMON_SLACK) & (ts <= t + SYSMON_SLACK)).to_numpy()
            svc = ev["service"].fillna("").astype(str).str.strip().str.match(SYSMON_SERVICE_RE).to_numpy() \
                if "service" in ev.columns else np.zeros(n, dtype=bool)
            installs = near & svc & tags.map(lambda x: x is not None and "service_installed" in x).to_numpy()
            state = near & (channel == SYSMON_CHANNEL) & (eid == 4)
            mask[i] = True
            mask |= installs | state
            if summary["sysmon_setup"] is None:
                summary["sysmon_setup"] = {"time_utc": iso_utc(t), "config": d.get("Configuration")}

    # collector runs: logged roots plus recorded runs inside the window
    run_spans = [(p.t, p.t) for p in roots if p.t is not None
                 and SCRIPT_RE.search(p.cmdline or "").group("script").lower() == "invoke-windanalcollect"]
    run_spans += [(a, b) for _, a, b in runs if a <= ctx.window_end and b >= ctx.window_start]
    for a, b in sorted(run_spans):
        if summary["collector_runs"] and abs((a - _ts(summary["collector_runs"][-1]["start_utc"])).total_seconds()) < 120:
            continue
        summary["collector_runs"].append({"start_utc": iso_utc(a), "end_utc": iso_utc(b)})

    ev["self_activity"] = mask
    if "notable" in ev.columns:
        ev["notable"] = ev["notable"].astype(bool) & ~mask
    summary["events"] = int(mask.sum())
    summary["repo_roots"] = sorted(repos)
    ctx.cache["self_activity"] = summary
    if mask.any():
        log.info("windanal's own activity: %d events (%d processes)", int(mask.sum()), len(procs))


__all__ = ["SCRIPT_RE", "load_history", "mark_self_activity"]
