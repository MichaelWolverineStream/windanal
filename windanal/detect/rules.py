"""Deterministic rule detectors over normalised events and snapshots (each mapped to ATT&CK)."""

from __future__ import annotations

import html
import json
import re
from dataclasses import dataclass

import pandas as pd

from windanal.context import AnalysisContext, Evidence, Finding
from windanal.detect.common import (
    SHELLS,
    USER_WRITABLE_RE,
    active,
    covered,
    data_get,
    evidence_from,
    file_exists,
    first_non_null,
    indicator,
    is_system_path,
    is_user_writable,
    norm_path,
    signature_of,
    span,
    with_tag,
)
from windanal.detect.scoring import score

PS_CHANNELS = frozenset({"Windows PowerShell", "Microsoft-Windows-PowerShell/Operational", "PowerShellCore/Operational"})


def _le_int(hexstr: str | None) -> int | None:
    """Little-endian hex byte string ('02000000') -> int; None when unparsable."""
    if not hexstr:
        return None
    try:
        return int.from_bytes(bytes.fromhex(str(hexstr).strip()), "little")
    except ValueError:
        return None


def _col(df: pd.DataFrame, name: str) -> pd.Series:
    """Column as a Series, or an all-null Series aligned to ``df`` when the column is absent."""
    if name in df.columns:
        return df[name]
    return pd.Series(None, index=df.index, dtype="object")


OFFICE = frozenset({"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "onenote.exe", "msaccess.exe",
                    "mspub.exe", "visio.exe"})


# =============================================================================================
# integrity
# =============================================================================================
def log_cleared(ctx: AnalysisContext) -> list[Finding]:
    rows = with_tag(ctx.events, "log_cleared")  # deliberately ignores allowlist: tampering must surface
    out = []
    for _, r in rows.iterrows():
        ch = data_get(r, "Channel") or r["channel"]
        who = first_non_null([data_get(r, "SubjectUserName"), r.get("user")])
        out.append(Finding(
            rule="log_cleared", title=f"Event log cleared: {ch}", severity="high", category="integrity",
            entity=ch, attack=["T1070.001"], score=score("high", in_detection=r["ts_utc"] >= ctx.baseline_end),
            why=f"The {ch} log was cleared" + (f" by {who}" if who else "") + "; earlier history in that log is gone.",
            t_start=r["ts_utc"], t_end=r["ts_utc"], evidence=evidence_from(r.to_frame().T),
        ))
    return out


def audit_policy_changes(ctx: AnalysisContext) -> list[Finding]:
    rows = with_tag(active(ctx), "audit_policy_change")
    if rows.empty:
        return []
    out = []
    for hour, grp in rows.groupby(rows["ts_utc"].dt.floor("h")):
        out.append(Finding(
            rule="audit_policy_change", title="Audit policy changed", severity="medium", category="integrity",
            entity=str(first_non_null(grp.get("user", pd.Series(dtype=object))) or "audit policy"), attack=["T1562.002"],
            score=score("medium", in_detection=hour >= ctx.baseline_end, extra=min(10, len(grp))),
            why=f"{len(grp)} audit-policy change event(s); changes to auditing can blind later detection.",
            t_start=grp["ts_utc"].min(), t_end=grp["ts_utc"].max(), count=len(grp), evidence=evidence_from(grp),
        ))
    return out


def eventlog_stopped(ctx: AnalysisContext) -> list[Finding]:
    stops = with_tag(ctx.events, "eventlog_stopped")
    if stops.empty:
        return []
    power = with_tag(ctx.events, "shutdown", "boot", "sleep", "unexpected_shutdown")["ts_utc"]
    out = []
    for _, r in stops.iterrows():
        near = power[(power - r["ts_utc"]).abs() <= pd.Timedelta(minutes=10)]
        if len(near):
            continue
        out.append(Finding(
            rule="eventlog_stopped", title="Event logging stopped outside a shutdown", severity="medium",
            category="integrity", entity=r["channel"], attack=["T1562.002"],
            score=score("medium", in_detection=r["ts_utc"] >= ctx.baseline_end),
            why=(f"{'Sysmon' if r['provider'] == SYSMON else 'The event log service'} stopped with no "
                 "shutdown/boot/sleep within ±10 minutes."),
            t_start=r["ts_utc"], t_end=r["ts_utc"], evidence=evidence_from(r.to_frame().T),
        ))
    return out


def time_changes(ctx: AnalysisContext) -> list[Finding]:
    rows = with_tag(active(ctx), "time_change")
    out = []
    for _, r in rows.iterrows():
        reason = data_get(r, "Reason")
        if reason is not None and str(reason) not in {"1"}:
            continue  # 2 = hardware-clock sync, 3 = time-zone adjustment: routine
        old = data_get(r, "PreviousTime", "OldTime")
        new = data_get(r, "NewTime")
        delta_ms = data_get(r, "TimeDeltaInMs")  # Kernel-General 1 carries the delta, not the endpoints
        try:
            if delta_ms is not None:
                delta = float(delta_ms) / 1000.0
            else:
                delta = (pd.Timestamp(new) - pd.Timestamp(old)).total_seconds()
        except (TypeError, ValueError):
            continue
        image = (r.get("image") or "") if isinstance(r.get("image"), str) else ""
        if abs(delta) < 600 or image.lower().endswith("\\svchost.exe"):
            continue
        out.append(Finding(
            rule="time_change", title="System clock changed significantly", severity="medium", category="integrity",
            entity=image or r["provider"], attack=["T1070.006"],
            score=score("medium", in_detection=r["ts_utc"] >= ctx.baseline_end, extra=min(10, abs(delta) / 3600)),
            why=f"Clock moved by {delta / 60:+.0f} minutes" + (f" ({old} → {new})" if old and new else "")
                + (f" by {image}" if image else "")
                + "; timestamp manipulation can hide activity.",
            t_start=r["ts_utc"], t_end=r["ts_utc"], evidence=evidence_from(r.to_frame().T),
        ))
    return out


# =============================================================================================
# persistence / services
# =============================================================================================
SUSPICIOUS_CMD = re.compile(
    r"(?i)(powershell|pwsh|cmd(\.exe)?\s*/c|mshta|rundll32|regsvr32|wscript|cscript|certutil|bitsadmin|"
    r"-enc(odedcommand)?\b|frombase64string|https?://|\\\\[0-9.]+\\)"
)


def _cmd_indicators(text: str | None, unsigned: bool = False) -> list[dict[str, str | None]]:
    """Highlightable indicators for a command line / ImagePath / task action: script host or LOLBin,
    user-writable folder, and (without a text match) an unsigned binary."""
    out = []
    if text and SUSPICIOUS_CMD.search(str(text)):
        out.append(indicator("script host / LOLBin / encoded command", SUSPICIOUS_CMD, text))
    if text and USER_WRITABLE_RE.search(str(text)):
        out.append(indicator("user-writable folder", USER_WRITABLE_RE, text))
    if unsigned:
        out.append(indicator("unsigned binary", None, None))
    return out


def _path_risk(path: str | None, ctx: AnalysisContext) -> tuple[str, list[str]]:
    """Severity for a newly installed service image.

    LOLBin/script-host ImagePath -> high. Unsigned -> medium, high together with a user-writable path.
    User-writable but validly signed -> medium (per-user installers do this, but it is still unusual for a
    service). Signed under Windows/Program Files -> low. Anything else (signature unknown) -> medium."""
    exe = norm_path(_exe_of(path) or path)
    signed, signer = signature_of(ctx, exe)
    writable = is_user_writable(exe)
    lolbin = bool(path and SUSPICIOUS_CMD.search(str(path)))
    reasons = []
    if writable:
        reasons.append("path is user-writable")
    if lolbin:
        reasons.append("command line invokes a script host/LOLBin")
    if signed is False:
        reasons.append("binary is unsigned")
    if lolbin or (writable and signed is not True):
        return "high", reasons
    if reasons:
        return "medium", reasons
    if signed is True and is_system_path(exe):
        return "low", [f"signed by {_short_signer(signer)}, installed under Windows/Program Files"]
    if signed is True:
        return "medium", [f"signed by {_short_signer(signer)}, but installed outside Windows/Program Files"]
    gone = file_exists(ctx, exe) is False
    return "medium", ["signature not verified (" + ("the file no longer exists" if gone
                                                     else "the collector did not check this file") + ")"]


def _short_signer(subject: str | None) -> str:
    """'CN=Logitech Inc, O=Logitech Inc, ...' -> 'Logitech Inc'."""
    if not subject:
        return "a trusted publisher"
    m = re.search(r'CN=("?)([^",]+)\1', str(subject))
    return m.group(2).strip() if m else str(subject)[:60]


def new_services(ctx: AnalysisContext) -> list[Finding]:
    rows = with_tag(active(ctx), "service_installed")
    if rows.empty:
        return []
    out = []
    key = _col(rows, "service").fillna(_col(rows, "service_path")).fillna("?")
    for name, grp in rows.groupby(key):
        path = first_non_null(grp.get("service_path", pd.Series(dtype=object)))
        sev, reasons = _path_risk(path, ctx)
        t0, t1 = span(grp)
        out.append(Finding(
            rule="new_service", title=f"Service installed: {name}", severity=sev, category="service",
            entity=str(name), attack=["T1543.003"],
            score=score(sev, in_detection=t0 >= ctx.baseline_end, indicators=1 + len(reasons)),
            why=f"Service '{name}' installed with image '{path}'" + (f"; {'; '.join(reasons)}." if reasons else "."),
            t_start=t0, t_end=t1, count=len(grp), evidence=evidence_from(grp),
            indicators=_cmd_indicators(path, unsigned="binary is unsigned" in reasons),
        ))
    return out


TASK_EXEC_RE = re.compile(r"(?is)<Exec>(.*?)</Exec>")
TASK_CMD_RE = re.compile(r"(?is)<Command>(.*?)</Command>")
TASK_ARGS_RE = re.compile(r"(?is)<Arguments>(.*?)</Arguments>")
# Windows' own task folders (\SoftLanding\<SID>\ holds the per-user tips/notification tasks)
BUILTIN_TASK_RE = re.compile(r"(?i)^\\(microsoft\\|softlanding\\)")


def _task_commands(xml: str) -> list[str]:
    """'<Exec><Command>a.exe</Command><Arguments>-x</Arguments></Exec>' -> ['a.exe -x'] (COM-handler actions
    have no command). Only the actions are judged: the rest of the XML (namespace URLs, descriptions,
    author) says nothing about what the task runs."""
    out = []
    for block in TASK_EXEC_RE.findall(xml or "") or [xml or ""]:
        cmd, args = TASK_CMD_RE.search(block), TASK_ARGS_RE.search(block)
        text = " ".join(html.unescape(m.group(1).strip()) for m in (cmd, args) if m)
        if text:
            out.append(text)
    return out


def new_scheduled_tasks(ctx: AnalysisContext) -> list[Finding]:
    """Scheduled tasks registered in the window.

    High: the action runs a script host / LOLBin or an encoded command, or starts a program from a
    user-writable folder. Windows' own task folders are 'for reference' unless their action is like that
    (then medium). Other tasks: low when the program is signed and installed under Windows/Program Files,
    else medium. A task deleted again within 24 h is noted, but that alone does not raise the severity
    (Windows and installers do it all the time)."""
    ev = active(ctx)
    created = with_tag(ev, "task_created")
    if created.empty:
        return []
    deleted = with_tag(ev, "task_deleted")
    out = []
    for name, grp in created.groupby(_col(created, "task_name").fillna("?")):
        content = " ".join(str(data_get(r, "TaskContent", "TaskContentNew") or "") for _, r in grp.iterrows())
        commands = _task_commands(content)
        actions = "\n".join(commands)
        t0, t1 = span(grp)
        indicators = []
        marks = []
        if actions and SUSPICIOUS_CMD.search(actions):
            indicators.append("action runs a script host/LOLBin or encoded command")
            marks.append(indicator("script host / LOLBin / encoded command", SUSPICIOUS_CMD, actions))
        if actions and is_user_writable(actions):
            indicators.append("action points into a user-writable folder")
            marks.append(indicator("user-writable folder", USER_WRITABLE_RE, actions))
        notes = []
        dels = deleted[(_col(deleted, "task_name") == name) & (deleted["ts_utc"] >= t0)
                       & (deleted["ts_utc"] <= t0 + pd.Timedelta(hours=24))]
        if not dels.empty:
            notes.append("deleted again within 24 h")
            marks.append(indicator("deleted again within 24 h", None, None))
        builtin = bool(BUILTIN_TASK_RE.match(str(name)))
        if builtin:
            sev = "medium" if indicators else "info"
        elif indicators:
            sev = "high"
        else:
            exes = [norm_path(_exe_of(c) or c) for c in commands]
            signed = [signature_of(ctx, e)[0] for e in exes]
            sev = "low" if exes and all(s is True for s in signed) and all(is_system_path(e) for e in exes) else "medium"
        what = ("runs " + "; ".join(commands)[:300]) if commands else (
            "runs a built-in Windows component (COM handler)" if "<ComHandler>" in content else "")
        out.append(Finding(
            rule="new_scheduled_task", title=f"Scheduled task created: {name}", severity=sev, category="persistence",
            entity=str(name), attack=["T1053.005"],
            score=score(sev, in_detection=t0 >= ctx.baseline_end, indicators=1 + len(indicators)),
            why=f"Task '{name}' registered" + (f"; {what}" if what else "")
                + (f"; {'; '.join(indicators + notes)}." if indicators or notes else
                   (" in a Windows task folder (usually Windows itself)." if builtin else ".")),
            t_start=t0, t_end=t1, count=len(grp), evidence=evidence_from(pd.concat([grp, dels])), indicators=marks,
        ))
    return out


WMI_DEFAULT_CONSUMERS = re.compile(r'(?i)(^|")(SCM Event Log Consumer|BVTConsumer)("|$)')


def wmi_persistence(ctx: AnalysisContext) -> list[Finding]:
    out = []
    rows = with_tag(active(ctx), "wmi_persistence")
    rows = rows[rows["event_id"] == 5861]  # 5860 = temporary subscriptions: frequent and benign
    for _, r in rows.iterrows():
        consumer = str(data_get(r, "CONSUMER", "Consumer") or "")
        if WMI_DEFAULT_CONSUMERS.search(consumer):
            continue  # Windows' own consumers, re-registered when the WMI repository is rebuilt
        out.append(Finding(
            rule="wmi_persistence", title="Permanent WMI event subscription registered", severity="high",
            category="persistence", entity=str(data_get(r, "CONSUMER", "Consumer") or r["provider"]),
            attack=["T1546.003"], score=score("high", in_detection=r["ts_utc"] >= ctx.baseline_end),
            why="A permanent WMI consumer was bound to an event filter; this is a classic fileless persistence method.",
            t_start=r["ts_utc"], t_end=r["ts_utc"], evidence=evidence_from(r.to_frame().T),
        ))
    out += _sysmon_wmi(ctx, with_tag(active(ctx), "wmi_persistence"))
    for item in ctx.snapshot_items("wmi_subscriptions"):
        if item.get("kind") != "consumer" or WMI_DEFAULT_CONSUMERS.search(str(item.get("name") or "")):
            continue
        if str(item.get("class") or "") not in {"CommandLineEventConsumer", "ActiveScriptEventConsumer"}:
            continue
        out.append(Finding(
            rule="wmi_persistence", title="WMI consumer that runs code is present", severity="high",
            category="persistence", entity=str(item.get("name")), attack=["T1546.003"], score=score("high"),
            why=f"{item.get('class')} '{item.get('name')}' exists in root\\subscription: {str(item.get('command'))[:200]}",
            evidence=[Evidence("snapshot", str(item.get("name")), "wmi_subscriptions")],
        ))
    return out


SYSMON = "Microsoft-Windows-Sysmon"
WMI_CONSUMER_NAME_RE = re.compile(r'Name\s*=\s*"([^"]+)"')


def _sysmon_wmi(ctx: AnalysisContext, rows: pd.DataFrame) -> list[Finding]:
    """Sysmon 20 (consumer) / 21 (binding), one finding per consumer. Created + runs code -> high."""
    rows = rows[(rows["provider"] == SYSMON) & rows["event_id"].isin([20, 21])] if not rows.empty else rows
    groups: dict[str, list[pd.Series]] = {}
    for _, r in rows.iterrows():
        if int(r["event_id"]) == 20:
            name = data_get(r, "Name")
        else:
            raw = str(data_get(r, "Consumer") or "")
            m = WMI_CONSUMER_NAME_RE.search(raw)
            name = m.group(1) if m else raw
        if not name or WMI_DEFAULT_CONSUMERS.search(str(name)):
            continue
        groups.setdefault(str(name), []).append(r)
    out = []
    for name, rs in groups.items():
        grp = pd.DataFrame(rs)
        created = any(str(data_get(x, "Operation") or "").lower().startswith("created") for x in rs)
        kinds = {str(data_get(x, "Type") or "").lower() for x in rs} - {""}
        runs_code = bool(kinds & {"command line", "script"}) or not kinds
        dest = next((str(data_get(x, "Destination")) for x in rs if data_get(x, "Destination")), None)
        sev = "high" if created and runs_code else "medium" if created else "low"
        t0, t1 = span(grp)
        out.append(Finding(
            rule="wmi_persistence",
            title="Permanent WMI event subscription " + ("registered" if created else "changed or removed"),
            severity=sev, category="persistence", entity=name, attack=["T1546.003"],
            score=score(sev, in_detection=t0 >= ctx.baseline_end),
            why=(f"Sysmon recorded WMI consumer '{name}'" + (f" ({', '.join(sorted(kinds))})" if kinds else "")
                 + (f" that runs: {dest[:200]}" if dest else "")
                 + (". A permanent consumer bound to a filter is a classic fileless persistence method."
                    if created else ". Only changes/deletions were recorded.")),
            t_start=t0, t_end=t1, count=len(grp), evidence=evidence_from(grp),
        ))
    return out


# Named pipes of remote-execution and credential-dumping tools (PsExec clones, Mimikatz/WCE, Cobalt Strike
# and other C2 defaults); the same list SwiftOnSecurity's sysmon-config includes. \svcctl (the SCM's own pipe,
# used by any remote service management) and \Posh (PoshC2's prefix, short enough to collide) are weaker.
TOOL_PIPE_RE = re.compile(
    r"(?i)(?:paexec|remcom|csexec|\\lsadump|\\cachedump|\\wceservicepipe|\\isapi_http|\\isapi_dg2?\b|\\sdlrpc|"
    r"\\ahexec|\\winsession|\\lsassw|\\46a676ab7f179e511e30dd2dc41bd388|\\9f81f59bc58452127884ce513865ed20|"
    r"\\e710f28d59aa529d6792ca6ff0ca1b34|\\rpchlp_3|\\namepipe_morewindows|\\pcheap_reuse|\\gruntsvc|"
    r"\\583da945-62af-10e8-4902-a8f205c72b2e|\\bizkaz|\\jaccdpqnvbrrxlaf|\\atctl|\\userpipe|\\iehelper|"
    r"\\comnap|msse-.*-server|^\\postex_|^\\status_|^\\msagent_)")
WEAK_PIPE_RE = re.compile(r"(?i)^\\(?:svcctl|posh)")
SIGNED_DRIVER = {"valid"}


def sysmon(ctx: AnalysisContext) -> list[Finding]:
    """Sysmon-only signals: unsigned drivers (6), remote threads (8), config changes (16), tool pipes (17/18)."""
    ev = active(ctx)
    sm = ev[ev["provider"] == SYSMON] if not ev.empty else ev
    if sm.empty:
        return []
    out: list[Finding] = []
    drv = sm[sm["event_id"] == 6]
    if not drv.empty:
        signed = drv.apply(lambda r: str(data_get(r, "Signed") or "").lower() == "true"
                           and str(data_get(r, "SignatureStatus") or "").lower() in SIGNED_DRIVER, axis=1)
        for path, grp in drv[~signed].groupby(_col(drv[~signed], "file_path").fillna("?")):
            st = str(data_get(grp.iloc[0], "SignatureStatus") or "unknown")
            t0, t1 = span(grp)
            out.append(Finding(
                rule="unsigned_driver", title="Driver without a valid signature loaded", severity="high",
                category="device", entity=str(path), attack=["T1014", "T1543.003"],
                score=score("high", in_detection=t1 >= ctx.baseline_end),
                why=(f"Sysmon saw {path} load as a kernel driver with signature status '{st}'"
                     f" ({len(grp)} load(s)). 64-bit Windows normally refuses unsigned drivers unless test signing "
                     "or a vulnerable-driver loader is involved."),
                t_start=t0, t_end=t1, count=len(grp), evidence=evidence_from(grp),
            ))
    thr = sm[sm["event_id"] == 8]
    if not thr.empty:
        src = _col(thr, "image").astype("string").str.extract(r"([^\\]+)$", expand=False).fillna("?")
        dst = _col(thr, "file_path").astype("string").str.extract(r"([^\\]+)$", expand=False).fillna("?")
        for (a, b), grp in thr.groupby([src, dst]):
            t0, t1 = span(grp)
            mods = sorted({str(x) for x in _col(grp, "result").dropna()})[:3]
            out.append(Finding(
                rule="remote_thread", title=f"{a} injected a thread into {b}", severity="medium",
                category="process", entity=f"{a} -> {b}", attack=["T1055"],
                score=score("medium", in_detection=t1 >= ctx.baseline_end, extra=min(10, len(grp))),
                why=(f"Sysmon recorded {len(grp)} remote thread(s) created by {a} in {b}"
                     + (f" (start module {', '.join(mods)})" if mods else "")
                     + ". Code injection is used by malware, but also by overlays, debuggers and security tools."),
                t_start=t0, t_end=t1, count=len(grp), evidence=evidence_from(grp),
            ))
    pipes = sm[sm["event_id"].isin([17, 18])]
    if not pipes.empty:
        name = _col(pipes, "query").astype("string").fillna("")
        strong = name.str.contains(TOOL_PIPE_RE, na=False)
        weak = name.str.contains(WEAK_PIPE_RE, na=False) & ~strong
        hits = pipes[strong | weak]
        for (pn, img), grp in hits.groupby([_col(hits, "query").fillna("?"), _col(hits, "image").fillna("?")]):
            sev = "high" if TOOL_PIPE_RE.search(str(pn)) else "medium"
            t0, t1 = span(grp)
            out.append(Finding(
                rule="tool_named_pipe", title=f"Named pipe of a known attack tool: {pn}", severity=sev,
                category="process", entity=str(pn), attack=["T1021.002", "T1570"],
                score=score(sev, in_detection=t1 >= ctx.baseline_end),
                why=(f"{img} created or connected to pipe {pn} ({len(grp)} event(s)). The name matches a "
                     "remote-execution, credential-dumping or C2 tool default"
                     + ("." if sev == "high" else
                        ", but it also has legitimate uses: \\svcctl is the Service Control Manager's own pipe, "
                        "and \\Posh (PoshC2) is a short prefix other software can share.")),
                t_start=t0, t_end=t1, count=len(grp), evidence=evidence_from(grp),
                indicators=[indicator("attack-tool pipe name", TOOL_PIPE_RE if sev == "high" else WEAK_PIPE_RE, str(pn))],
            ))
    for _, r in sm[sm["event_id"] == 16].iterrows():
        out.append(Finding(
            rule="sysmon_config_change", title="Sysmon configuration changed", severity="low",
            category="integrity", entity=str(r.get("result") or "Sysmon"), attack=["T1562.001"],
            score=score("low", in_detection=r["ts_utc"] >= ctx.baseline_end),
            why=(f"Sysmon loaded a new configuration ({r.get('result') or 'unknown file'}). Expected when an "
                 "administrator installs or updates Sysmon; otherwise someone may be reducing what is logged."),
            t_start=r["ts_utc"], t_end=r["ts_utc"], evidence=evidence_from(r.to_frame().T),
        ))
    return out


EXE_RE = re.compile(r'(?i)^\s*"?([a-z]:\\[^"]+?\.(exe|com|bat|cmd|ps1|vbs|js|scr|dll|sys))\b"?')


ROOT_PREFIX_RE = re.compile(r'(?i)^(\s*"?)(?:\\\\\?\\|\\\?\?\\)?(%systemroot%|%windir%|\\systemroot)\\')
DEVICE_PREFIX_RE = re.compile(r'^(\s*"?)(?:\\\\\?\\|\\\?\?\\)')
ROOTLESS_RE = re.compile(r'(?i)^(\s*"?)(system32|syswow64)\\')


def _exe_of(command: str | None) -> str | None:
    """First executable path in a command line. Expands %SystemRoot%, \\SystemRoot, \\??\\ and rootless
    System32\\ prefixes (common in service ImagePaths) so the result can be looked up; case is kept."""
    if not command:
        return None
    s = ROOT_PREFIX_RE.sub(lambda m: m.group(1) + "C:\\Windows\\", str(command))
    s = DEVICE_PREFIX_RE.sub(lambda m: m.group(1), s)
    s = ROOTLESS_RE.sub(lambda m: m.group(1) + "C:\\Windows\\" + m.group(2) + "\\", s)
    m = EXE_RE.search(s)
    return m.group(1) if m else None


FIRST_TOKEN_RE = re.compile(r'^\s*(?:"([^"]+)"|(\S+))')


def _command_exe(command: str | None) -> str:
    """Lower-case file name of the program a command line runs ('powershell -w hidden ...' -> 'powershell.exe')."""
    exe = _exe_of(command)
    if not exe:
        m = FIRST_TOKEN_RE.match(str(command or ""))
        exe = (m.group(1) or m.group(2)) if m else ""
    name = str(exe).replace("/", "\\").rsplit("\\", 1)[-1].strip('"').lower()
    return name + ".exe" if name and "." not in name else name


def _json_get(raw: str | None, key: str):
    try:
        return json.loads(raw).get(key) if isinstance(raw, str) and raw else None
    except (ValueError, AttributeError):
        return None


def _autostart_severity(writable: bool, signed: bool | None, lolbin: bool) -> str:
    """User-writable + validly signed -> low (OneDrive, Teams, Discord ... all do this).
    One weak reason with unknown signature, or unsigned alone -> medium. Two or more reasons -> high."""
    n = int(writable) + int(signed is False) + int(lolbin)
    if writable and signed is True and not lolbin:
        return "low"
    return "high" if n >= 2 else "medium"


def snapshot_persistence(ctx: AnalysisContext) -> list[Finding]:
    out = []
    for item in ctx.snapshot_items("autoruns"):
        exe = _exe_of(item.get("command"))
        signed, signer = signature_of(ctx, exe)
        writable = is_user_writable(exe or item.get("command"))
        lolbin = bool(item.get("command") and SUSPICIOUS_CMD.search(str(item.get("command"))))
        reasons = []
        if writable:
            reasons.append("runs from a user-writable folder")
        if signed is False:
            reasons.append("binary is unsigned")
        if lolbin:
            reasons.append("invokes a script host/LOLBin")
        if not reasons:
            continue
        sev = _autostart_severity(writable, signed, lolbin)
        if sev == "low":
            reasons.append(f"signed by {_short_signer(signer)} (common for per-user apps)")
        if file_exists(ctx, exe) is False and not lolbin:
            sev = "info"
            reasons.append("the target file does not exist, so this entry cannot run")
        out.append(Finding(
            rule="suspicious_autorun", title=f"Suspicious autorun: {item.get('name')}", severity=sev,
            category="persistence", entity=str(item.get("name")), attack=["T1547.001"],
            score=score(sev, indicators=len(reasons)),
            why=f"{item.get('location')} → {str(item.get('command'))[:200]}; {'; '.join(reasons)}.",
            evidence=[Evidence("snapshot", str(item.get("name")), "autoruns")],
            indicators=_cmd_indicators(item.get("command"), unsigned=signed is False),
        ))
    for item in ctx.snapshot_items("services"):
        path = item.get("path")
        if str(item.get("start_mode") or "").lower() not in {"auto", "automatic", "boot", "system"}:
            continue
        exe = _exe_of(path) or path
        signed, _ = signature_of(ctx, exe)
        writable = is_user_writable(exe)
        lolbin = bool(path and SUSPICIOUS_CMD.search(str(path)))
        reasons = []
        if writable:
            reasons.append("image in a user-writable folder")
        if signed is False:
            reasons.append("image is unsigned")
        if lolbin:
            reasons.append("ImagePath invokes a script host/LOLBin")
        if not reasons:
            continue
        sev = _autostart_severity(writable, signed, lolbin)
        out.append(Finding(
            rule="suspicious_service", title=f"Auto-start service with risky image: {item.get('name')}", severity=sev,
            category="service", entity=str(item.get("name")), attack=["T1543.003"],
            score=score(sev, indicators=len(reasons)),
            why=f"Service '{item.get('name')}' ({item.get('start_mode')}) runs '{str(path)[:200]}'; {'; '.join(reasons)}.",
            evidence=[Evidence("snapshot", str(item.get("name")), "services")],
            indicators=_cmd_indicators(path, unsigned=signed is False),
        ))
    return out


# =============================================================================================
# security product / firewall
# =============================================================================================
DEFENDER_RESOURCE_RE = re.compile(r"(?i)^\s*(file|containerfile|webfile|cmdline|process|amsi|behavior|regkey)\s*:_?(.*)$",
                                  re.S)


def _defender_target(resource: str) -> str:
    """Defender's 'Path' ('file:_C:\\x.exe', 'CmdLine:_C:\\..\\bash.exe -c ...') in words."""
    first = str(resource).split(";")[0]
    m = DEFENDER_RESOURCE_RE.match(first)
    if not m:
        return f"something in {first[:160]}"
    kind, rest = m.group(1).lower(), m.group(2).strip()
    cut = rest[:160] + ("…" if len(rest) > 160 else "")
    if kind == "cmdline":
        return f"a command run by {_command_exe(rest) or 'a program'} ({cut})"
    if kind in ("file", "containerfile", "webfile"):
        return f"the file {cut}"
    if kind == "process":
        return f"a running program ({cut})"
    if kind == "amsi":
        return f"a script ({cut})"
    if kind == "regkey":
        return f"the registry key {cut}"
    return "the behaviour of a running program"


def defender(ctx: AnalysisContext) -> list[Finding]:
    ev = active(ctx)
    out = []
    det = with_tag(ev, "av_detection")
    acts = with_tag(ev, "av_action")
    if not det.empty:
        for name, grp in det.groupby(_col(det, "threat_name").fillna("unknown threat")):
            t0, t1 = span(grp)
            paths = sorted({str(x) for x in _col(grp, "file_path").dropna()})
            where = f" {_defender_target(paths[0])}" if paths else ""
            if len(paths) > 1:
                where += f" (+{len(paths) - 1} more)"
            mine = acts.iloc[0:0]
            if not acts.empty:
                mine = acts[(_col(acts, "threat_name") == name) & (acts["ts_utc"] >= t0)
                            & (acts["ts_utc"] <= t1 + pd.Timedelta(hours=24))]
            if len(mine):
                ok = _col(mine, "status").astype("string").str.lower().isin(["0x00000000", "0x0", "0"]).fillna(False)
                done = sorted({str(a) for a in _col(mine, "result").dropna()}) or ["an action"]
                outcome = (f" Defender then took action: {', '.join(done)}"
                           + (" (succeeded)." if bool(ok.all()) else " (not all succeeded: check Protection history)."))
            else:
                outcome = " No remediation event follows; check Defender's Protection history."
            times = "" if len(grp) == 1 else f" ({len(grp)} times)"
            out.append(Finding(
                rule="av_detection", title=f"Defender detection: {name}", severity="high", category="security_product",
                entity=str(name), score=score("high", in_detection=t0 >= ctx.baseline_end, extra=min(10, len(grp))),
                why=f"Microsoft Defender flagged{where or ' something'} as '{name}'{times}.{outcome}",
                t_start=t0, t_end=t1, count=len(grp), evidence=evidence_from(pd.concat([grp, mine])),
            ))
    for _, r in with_tag(ev, "av_disabled").iterrows():
        if int(r["event_id"]) == 3002:  # feature *failure*, not a deliberate disable
            sev, rule, title, why, attack = ("medium", "av_feature_failure", "Defender real-time protection feature failed",
                                             f"Real-time protection feature '{r.get('result')}' reported an error "
                                             f"({r.get('status')}).", [])
        else:
            sev, rule, title, why, attack = ("high", "av_disabled", "Defender protection disabled",
                                             "A Defender protection feature (real-time/scanning) was turned off.",
                                             ["T1562.001"])
        out.append(Finding(
            rule=rule, title=title, severity=sev, category="security_product",
            entity=f"{r['provider']} {r['event_id']}", attack=attack,
            score=score(sev, in_detection=r["ts_utc"] >= ctx.baseline_end),
            why=why, t_start=r["ts_utc"], t_end=r["ts_utc"], evidence=evidence_from(r.to_frame().T),
        ))
    for _, r in with_tag(ev, "av_config_change").iterrows():
        new = str(data_get(r, "New Value", "NewValue") or "")
        if int(r["event_id"]) == 5013:
            sev, title = "medium", "Tamper protection blocked a Defender change"
        elif re.search(r"(?i)\\Exclusions\\", new):
            sev, title = "high", "Defender exclusion added"
        elif re.search(r"(?i)(DisableRealtimeMonitoring|DisableAntiSpyware|DisableBehaviorMonitoring|"
                       r"DisableIOAVProtection|DisableScriptScanning)\s*=\s*0x1", new):
            sev, title = "high", "Defender protection disabled via configuration"
        else:
            continue
        out.append(Finding(
            rule="av_config_change", title=title, severity=sev, category="security_product",
            entity=new[:160] or f"{r['provider']} {r['event_id']}", attack=["T1562.001"],
            score=score(sev, in_detection=r["ts_utc"] >= ctx.baseline_end),
            why=f"Defender configuration changed: {new[:240]}" if new else title + ".",
            t_start=r["ts_utc"], t_end=r["ts_utc"], evidence=evidence_from(r.to_frame().T),
        ))
    for item in ctx.snapshot_items("defender_status"):
        if item.get("realtime_enabled") is False or item.get("antivirus_enabled") is False:
            out.append(Finding(
                rule="av_disabled", title="Defender real-time protection is off now", severity="high",
                category="security_product", entity="defender_status", attack=["T1562.001"], score=score("high"),
                why=f"At collection time: antivirus_enabled={item.get('antivirus_enabled')}, "
                    f"realtime_enabled={item.get('realtime_enabled')} (a third-party AV may explain this).",
                evidence=[Evidence("snapshot", "defender_status", "defender_status")],
            ))
        excl = [*(item.get("exclusion_path") or []), *(item.get("exclusion_process") or [])]
        if excl:
            sev = "high" if any(is_user_writable(x) or re.fullmatch(r"(?i)[a-z]:\\?", str(x)) for x in excl) else "medium"
            out.append(Finding(
                rule="av_exclusions_present", title="Defender exclusions configured", severity=sev,
                category="security_product", entity=", ".join(map(str, excl))[:200], attack=["T1562.001"],
                score=score(sev, indicators=len(excl)),
                why=f"{len(excl)} path/process exclusion(s) at collection time: {', '.join(map(str, excl))[:240]}",
                evidence=[Evidence("snapshot", "defender_status", "defender_status")],
            ))
    return out


def firewall(ctx: AnalysisContext) -> list[Finding]:
    out = []
    ev = active(ctx)
    for _, r in with_tag(ev, "fw_setting_change").iterrows():
        typ = str(data_get(r, "SettingType", "Setting") or "")
        val = str(data_get(r, "SettingValueString", "SettingValue", "Value") or "")
        eid = int(r["event_id"])
        if eid in (2003, 2082):
            # FW_PROFILE_CONFIG_ENABLE_FW = 1; SettingValue is little-endian hex (00000000 = off)
            if typ.strip() != "1" or _le_int(data_get(r, "SettingValue")) != 0:
                continue
        elif not (re.search(r"(?i)enable.?firewall|firewall.?state|EnableFirewall", typ)
                  and val.strip().lower() in {"0", "no", "false", "off", "0x0"}):
            continue  # Security 4950 renders English text on English systems; others are ignored
        out.append(Finding(
            rule="firewall_disabled", title="Firewall turned off", severity="high", category="firewall",
            entity=str(data_get(r, "Profile", "Profiles") or "profile"), attack=["T1562.004"],
            score=score("high", in_detection=r["ts_utc"] >= ctx.baseline_end),
            why=f"Firewall setting {typ} set to {val}.", t_start=r["ts_utc"], t_end=r["ts_utc"],
            evidence=evidence_from(r.to_frame().T),
        ))
    adds = with_tag(ev, "fw_rule_change")
    if not adds.empty:
        for _, r in adds.iterrows():
            direction = str(data_get(r, "Direction") or "")
            action = str(data_get(r, "Action") or "")
            app = data_get(r, "ApplicationPath", "Application")
            modifier = str(data_get(r, "ModifyingApplication") or "")
            inbound = direction in {"1", "Inbound", "In"}
            allow = action in {"3", "Allow", "allow"}
            if not (inbound and allow):
                continue
            reasons = []
            if is_user_writable(app):
                reasons.append("allowed program is in a user-writable folder")
            if re.search(r"(?i)\\(netsh|powershell|pwsh|cmd)\.exe$", modifier):
                reasons.append(f"rule created by {modifier.rsplit(chr(92), 1)[-1]}")
            if not app and str(data_get(r, "LocalPorts") or "*") not in {"*", ""}:
                reasons.append("port opened for any program")
            if not reasons:
                continue
            sev = "high" if len(reasons) > 1 else "medium"
            out.append(Finding(
                rule="firewall_inbound_allow", title="Inbound allow firewall rule added", severity=sev,
                category="firewall", entity=str(r.get("rule_name") or data_get(r, "RuleName") or app or "rule"),
                attack=["T1562.004"], score=score(sev, in_detection=r["ts_utc"] >= ctx.baseline_end, indicators=len(reasons)),
                why=f"Inbound allow rule '{data_get(r, 'RuleName')}' for {app or 'any program'} "
                    f"ports {data_get(r, 'LocalPorts') or '*'}; {'; '.join(reasons)}.",
                t_start=r["ts_utc"], t_end=r["ts_utc"], evidence=evidence_from(r.to_frame().T),
            ))
    for item in ctx.snapshot_items("firewall_profiles"):
        if item.get("enabled") is False:
            out.append(Finding(
                rule="firewall_disabled", title=f"Firewall profile '{item.get('name')}' is off now", severity="high",
                category="firewall", entity=str(item.get("name")), attack=["T1562.004"], score=score("high"),
                why="At collection time this firewall profile was disabled.",
                evidence=[Evidence("snapshot", str(item.get("name")), "firewall_profiles")],
            ))
    for item in ctx.snapshot_items("tcp_connections"):
        state = str(item.get("state") or "")
        if state not in {"Listen", "2"}:
            continue
        addr = str(item.get("local_address") or "")
        if addr in {"127.0.0.1", "::1"}:
            continue
        path = item.get("process_path")
        signed, _ = signature_of(ctx, path)
        reasons = []
        if is_user_writable(path):
            reasons.append("listener runs from a user-writable folder")
        if signed is False:
            reasons.append("listener binary is unsigned")
        if not reasons:
            continue
        sev = "high" if len(reasons) > 1 else "medium"
        key = f"{item.get('process_name')}:{item.get('local_port')}"
        out.append(Finding(
            rule="suspicious_listener", title=f"Network listener from a risky binary ({key})", severity=sev,
            category="network", entity=key, attack=["T1571"], score=score(sev, indicators=len(reasons)),
            why=f"{path} listens on {addr}:{item.get('local_port')}; {'; '.join(reasons)}.",
            evidence=[Evidence("snapshot", key, "tcp_connections")],
        ))
    return out


# =============================================================================================
# authentication
# =============================================================================================
# NTSTATUS SubStatus/Status of 4625 (documented values; anything else is shown as the raw code)
LOGON_FAILURE_REASONS = {
    "0xc000006a": "wrong password", "0xc0000064": "unknown user name", "0xc0000234": "account locked out",
    "0xc0000072": "account disabled", "0xc000006f": "outside allowed logon hours",
    "0xc0000070": "workstation not allowed", "0xc0000071": "password expired", "0xc0000193": "account expired",
    "0xc0000224": "password must be changed", "0xc000015b": "logon type not granted", "0xc0000133": "clock skew",
}
LOCAL_SOURCES = ("-", "::1", "127.0.0.1")
# Windows' own sign-in surfaces (lock screen, UAC, runas): failures there are someone typing at this PC.
# Any other requesting process is an app asking for the Windows password/PIN (browsers' password managers).
SIGNIN_SURFACES = frozenset({"winlogon.exe", "logonui.exe", "lsass.exe", "consent.exe", "svchost.exe", "runas.exe",
                             "services.exe", "sshd.exe", "credentialuibroker.exe"})


def _failure_reason(rows: pd.DataFrame) -> str | None:
    codes = _col(rows, "result").fillna(_col(rows, "status")).astype("string").str.lower().dropna()
    codes = codes[codes != "0x0"]
    if codes.empty:
        return None
    top = codes.mode().iloc[0]
    return LOGON_FAILURE_REASONS.get(top, top)


def brute_force(ctx: AnalysisContext) -> list[Finding]:
    """Failed logons from a network source -> high. Without one (a local process asked for the logon:
    an app's password prompt, runas, or local guessing) -> medium, keyed by the requesting process."""
    cfg = ctx.settings["detections"]["brute_force"]
    thr, win = int(cfg["threshold"]), pd.Timedelta(minutes=int(cfg["window_minutes"]))
    ev = active(ctx)
    fails = with_tag(ev, "logon_failure")
    out: list[Finding] = []
    if not fails.empty:
        src = _col(fails, "src_ip").astype("string")
        remote = src.notna() & ~src.isin(LOCAL_SOURCES)
        requester = _col(fails, "image").astype("string").str.extract(r"([^\\/]+)$", expand=False)
        requester = requester.fillna(_col(fails, "user").astype("string")).fillna("unknown")
        key = src.where(remote, "local:" + requester)
        successes = with_tag(ev, "logon_success")
        for k, grp in fails.groupby(key):
            ts = grp["ts_utc"].sort_values().reset_index(drop=True)
            # sliding window max
            j, best, best_i = 0, 0, 0
            for i in range(len(ts)):
                while ts[i] - ts[j] > win:
                    j += 1
                if i - j + 1 > best:
                    best, best_i = i - j + 1, j
            if best < thr:
                continue
            t0 = ts[best_i]
            t1 = ts[best_i + best - 1]
            burst = grp[(grp["ts_utc"] >= t0) & (grp["ts_utc"] <= t1)]
            local = str(k).startswith("local:")
            follow = successes.iloc[0:0]
            if not successes.empty and not local and "src_ip" in successes.columns:
                follow = successes[(successes["src_ip"].astype("string") == str(k)) & (successes["ts_utc"] >= t0)
                                   & (successes["ts_utc"] <= t1 + pd.Timedelta(hours=1))]
            users = sorted({str(u) for u in _col(burst, "user").dropna()})[:5]
            types = sorted({str(t) for t in _col(burst, "logon_type").dropna()})
            reason = _failure_reason(burst)
            detail = "; ".join(x for x in [f"logon type {', '.join(types)}" if types else None, reason] if x)
            mins = int(win.total_seconds() // 60)
            prompt_app = local and k[6:].lower() not in SIGNIN_SURFACES and k[6:] != "unknown"
            sev = "low" if prompt_app else "medium" if local else "high"
            if prompt_app:
                why = (f"{k[6:]} asked for a Windows password or PIN {best} times within {mins} min and every attempt "
                       f"failed" + (f" ({reason})" if reason else "") + (f", for {', '.join(users)}" if users else "")
                       + ". Apps such as browsers ask for it before they show saved passwords or payment details; "
                         "many failures in a short time are usually the app retrying on its own. If nobody saw "
                         "such prompts, check what the app was doing at that time.")
            elif local:
                why = (f"{best} failed sign-ins at this PC within {mins} min"
                       + (f" through {k[6:]}" if k[6:] != "unknown" else "") + (f" ({detail})" if detail else "")
                       + (f" for {', '.join(users)}" if users else "")
                       + ". No network was involved: someone typed wrong passwords at the lock screen or a "
                         "permission prompt, which can be a mistyped password or someone guessing it.")
            else:
                why = (f"{best} failed logons within {mins} min from {k}" + (f" ({detail})" if detail else "")
                       + (f" for {', '.join(users)}" if users else "")
                       + (f"; {len(follow)} successful logon(s) from the same source within 1 h." if len(follow) else "."))
            title = (f"{k[6:]} password/PIN prompts failed repeatedly" if prompt_app
                     else "Repeated failed sign-ins at this PC" if local else "Repeated failed logons")
            out.append(Finding(
                rule="brute_force",
                title=title + (" followed by success" if len(follow) else ""),
                severity=sev, category="auth", entity=f"{k[6:]} (local)" if local else str(k), attack=["T1110"],
                score=score(sev, in_detection=t0 >= ctx.baseline_end, indicators=1 + int(len(follow) > 0),
                            extra=min(10, best / thr)),
                why=why, t_start=t0, t_end=t1, count=best, evidence=evidence_from(pd.concat([burst, follow])),
            ))
    lock = with_tag(ev, "lockout")
    if not lock.empty:
        for u, grp in lock.groupby(_col(lock, "target_user").fillna(_col(lock, "user")).fillna("?")):
            t0, t1 = span(grp)
            out.append(Finding(
                rule="account_lockout", title=f"Account locked out: {u}", severity="medium", category="auth",
                entity=str(u), attack=["T1110"], score=score("medium", in_detection=t0 >= ctx.baseline_end),
                why=f"{len(grp)} lockout event(s) for {u}.", t_start=t0, t_end=t1, count=len(grp),
                evidence=evidence_from(grp),
            ))
    return out


PRIV_GROUPS = {"S-1-5-32-544": ("Administrators", "high"), "S-1-5-32-555": ("Remote Desktop Users", "medium"),
               "S-1-5-32-580": ("Remote Management Users", "medium"), "S-1-5-32-551": ("Backup Operators", "medium")}


def account_changes(ctx: AnalysisContext) -> list[Finding]:
    ev = active(ctx)
    out = []
    sec = ev[ev["provider"] == "Microsoft-Windows-Security-Auditing"]
    for _, r in sec[sec["event_id"] == 4720].iterrows():
        who = data_get(r, "TargetUserName") or r.get("target_user")
        out.append(Finding(
            rule="account_created", title=f"Local account created: {who}", severity="medium", category="auth",
            entity=str(who), attack=["T1136.001"], score=score("medium", in_detection=r["ts_utc"] >= ctx.baseline_end),
            why=f"Account '{who}' created by {data_get(r, 'SubjectUserName') or '?'}.",
            t_start=r["ts_utc"], t_end=r["ts_utc"], evidence=evidence_from(r.to_frame().T),
        ))
    for _, r in sec[sec["event_id"].isin([4728, 4732, 4756])].iterrows():
        gsid = str(data_get(r, "TargetSid") or "")
        if gsid not in PRIV_GROUPS:
            continue
        gname, sev = PRIV_GROUPS[gsid]
        member = data_get(r, "MemberName", "MemberSid")
        out.append(Finding(
            rule="privileged_group_add", title=f"Member added to {gname}", severity=sev, category="auth",
            entity=str(member), attack=["T1098"], score=score(sev, in_detection=r["ts_utc"] >= ctx.baseline_end),
            why=f"{member} added to {gname} by {data_get(r, 'SubjectUserName') or '?'}.",
            t_start=r["ts_utc"], t_end=r["ts_utc"], evidence=evidence_from(r.to_frame().T),
        ))
    for _, r in sec[sec["event_id"] == 4722].iterrows():
        tsid = str(data_get(r, "TargetSid") or "")
        builtin = tsid.endswith("-500") or tsid.endswith("-501")
        sev = "high" if builtin else "low"
        who = data_get(r, "TargetUserName")
        out.append(Finding(
            rule="account_enabled", title=f"Account enabled: {who}", severity=sev, category="auth",
            entity=str(who), attack=["T1078.001"] if builtin else ["T1098"],
            score=score(sev, in_detection=r["ts_utc"] >= ctx.baseline_end),
            why=f"Account '{who}' was enabled" + (" (built-in Administrator/Guest)." if builtin else "."),
            t_start=r["ts_utc"], t_end=r["ts_utc"], evidence=evidence_from(r.to_frame().T),
        ))
    return out


# =============================================================================================
# process / scripting
# =============================================================================================
PS_INDICATORS: list[tuple[str, re.Pattern[str], str]] = [
    ("encoded command", re.compile(r"(?i)\s-(e|ec|en|enc|enco|encod|encode|encodedcommand)\s+[A-Za-z0-9+/=]{20,}"), "T1027"),
    ("base64 decoding", re.compile(r"(?i)frombase64string"), "T1027"),
    ("Invoke-Expression", re.compile(r"(?i)(\biex\b|invoke-expression)"), "T1059.001"),
    ("download cradle", re.compile(r"(?i)(downloadstring|downloadfile|downloaddata|net\.webclient|invoke-webrequest|"
                                   r"\biwr\b|invoke-restmethod|\birm\b|start-bitstransfer)"), "T1105"),
    # PowerShell accepts any unambiguous parameter prefix (-w, -win, -windowstyle; -ex, -exec, ...) and -ep.
    ("hidden window", re.compile(r"(?i)\s-w(i|in|ind|indo|indow|indows|indowst|indowsty|indowstyl|indowstyle)?\s+"
                                 r"[\'\"]?h(i|id|idd|idde|idden)?\b"), "T1564.003"),
    ("execution-policy bypass", re.compile(r"(?i)\s-(ep|ex\w*)\s+[\'\"]?(bypass|unrestricted)\b"), "T1059.001"),
    ("AMSI tampering", re.compile(r"(?i)(amsiutils|amsiinitfailed|amsi\.dll|amsiscanbuffer)"), "T1562.001"),
    ("reflective load", re.compile(r"(?i)(reflection\.assembly\]::load|\[system\.reflection\.assembly\])"), "T1620"),
    ("credential access", re.compile(r"(?i)(mimikatz|sekurlsa|invoke-mimikatz|lsadump)"), "T1003"),
]


# Strong indicators are rare in legitimate administration; weak ones are common in installers,
# management agents and developer tooling and only matter in combination.
PS_STRONG = frozenset({"encoded command", "AMSI tampering", "credential access", "reflective load"})
PS_AUTOFLAG = "flagged suspicious by PowerShell"
# indicator names in plain words, for explanations
PS_PLAIN = {"encoded command": "an encoded (unreadable) command", "base64 decoding": "decoding hidden text",
            "Invoke-Expression": "running text as code (Invoke-Expression)",
            "download cradle": "downloading from the internet", "hidden window": "a hidden window",
            "execution-policy bypass": "skipping the script safety setting (execution policy)",
            "AMSI tampering": "switching off malware scanning (AMSI)", "reflective load": "loading code straight into memory",
            "credential access": "names of password-stealing tools", PS_AUTOFLAG: "PowerShell's own warning"}
# Proxy code that PowerShell generates for CDXML modules (Defender, NetTCPIP, ...). PowerShell's own
# keyword scan flags it, but the text is produced by the engine, not written by anyone.
CMDLETIZATION = re.compile(r"\$__cmdletization_")
PS_HOST_IMAGES = frozenset({"powershell.exe", "pwsh.exe", "powershell_ise.exe"})
# A module manifest is a hashtable that *lists* command names (Invoke-Expression, Invoke-RestMethod, ...);
# loading it runs nothing.
MODULE_MANIFEST = re.compile(r"(?is)^\s*(?:#[^\n]*\n\s*|<#.*?#>\s*)*@\{.*?\b(ModuleVersion|RootModule|CmdletsToExport|"
                             r"FunctionsToExport|GUID)\s*=")
# PowerShell's own installation (its built-in modules); scripts there ship with PowerShell
PS_HOME_RE = re.compile(r"(?i)^[a-z]:\\(?:program files\\powershell\\\d+[^\\]*\\|"
                        r"windows\\(?:system32|syswow64)\\windowspowershell\\v1\.0\\)")


def _text_sig(text: str) -> str:
    return re.sub(r"\s+", " ", text[:300]).strip().lower()


CMD_SHAPE = re.compile(
    r'(?i)^\s*"?(?:[^"]*\\)?(powershell|pwsh)(?:\.exe)?"?'          # host executable
    r'((?:\s+-(?!c\b|command\b|e\b|ec\b|enc\w*\b|f\b|file\b)'      # flags (not -Command/-File/-Encoded*)
    r'[\w:]+(?:\s+(?!-)[^\s-][^\s]*)?)*)'                            # ... with an optional value
    r'\s+-(c|command|f|file)\s+[\'"&{(\s]*([^\s\'"|;)}]+)'          # -Command <first word> / -File <path>
)


def _cmd_shape(text: str) -> str | None:
    """'powershell.exe -NoLogo -WindowStyle Hidden -Command Get-AppxPackage -Name x' ->
    'powershell -nologo -windowstyle hidden -command get-appxpackage': repeated runs of one tool with
    different arguments group into one finding. None when the text is not a PowerShell command line."""
    m = CMD_SHAPE.match(text or "")
    if not m:
        return None
    words = [m.group(1).lower(), *m.group(2).lower().split(), "-" + m.group(3).lower()]
    target = m.group(4).lower()
    if m.group(3).lower() in {"f", "file"}:
        target = re.split(r"[\\/]", target)[-1]  # script file name, not its folder
    return " ".join([*words, target])


def _ps_severity(names: set[str]) -> str:
    own = names - {PS_AUTOFLAG}
    if own & PS_STRONG:
        return "high"
    if "download cradle" in own and own & {"Invoke-Expression", "hidden window", "execution-policy bypass",
                                           "base64 decoding"}:
        return "high"  # download-and-run
    if len(own) >= 3:
        return "high"
    if len(own) == 2 or "download cradle" in own:
        return "medium"
    return "low"


def suspicious_powershell(ctx: AnalysisContext) -> list[Finding]:
    """PowerShell command lines and script blocks with indicators.

    Command lines count only when the process *is* PowerShell (powershell, pwsh, ISE): a PowerShell that
    another program launches has its own process-start event, while text that merely mentions the indicators
    (grep patterns, Python strings, editor arguments) is not PowerShell. Module manifests and script blocks
    from PowerShell's own installation folder are skipped."""
    ev = active(ctx)
    cols = [c for c in ("cmdline", "script_text") if c in ev.columns]
    if not cols:
        return []
    text = ev[cols].fillna("").astype(str).agg("\n".join, axis=1)
    cand = ev[text.str.len() > 0].assign(_text=text[text.str.len() > 0])
    ps_chan = cand["channel"].isin(PS_CHANNELS)
    exe = cand["image_name"].fillna("").astype(str).str.lower() if "image_name" in cand.columns else \
        pd.Series("", index=cand.index)
    if "cmdline" in cand.columns:
        missing = exe.eq("")
        exe = exe.where(~missing, cand["cmdline"].map(_command_exe))
    ps_like = (ps_chan & (cand["_text"].str.contains(r"(?i)powershell|pwsh|\biex\b|invoke-|frombase64string|-enc",
                                                      regex=True) | cand["category"].eq("scripting"))) \
        | (~ps_chan & exe.isin(PS_HOST_IMAGES))
    cand = cand[ps_like]
    if not cand.empty:
        is_sb = cand["event_id"].isin([4103, 4104])
        path = cand["data_json"].map(lambda s: str(_json_get(s, "Path") or "")) if is_sb.any() else \
            pd.Series("", index=cand.index)
        builtin = is_sb & (path.str.match(PS_HOME_RE) | cand["_text"].str.match(MODULE_MANIFEST))
        cand = cand[~builtin]
    groups: dict[str, dict] = {}
    autoflag_only: list = []
    # multi-part script blocks (4104 MessageNumber 2..N) group with their first part's text
    part1_sig: dict[str, str] = {}
    for _, r in cand[cand["event_id"] == 4104].iterrows():
        if str(data_get(r, "MessageNumber") or "1") == "1" and data_get(r, "ScriptBlockId"):
            part1_sig[str(data_get(r, "ScriptBlockId"))] = _text_sig(r["_text"])
    for idx, r in cand.iterrows():
        found = {(name, tid, rx) for name, rx, tid in PS_INDICATORS if rx.search(r["_text"])}
        hits = {(name, tid) for name, tid, _ in found}
        is_4104 = int(r["event_id"]) == 4104
        if is_4104 and int(r.get("level") or 0) == 3:  # PowerShell's own keyword scan
            if not hits:
                if not CMDLETIZATION.search(r["_text"]):
                    autoflag_only.append(idx)
                continue
            hits.add((PS_AUTOFLAG, "T1059.001"))
        if not hits:
            continue
        sbid = str(data_get(r, "ScriptBlockId") or "") if is_4104 else ""
        sig = part1_sig.get(sbid) or (f"sb:{sbid}" if sbid and str(data_get(r, "MessageNumber") or "1") != "1"
                                      else None)
        if sig is None:
            risky = {h[0] for h in hits} & (PS_STRONG | {"download cradle"})
            shape = None if is_4104 or risky else _cmd_shape(r["_text"])
            sig = f"cmd:{shape}" if shape else _text_sig(r["_text"])
        g = groups.setdefault(sig, {"rows": [], "hits": set(), "text": r["_text"], "variants": set(),
                                    "shape": sig[4:] if sig.startswith("cmd:") else None, "marks": {}})
        g["rows"].append(idx)
        g["hits"].update(hits)
        g["variants"].add(_text_sig(r["_text"]))
        for name, _, rx in found:
            if g["marks"].get(name) is None:
                g["marks"][name] = indicator(name, rx, r["_text"])["match"]
        if (PS_AUTOFLAG, "T1059.001") in hits:
            g["marks"].setdefault(PS_AUTOFLAG, None)
    out = []
    for g in groups.values():
        rows = ev.loc[g["rows"]]
        names = {h[0] for h in g["hits"]}
        tids = sorted({h[1] for h in g["hits"]} | {"T1059.001"})
        sev = _ps_severity(names)
        t0, t1 = span(rows)
        shown = sorted(names - {PS_AUTOFLAG}) + ([PS_AUTOFLAG] if PS_AUTOFLAG in names else [])
        out.append(Finding(
            rule="suspicious_powershell", title="Suspicious PowerShell: " + ", ".join(shown[:3]), severity=sev,
            category="scripting", entity=g["shape"] or g["text"][:160].replace("\n", " "), attack=tids,
            score=score(sev, in_detection=t0 >= ctx.baseline_end, indicators=len(names)),
            why=(f"PowerShell ran {'once' if len(rows) == 1 else f'{len(rows)} times'} using "
                 + ", ".join(PS_PLAIN.get(n, n) for n in shown) + "."
                 + (f" {len(g['variants'])} distinct command lines of the same shape." if len(g["variants"]) > 1 else "")),
            t_start=t0, t_end=t1, count=len(rows), evidence=evidence_from(rows),
            indicators=[{"name": n, "match": g["marks"].get(n)} for n in shown],
        ))
    if autoflag_only:
        rows = ev.loc[autoflag_only]
        t0, t1 = span(rows)
        out.append(Finding(
            rule="powershell_autoflagged", title=f"{len(rows)} script blocks flagged by PowerShell's keyword scan",
            severity="info", category="scripting", entity="(multiple)", attack=["T1059.001"],
            score=score("info", in_detection=t0 >= ctx.baseline_end),
            why=("PowerShell logs a script block as a warning (4104) when it contains keywords it considers risky. "
                 "None of these matched windanal's own indicators; review the evidence if the scripts are unfamiliar."),
            t_start=t0, t_end=t1, count=len(rows), evidence=evidence_from(rows),
        ))
    return out


@dataclass(frozen=True)
class Lolbin:
    image: str
    args: re.Pattern[str]
    attack: str
    severity: str
    what: str


def _lb(image: str, rx: str, attack: str, sev: str, what: str) -> Lolbin:
    return Lolbin(image, re.compile(rx, re.I), attack, sev, what)


LOLBINS = [
    _lb("certutil.exe", r"(-urlcache|-verifyctl|-decode|-encode|https?://)", "T1105", "high", "download/decode with certutil"),
    _lb("mshta.exe", r"(https?://|javascript:|vbscript:)", "T1218.005", "high", "remote/script mshta"),
    _lb("regsvr32.exe", r"(/i:\s*https?|scrobj\.dll|\.sct\b)", "T1218.010", "high", "regsvr32 scriptlet (Squiblydoo)"),
    _lb("rundll32.exe", r"(javascript:|https?://|url\.dll,|zipfldr\.dll,|advpack\.dll,|pcwutl\.dll)",
        "T1218.011", "high", "proxy execution via rundll32"),
    _lb("rundll32.exe", r"comsvcs(\.dll)?[, ]+#?\s*(24|minidump)", "T1003.001", "high", "LSASS dump via comsvcs MiniDump"),
    _lb("bitsadmin.exe", r"(/transfer|/addfile|/setnotifycmdline)", "T1197", "high", "BITS job via bitsadmin"),
    _lb("wmic.exe", r"(process\s+call\s+create|/node:)", "T1047", "medium", "remote/process creation via WMIC"),
    _lb("wmic.exe", r"shadowcopy\s+delete", "T1490", "high", "shadow copies deleted via WMIC"),
    _lb("vssadmin.exe", r"(delete\s+shadows|resize\s+shadowstorage)", "T1490", "high", "shadow copies deleted"),
    _lb("wbadmin.exe", r"delete\s+(catalog|systemstatebackup|backup)", "T1490", "high", "backups deleted"),
    _lb("bcdedit.exe", r"(recoveryenabled\s+no|bootstatuspolicy\s+ignoreallfailures)", "T1490", "high", "recovery disabled"),
    _lb("wevtutil.exe", r"\s(cl|clear-log)\s", "T1070.001", "high", "event log cleared via wevtutil"),
    _lb("netsh.exe", r"(advfirewall\s+set\s+\S+\s+state\s+off|firewall\s+set\s+opmode\s+disable)", "T1562.004", "high",
        "firewall disabled via netsh"),
    _lb("netsh.exe", r"(firewall\s+add\s+(allowedprogram|portopening)|advfirewall\s+firewall\s+add\s+rule|interface\s+portproxy)",
        "T1562.004", "medium", "firewall rule/portproxy via netsh"),
    _lb("net.exe", r"(user\s+\S+\s+\S+\s+/add|localgroup\s+administrators\s+\S+\s+/add)", "T1136.001", "high",
        "account/admin added via net"),
    _lb("net1.exe", r"(user\s+\S+\s+\S+\s+/add|localgroup\s+administrators\s+\S+\s+/add)", "T1136.001", "high",
        "account/admin added via net1"),
    _lb("schtasks.exe", r"/create", "T1053.005", "medium", "task created via schtasks"),
    _lb("sc.exe", r"\b(create|config)\b.*binpath", "T1543.003", "medium", "service created/changed via sc"),
    _lb("reg.exe", r"add\s+.*\\(run|runonce|winlogon|image file execution options)\b", "T1547.001", "medium",
        "autostart registry key set via reg"),
    _lb("reg.exe", r"save\s+hklm\\(sam|security|system)\b", "T1003.002", "high", "registry hive dump"),
    _lb("msiexec.exe", r"/(i|package)\s*https?://", "T1218.007", "medium", "remote MSI install"),
    _lb("procdump.exe", r"lsass", "T1003.001", "high", "LSASS memory dump"),
    _lb("procdump64.exe", r"lsass", "T1003.001", "high", "LSASS memory dump"),
    _lb("cmstp.exe", r"/s\b", "T1218.003", "medium", "CMSTP proxy execution"),
]


def lolbins(ctx: AnalysisContext) -> list[Finding]:
    procs = with_tag(active(ctx), "process_start")
    if procs.empty or "cmdline" not in procs.columns:
        return []
    p = procs[procs["cmdline"].notna()]
    out = []
    for lb in LOLBINS:
        name = p["image_name"].astype("string").str.lower() if "image_name" in p.columns else pd.Series("", index=p.index)
        sel = p[(name == lb.image) | p["cmdline"].str.lower().str.contains(re.escape(lb.image), regex=True, na=False)]
        if sel.empty:
            continue
        sel = sel[sel["cmdline"].map(lambda c, rx=lb.args: bool(rx.search(" " + str(c) + " ")))]
        for cmd, grp in sel.groupby(sel["cmdline"].str.slice(0, 300)):
            t0, t1 = span(grp)
            out.append(Finding(
                rule="lolbin", title=f"LOLBin abuse: {lb.what}", severity=lb.severity, category="process",
                entity=str(cmd)[:160], attack=[lb.attack],
                score=score(lb.severity, in_detection=t0 >= ctx.baseline_end),
                why=f"{lb.image} ran with suspicious arguments ({lb.what}) {len(grp)} time(s).",
                t_start=t0, t_end=t1, count=len(grp), evidence=evidence_from(grp),
                indicators=[{"name": "LOLBin", "match": lb.image}, indicator(lb.what, lb.args, " " + str(cmd) + " ")],
            ))
    return out


def office_spawns_shell(ctx: AnalysisContext) -> list[Finding]:
    procs = with_tag(active(ctx), "process_start")
    if procs.empty or "parent_name" not in procs.columns:
        return []
    par = procs["parent_name"].astype("string").str.lower()
    img = procs["image_name"].astype("string").str.lower()
    sel = procs[par.isin(OFFICE) & img.isin(SHELLS)]
    out = []
    for (pa, ch), grp in sel.groupby([par[sel.index], img[sel.index]]):
        t0, t1 = span(grp)
        out.append(Finding(
            rule="office_spawns_shell", title=f"Office app spawned a shell: {pa} → {ch}", severity="high",
            category="process", entity=f"{pa} → {ch}", attack=["T1566.001", "T1204.002"],
            score=score("high", in_detection=t0 >= ctx.baseline_end, indicators=2),
            why=f"{pa} launched {ch} {len(grp)} time(s); typical of malicious documents/macros.",
            t_start=t0, t_end=t1, count=len(grp), evidence=evidence_from(grp),
            indicators=[{"name": "Office parent", "match": str(pa)}, {"name": "shell / LOLBin child", "match": str(ch)}],
        ))
    return out


# =============================================================================================
# health / devices / software
# =============================================================================================
def health(ctx: AnalysisContext) -> list[Finding]:
    ev = active(ctx)
    out = []
    bc = with_tag(ev, "bugcheck")
    for _, r in bc.iterrows():
        code = data_get(r, "param1", "BugcheckCode", "_1")
        out.append(Finding(
            rule="bugcheck", title="System crash (blue screen)", severity="medium", category="health",
            entity=str(code) if code else "bugcheck", score=score("medium", in_detection=r["ts_utc"] >= ctx.baseline_end),
            why=f"Bugcheck recorded{f' (code {code})' if code else ''}; recurring crashes can indicate faulty drivers/hardware "
                "or kernel tampering.",
            t_start=r["ts_utc"], t_end=r["ts_utc"], evidence=evidence_from(r.to_frame().T),
        ))
    us = with_tag(ev, "unexpected_shutdown").sort_values("ts_utc")
    if not us.empty:
        # cluster within 24 h
        cluster: list[int] = []
        last = None
        clusters = []
        for idx, t in us["ts_utc"].items():
            if last is not None and t - last > pd.Timedelta(hours=24):
                clusters.append(cluster)
                cluster = []
            cluster.append(idx)
            last = t
        clusters.append(cluster)
        for c in clusters:
            rows = us.loc[c]
            sev = "medium" if len(rows) >= 2 else "low"
            t0, t1 = span(rows)
            out.append(Finding(
                rule="unexpected_shutdown", title="Unexpected shutdown(s)", severity=sev, category="health",
                entity=f"{len(rows)} event(s)", score=score(sev, in_detection=t0 >= ctx.baseline_end, extra=len(rows)),
                why=f"{len(rows)} unexpected shutdown/power-loss event(s) within 24 h.",
                t_start=t0, t_end=t1, count=len(rows), evidence=evidence_from(rows),
            ))
    # new error sources: providers with critical/error events in the detection window but none in baseline
    errs = ev[ev["level"].isin([1, 2])]
    if not errs.empty:
        base = set(errs.loc[errs["ts_utc"] < ctx.baseline_end, "provider"])
        det = covered(ctx, errs[(errs["ts_utc"] >= ctx.baseline_end) & ~errs["provider"].isin(base)])
        for prov, grp in det.groupby("provider"):
            sev = "low" if len(grp) >= 5 else "info"
            t0, t1 = span(grp)
            top = grp["event_id"].value_counts().head(3)
            out.append(Finding(
                rule="new_error_source", title=f"New source of errors: {prov}", severity=sev, category="health",
                entity=str(prov), score=score(sev, in_detection=True, extra=min(10, len(grp) / 5)),
                why=f"{len(grp)} error/critical event(s) from {prov} in the detection window and none in the baseline days "
                    f"(top ids: {', '.join(f'{i}×{n}' for i, n in top.items())}).",
                t_start=t0, t_end=t1, count=len(grp), evidence=evidence_from(grp),
            ))
    # apps that started crashing
    cr = with_tag(ev, "app_crash", "app_hang")
    if not cr.empty and "app" in cr.columns:
        base = set(cr.loc[cr["ts_utc"] < ctx.baseline_end, "app"].dropna().str.lower())
        det = covered(ctx, cr[(cr["ts_utc"] >= ctx.baseline_end) & cr["app"].notna()])
        for app, grp in det.groupby(det["app"].str.lower()):
            if app in base or len(grp) < 3:
                continue
            t0, t1 = span(grp)
            out.append(Finding(
                rule="new_crashing_app", title=f"Application started crashing: {app}", severity="low", category="health",
                entity=app, score=score("low", in_detection=True, extra=min(10, len(grp))),
                why=f"{app} crashed/hung {len(grp)} time(s) in the detection window and never in the baseline days.",
                t_start=t0, t_end=t1, count=len(grp), evidence=evidence_from(grp),
            ))
    return out


USB_STORAGE_RE = re.compile(r"(?i)usbstor|disk&ven|removable")
# Volume shadow copies (backups, restore points) appear as new devices with a new number every time.
NOT_HARDWARE_RE = re.compile(r"(?i)^storage\\volumesnapshot\\")
DEVICE_BURST_GAP_MIN = 15
DEVICE_BURST_MIN = 3


def _device_bursts(firsts: pd.Series) -> tuple[list[str], list[list[str]]]:
    """Split devices (name -> first seen, sorted) into singles and bursts of >= DEVICE_BURST_MIN devices first
    seen at most DEVICE_BURST_GAP_MIN apart. USB storage is always reported on its own."""
    groups: list[list[str]] = []
    last = None
    usb = [str(n) for n in firsts.index if USB_STORAGE_RE.search(str(n))]
    for name, t in firsts.items():
        if str(name) in usb:
            continue
        if groups and last is not None and t - last <= pd.Timedelta(minutes=DEVICE_BURST_GAP_MIN):
            groups[-1].append(str(name))
        else:
            groups.append([str(name)])
        last = t
    singles = usb + [n for g in groups if len(g) < DEVICE_BURST_MIN for n in g]
    return singles, [g for g in groups if len(g) >= DEVICE_BURST_MIN]


def devices_and_drivers(ctx: AnalysisContext) -> list[Finding]:
    ev = active(ctx)
    out = []
    dev = with_tag(ev, "device_connect")
    if not dev.empty and "device" in dev.columns:
        d = dev[dev["device"].notna() & ~dev["device"].astype("string").str.contains(NOT_HARDWARE_RE, na=False)]
        base = set(d.loc[d["ts_utc"] < ctx.baseline_end, "device"])
        new = covered(ctx, d[(d["ts_utc"] >= ctx.baseline_end) & ~d["device"].isin(base)])
        firsts = new.groupby("device")["ts_utc"].min().sort_values()
        singles, bursts = _device_bursts(firsts)
        for name in singles:
            grp = new[new["device"] == name]
            usb_storage = bool(USB_STORAGE_RE.search(str(name)))
            sev = "low" if usb_storage else "info"
            t0, t1 = span(grp)
            out.append(Finding(
                rule="new_device", title="New device connected" + (" (USB storage)" if usb_storage else ""),
                severity=sev, category="device", entity=str(name)[:160],
                attack=["T1052.001"] if usb_storage else ["T1200"], score=score(sev, in_detection=True),
                why=f"Device '{str(name)[:160]}' first connected in the detection window.",
                t_start=t0, t_end=t1, count=len(grp), evidence=evidence_from(grp),
            ))
        for names in bursts:
            grp = new[new["device"].isin(names)]
            t0, t1 = span(grp)
            shown = ", ".join(str(n)[:60] for n in names[:5]) + (" …" if len(names) > 5 else "")
            out.append(Finding(
                rule="new_device", title=f"{len(names)} new devices appeared together", severity="info",
                category="device", entity=f"{str(names[0])[:120]} (+{len(names) - 1} more)", attack=["T1200"],
                score=score("info", in_detection=True),
                why=(f"{len(names)} devices were first seen within {DEVICE_BURST_GAP_MIN} min of each other "
                     f"({t0:%Y-%m-%d %H:%M}–{t1:%H:%M} UTC), as happens when a driver or Windows update "
                     f"re-enumerates hardware: {shown}."),
                t_start=t0, t_end=t1, count=len(grp), evidence=evidence_from(grp),
            ))
    drv = with_tag(ev, "driver_install")
    for _, r in drv[drv["ts_utc"] >= ctx.baseline_end].iterrows() if not drv.empty else []:
        out.append(Finding(
            rule="driver_install", title="Driver installed", severity="low", category="software",
            entity=str(first_non_null([r.get("device"), r.get("app"), r.get("file_path")]) or r["provider"]),
            attack=["T1543.003"], score=score("low", in_detection=True),
            why="A driver was installed in the detection window; verify it is expected.",
            t_start=r["ts_utc"], t_end=r["ts_utc"], evidence=evidence_from(r.to_frame().T),
        ))
    return out
