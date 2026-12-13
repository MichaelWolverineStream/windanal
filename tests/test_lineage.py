"""Process lineage (windanal/features/lineage.py): linking, PID reuse, twin merge, inferred parents, focus."""

from __future__ import annotations

import json
from types import SimpleNamespace

import pandas as pd

from windanal.context import Evidence, Finding
from windanal.features.lineage import SYSMON_CHANNEL, Lineage, build_process_trees

T0 = pd.Timestamp("2026-12-12T10:00:00Z")


def _row(ch, rid, minute, eid, data, pid=4):
    return {"channel": ch, "record_id": rid, "ts_utc": T0 + pd.Timedelta(minutes=minute), "event_id": eid,
            "data_json": json.dumps(data), "pid": pid}


def sysmon(rid, minute, guid, pguid, pid, ppid, image, parent_image, cmd=None):
    return _row(SYSMON_CHANNEL, rid, minute, 1, {"ProcessGuid": guid, "ParentProcessGuid": pguid, "ProcessId": str(pid),
                                                 "ParentProcessId": str(ppid), "Image": image, "ParentImage": parent_image,
                                                 "CommandLine": cmd or image, "User": "PC\\alice", "IntegrityLevel": "Medium"})


def sec4688(rid, minute, pid, ppid, image, parent_image, cmd=None):
    return _row("Security", rid, minute, 4688, {"NewProcessId": hex(pid), "ProcessId": hex(ppid), "NewProcessName": image,
                                                "ParentProcessName": parent_image, "CommandLine": cmd or image,
                                                "SubjectUserName": "alice", "SubjectDomainName": "PC", "TargetUserName": None,
                                                "MandatoryLabel": "S-1-16-12288"})


def frame(rows):
    return pd.DataFrame(rows).sort_values("ts_utc", kind="stable").reset_index(drop=True)


PS_EXE = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"


def test_sysmon_guid_chain_twin_merge_and_inferred_root():
    ev = frame([
        sysmon(1, 0, "{A}", "{X}", 100, 50, r"C:\Windows\explorer.exe", r"C:\Windows\System32\userinit.exe"),
        sysmon(2, 1, "{B}", "{A}", 200, 100, r"C:\Windows\System32\cmd.exe", r"C:\Windows\explorer.exe"),
        sec4688(10, 1, 200, 100, r"C:\Windows\System32\cmd.exe", r"C:\Windows\explorer.exe"),  # same start as Sysmon #2
        sysmon(3, 2, "{C}", "{B}", 300, 200, PS_EXE, r"C:\Windows\System32\cmd.exe", "powershell -enc AAAA"),
    ])
    lin = Lineage(ev)
    assert lin.by_key[f"{SYSMON_CHANNEL}#2"] is lin.by_key["Security#10"], "4688 twin merges into the Sysmon node"
    tree = lin.tree(lin.focus_for(ev[ev["record_id"] == 3]))
    imgs = [n["image"].split("\\")[-1] for n in tree["nodes"]]
    assert imgs == ["userinit.exe", "explorer.exe", "cmd.exe", "powershell.exe"]
    root, explorer, cmd, ps = tree["nodes"]
    assert root["source"] == "inferred" and root["key"] is None and root["parent"] is None
    assert explorer["parent"] == root["id"] and cmd["parent"] == explorer["id"] and ps["parent"] == cmd["id"]
    assert ps["focus"] and not cmd["focus"] and ps["cmdline"] == "powershell -enc AAAA" and ps["user"] == "PC\\alice"


def test_security_4688_pid_reuse_picks_latest_matching_parent():
    ev = frame([
        sec4688(1, 0, 0x100, 0x10, r"C:\a.exe", r"C:\Windows\explorer.exe"),
        sec4688(2, 5, 0x200, 0x100, r"C:\child1.exe", r"C:\a.exe"),
        sec4688(3, 10, 0x100, 0x10, r"C:\b.exe", r"C:\Windows\explorer.exe"),  # PID 0x100 reused
        sec4688(4, 15, 0x300, 0x100, r"C:\child2.exe", r"C:\b.exe"),
        sec4688(5, 20, 0x400, 0x100, r"C:\child3.exe", r"C:\a.exe"),  # parent image says a.exe: not the latest 0x100
    ])
    lin = Lineage(ev)
    parent = {p.image: (lin.parent[p.id].image if lin.parent.get(p.id) else None) for p in lin.procs if p.key}
    assert parent[r"C:\child1.exe"] == r"C:\a.exe"
    assert parent[r"C:\child2.exe"] == r"C:\b.exe"
    assert parent[r"C:\child3.exe"] == r"C:\a.exe"
    node = lin.by_key["Security#4"]
    assert node.integrity == "High" and node.user == "PC\\alice" and node.pid == 0x300
    raw = frame([_row("Security", 1, 0, 4688, {"NewProcessId": "0x10", "ProcessId": "0x4", "NewProcessName": r"C:\x.exe",
                                               "SubjectUserName": "alice", "SubjectDomainName": "PC",
                                               "TargetUserName": "-", "TargetDomainName": "-"})])
    assert Lineage(raw).by_key["Security#1"].user == "PC\\alice", "'-' target falls back to the subject"


def test_build_process_trees_focus_from_powershell_pid_and_descendants():
    ev = frame([
        sec4688(1, 0, 0x500, 0x10, r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", r"C:\Windows\explorer.exe"),
        sec4688(2, 2, 0x600, 0x500, r"C:\Users\Public\x.exe", r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"),
        sec4688(3, 3, 0x700, 0x600, r"C:\Windows\System32\cmd.exe", r"C:\Users\Public\x.exe"),
        _row("Microsoft-Windows-PowerShell/Operational", 9, 1, 4104, {"ScriptBlockText": "iex x"}, pid=0x500),
        _row("System", 7, 1, 7045, {"ServiceName": "s"}),
    ])
    ctx = SimpleNamespace(events=ev)
    fs = [Finding(rule="suspicious_powershell", title="t", severity="high", score=80, category="scripting", why="w", id="F0001",
                  evidence=[Evidence("event", "Microsoft-Windows-PowerShell/Operational#9")]),
          Finding(rule="new_service", title="t", severity="low", score=20, category="service", why="w", id="F0002",
                  evidence=[Evidence("event", "System#7")])]
    trees = build_process_trees(ctx, fs)
    assert set(trees) == {"F0001"}, "a service install points at no process"
    nodes = trees["F0001"]["nodes"]
    names = [n["image"].split("\\")[-1] for n in nodes]
    assert names == ["explorer.exe", "powershell.exe", "x.exe", "cmd.exe"]
    assert [n["focus"] for n in nodes] == [False, True, False, False]
    assert trees["F0001"]["truncated"] is False
