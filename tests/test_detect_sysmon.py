"""Sysmon-specific detections (windanal.detect.rules.sysmon, Sysmon WMI events, Sysmon service stop)."""

from __future__ import annotations

from detect_helpers import BASE, DET, by_rule, ev, make_ctx

from windanal.detect import rules

SM = "Microsoft-Windows-Sysmon"
SM_CH = "Microsoft-Windows-Sysmon/Operational"


def sm(ts, eid, data):
    return ev(ts, SM_CH, SM, eid, data)


def test_catalog_maps_sysmon_events():
    ctx = make_ctx([
        sm(DET, 6, {"ImageLoaded": r"C:\Drivers\x.sys", "Signed": "true", "SignatureStatus": "Valid", "Signature": "ACME"}),
        sm(DET, 8, {"SourceImage": r"C:\a\inj.exe", "TargetImage": r"C:\Windows\explorer.exe", "StartModule": "-"}),
        sm(DET, 13, {"EventType": "SetValue", "Image": r"C:\a\b.exe",
                     "TargetObject": r"HKU\S\Software\Microsoft\Windows\CurrentVersion\Run\x", "Details": "c:\\a\\b.exe"}),
        sm(DET, 20, {"Operation": "Created", "Name": "Evil", "Type": "Command Line", "Destination": "cmd /c calc"}),
    ])
    e = ctx.events.set_index("event_id")
    assert e.loc[6, "catalog_id"] == "sysmon-6-driver-loaded" and e.loc[6, "status"] == "Valid"
    assert e.loc[8, "file_path"] == r"C:\Windows\explorer.exe" and e.loc[8, "severity"] == "medium"
    assert e.loc[13, "query"].endswith(r"\Run\x") and e.loc[13, "category"] == "persistence"
    assert "wmi_persistence" in list(e.loc[20, "tags"]) and e.loc[20, "cmdline"] == "cmd /c calc"


def test_unsigned_driver_is_high_and_signed_driver_is_quiet():
    ctx = make_ctx([
        sm(DET, 6, {"ImageLoaded": r"C:\Drivers\ok.sys", "Signed": "true", "SignatureStatus": "Valid"}),
        sm(DET, 6, {"ImageLoaded": r"C:\Drivers\bad.sys", "Signed": "false", "SignatureStatus": "Unavailable"}),
        sm(DET, 6, {"ImageLoaded": r"C:\Drivers\bad.sys", "Signed": "false", "SignatureStatus": "Unavailable"}),
    ])
    (f,) = by_rule(rules.sysmon(ctx), "unsigned_driver")
    assert (f.severity, f.entity, f.count) == ("high", r"C:\Drivers\bad.sys", 2)
    assert "Unavailable" in f.why


def test_remote_threads_grouped_by_source_and_target():
    t = {"SourceImage": r"C:\Tools\inj.exe", "TargetImage": r"C:\Windows\explorer.exe", "StartModule": "-"}
    out = by_rule(rules.sysmon(make_ctx([sm(DET, 8, t), sm(DET, 8, t)])), "remote_thread")
    assert [(f.entity, f.severity, f.count) for f in out] == [("inj.exe -> explorer.exe", "medium", 2)]


def test_tool_named_pipes():
    events = [
        sm(DET, 17, {"EventType": "CreatePipe", "PipeName": r"\PAExec-4242-WS01", "Image": r"C:\Windows\x.exe"}),
        sm(DET, 18, {"EventType": "ConnectPipe", "PipeName": r"\svcctl", "Image": r"C:\Windows\y.exe"}),
        sm(DET, 17, {"EventType": "CreatePipe", "PipeName": r"\mojo.1234.5678", "Image": r"C:\chrome.exe"}),
    ]
    out = {f.entity: f.severity for f in by_rule(rules.sysmon(make_ctx(events)), "tool_named_pipe")}
    assert out == {r"\PAExec-4242-WS01": "high", r"\svcctl": "medium"}


def test_sysmon_config_change_is_low():
    (f,) = by_rule(rules.sysmon(make_ctx([sm(DET, 16, {"Configuration": r"C:\cfg\sysmon.xml"})])),
                   "sysmon_config_change")
    assert f.severity == "low" and f.entity == r"C:\cfg\sysmon.xml"


def test_sysmon_wmi_consumer_one_finding_per_consumer():
    events = [
        sm(DET, 20, {"Operation": "Created", "Name": "Updater", "Type": "Command Line",
                     "Destination": r"powershell -w hidden -f C:\x.ps1"}),
        sm(DET, 21, {"Operation": "Created", "Consumer": 'CommandLineEventConsumer.Name="Updater"',
                     "Filter": '__EventFilter.Name="Updater"'}),
        sm(DET, 20, {"Operation": "Created", "Name": "SCM Event Log Consumer", "Type": "Log File"}),  # Windows' own
        sm(DET, 20, {"Operation": "Deleted", "Name": "OldThing", "Type": "Script"}),
    ]
    out = {f.entity: f for f in by_rule(rules.wmi_persistence(make_ctx(events)), "wmi_persistence")}
    assert set(out) == {"Updater", "OldThing"}
    assert out["Updater"].severity == "high" and out["Updater"].count == 2 and "C:\\x.ps1" in out["Updater"].why
    assert out["OldThing"].severity == "low"


def test_sysmon_stop_outside_shutdown():
    stop = sm(DET, 4, {"State": "Stopped", "Version": "15.3"})
    (f,) = rules.eventlog_stopped(make_ctx([stop]))
    assert f.entity == SM_CH and f.why.startswith("Sysmon stopped")
    started = sm(DET, 4, {"State": "Started", "Version": "15.3"})
    assert rules.eventlog_stopped(make_ctx([started])) == []


def test_no_sysmon_no_findings():
    assert rules.sysmon(make_ctx([ev(BASE, "System", "EventLog", 6005)])) == []
