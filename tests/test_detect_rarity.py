"""windanal.detect.rarity (+ baseline-coverage behaviour of the other first-seen detectors)."""

from __future__ import annotations

import ipaddress

import pytest
from detect_helpers import BASE, DET, by_rule, ev, logon, make_ctx, proc, sig_item, snap

from windanal.allowlist import Allowlist
from windanal.detect import rarity, rules

EXPLORER = r"C:\Windows\explorer.exe"
SYSCH = "System"
BITS = "Microsoft-Windows-Bits-Client"
BITS_CH = "Microsoft-Windows-Bits-Client/Operational"
DNS = "Microsoft-Windows-DNS-Client"
DNS_CH = "Microsoft-Windows-DNS-Client/Operational"
WMI = "Microsoft-Windows-WMI-Activity"


# ---------------------------------------------------------------------------------------------
# first_seen_programs
# ---------------------------------------------------------------------------------------------
def test_first_seen_program_grading():
    temp = r"C:\Users\bob\AppData\Local\Temp\evil.exe"
    temp2 = r"C:\Users\bob\AppData\Local\Temp\meh.exe"
    odd = r"D:\tools\new.exe"
    odd_unsigned = r"D:\tools\raw.exe"
    sysbin = r"C:\Program Files\Vendor\update.exe"
    events = [proc(BASE, r"C:\Program Files\Old\old.exe"), proc(DET, r"C:\Program Files\Old\old.exe"),
              *[proc(DET, p) for p in (temp, temp2, odd, odd_unsigned, sysbin)]]
    sigs = snap(sig_item(temp, "NotSigned"), sig_item(odd_unsigned, "NotSigned"), sig_item(sysbin, "Valid"))
    out = rarity.first_seen_programs(make_ctx(events, snapshots={"signatures": sigs}))
    got = {f.entity.rsplit("\\", 1)[-1] if f.entity != "(multiple)" else "(multiple)": (f.rule, f.severity) for f in out}
    assert got == {
        "evil.exe": ("exec_from_user_writable", "high"),  # user-writable + unsigned
        "meh.exe": ("exec_from_user_writable", "medium"),  # user-writable, signature unknown
        "new.exe": ("first_seen_program", "low"),
        "raw.exe": ("first_seen_program", "medium"),  # unsigned
        "(multiple)": ("first_seen_program", "info"),  # signed system-folder programs are rolled up
    }


def test_first_seen_program_old_programs_and_version_changes_are_quiet():
    events = [proc(BASE, r"C:\Users\bob\AppData\Local\App\1.2.3\app.exe"), proc(BASE, r"D:\x\old.exe"),
              proc(DET, r"C:\Users\bob\AppData\Local\App\1.2.4\app.exe"), proc(DET, r"D:\x\old.exe")]
    assert rarity.first_seen_programs(make_ctx(events)) == []


def test_first_seen_program_ignores_log_without_baseline_coverage():
    only_detection = [proc(DET, r"D:\tools\new.exe")]
    assert rarity.first_seen_programs(make_ctx(only_detection)) == []
    assert len(rarity.first_seen_programs(make_ctx(only_detection, oldest={"Security": BASE}))) == 1


# ---------------------------------------------------------------------------------------------
# first_seen_parent_child
# ---------------------------------------------------------------------------------------------
def test_first_seen_parent_child():
    events = [proc(BASE, r"C:\Windows\System32\notepad.exe", parent=EXPLORER),
              proc(DET, r"C:\Windows\System32\notepad.exe", parent=EXPLORER),  # known chain
              proc(DET, r"C:\Windows\System32\cmd.exe", parent=r"C:\Program Files\Office\WINWORD.EXE"),  # new, shell
              proc(DET, r"C:\Windows\System32\calc.exe", parent=EXPLORER),  # new, harmless
              proc(DET, r"C:\Windows\System32\mspaint.exe", parent=EXPLORER)]
    out = rarity.first_seen_parent_child(make_ctx(events))
    by_title = {f.entity: f for f in out}
    assert by_title["winword.exe → cmd.exe"].severity == "medium"
    rolled = by_title["(multiple)"]
    assert rolled.severity == "info" and rolled.count == 2
    assert len(out) == 2


def test_first_seen_parent_child_needs_a_baseline():
    assert rarity.first_seen_parent_child(make_ctx([proc(DET, r"C:\Windows\System32\cmd.exe", parent=EXPLORER)])) == []


# ---------------------------------------------------------------------------------------------
# new_remote_sources
# ---------------------------------------------------------------------------------------------
KNOWN = logon(BASE, ip="192.168.1.10")  # baseline logon: gives the Security log a baseline


@pytest.mark.parametrize(("ip", "kw", "severity"), [
    ("203.0.113.9", {}, "high"),  # public + success
    ("192.168.1.77", {}, "medium"),  # private + success
    ("192.168.1.77", {"ok": False}, "low"),  # failures only
    ("192.168.1.77", {"logon_type": "10"}, "high"),  # RDP + success
    ("2001:db8::5", {}, "high"),
])
def test_new_remote_source_grading(ip, kw, severity):
    (f,) = rarity.new_remote_sources(make_ctx([KNOWN, logon(DET, ip=ip, **kw)]))
    assert f.rule == "new_remote_source" and f.entity == ip and f.severity == severity


def test_new_remote_source_skips_known_and_local_addresses():
    events = [KNOWN, logon(DET, ip="192.168.1.10"), logon(DET, ip="127.0.0.1"), logon(DET, ip="-"), logon(DET, ip=None)]
    assert rarity.new_remote_sources(make_ctx(events)) == []


def test_new_remote_source_allowlisted_cidr():
    al = Allowlist(src_nets=[ipaddress.ip_network("203.0.113.0/24")])
    assert rarity.new_remote_sources(make_ctx([KNOWN, logon(DET, ip="203.0.113.9")], allowlist=al)) == []


# ---------------------------------------------------------------------------------------------
# new_destinations / DGA
# ---------------------------------------------------------------------------------------------
def _bits(ts: str, url: str):
    return ev(ts, BITS_CH, BITS, 59, {"name": "job", "url": url})


def _dns(ts: str, name: str):
    return ev(ts, DNS_CH, DNS, 3008, {"QueryName": name})


def test_new_destination_grading_and_exclusions():
    events = [_bits(BASE, "http://seen.example/a"), _bits(DET, "http://seen.example/b"),  # known host
              _bits(DET, "http://198.51.100.20/payload"),  # raw IP
              _bits(DET, "http://download.windowsupdate.com/x.cab"),  # Microsoft update host
              _bits(DET, "http://cdn.newhost.example/y.bin")]  # BITS, plain host
    out = rarity.new_destinations(make_ctx(events))
    assert {f.entity: f.severity for f in out} == {"198.51.100.20": "medium", "cdn.newhost.example": "low"}
    assert all(f.rule == "new_destination" for f in out)


def test_winrm_resource_uris_are_not_destinations():
    ch, prov = "Microsoft-Windows-WinRM/Operational", "Microsoft-Windows-WinRM"
    events = [ev(BASE, ch, prov, 145, {"operationName": "Enumeration", "resourceUri": "http://schemas.example/old/"}),
              ev(DET, ch, prov, 145, {"operationName": "Enumeration", "resourceUri": "http://schemas.microsoft.com/wbem/wsman/1/config/"}),
              ev(DET, ch, prov, 91, {"resourceUri": "http://schemas.microsoft.com/powershell/Microsoft.PowerShell"})]
    ctx = make_ctx(events)
    assert rarity.new_destinations(ctx) == []
    assert ctx.events["url"].isna().all() and ctx.events["query"].notna().all()


def test_new_destination_non_bits_host_is_info():
    # only BITS carries URLs in today's catalog; other url sources are graded info
    ch, prov = "Microsoft-Windows-Example/Operational", "Microsoft-Windows-Example"
    ctx = make_ctx([ev(BASE, ch, prov, 1), ev(DET, ch, prov, 1)])
    ctx.events["url"] = ["http://old.example/a", "http://new.example/b"]
    out = rarity.new_destinations(ctx)
    assert [(f.entity, f.severity) for f in out] == [("new.example", "info")]


def test_dga_check_only_for_dns_rows_with_valid_hostnames():
    dga = "x8k2jq9z4mw7p1.com"
    events = [_dns(BASE, "www.example.com"),
              _dns(DET, dga),  # fires
              _dns(DET, "www.example.com"),  # known, low entropy
              _dns(DET, "averyverylonglabelnamehere.com"),  # long but no digits
              _dns(DET, "a1b2.example.com"),  # digits but short label
              _dns(DET, r"C:\x8k2jq9z4mw7p1\evil.exe")]  # not a host name
    out = rarity.new_destinations(make_ctx(events, oldest={"Microsoft-Windows-DNS-Client/Operational": BASE}))
    (f,) = by_rule(out, "dga_like_domain")
    assert f.entity == dga and f.severity == "low" and f.attack == ["T1568.002"]
    assert len(out) == 1


def test_wmi_5858_operation_never_produces_dga_like_domain():
    wmi = ev(DET, "Microsoft-Windows-WMI-Activity/Operational", WMI, 5858,
             {"Operation": "x8k2jq9z4mw7p1.example.com", "ResultCode": "0x80041010", "ClientMachine": "H"})
    ctx = make_ctx([wmi], oldest={"Microsoft-Windows-WMI-Activity/Operational": BASE})
    assert "query" in ctx.events.columns and ctx.events["query"].notna().all()  # the Operation did land in `query`
    assert rarity.new_destinations(ctx) == []


def test_dga_known_domain_in_baseline_is_not_reported():
    dga = "x8k2jq9z4mw7p1.com"
    assert rarity.new_destinations(make_ctx([_dns(BASE, dga), _dns(DET, dga)])) == []


# ---------------------------------------------------------------------------------------------
# new_networks
# ---------------------------------------------------------------------------------------------
def _wlan(ts: str, ssid: str):
    return ev(ts, "Microsoft-Windows-WLAN-AutoConfig/Operational", "Microsoft-Windows-WLAN-AutoConfig", 8001, {"SSID": ssid})


def test_new_networks_ignore_placeholders_and_known_names():
    events = [_wlan(BASE, "Home"), _wlan(DET, "Home"), _wlan(DET, "CoffeeShop"), _wlan(DET, "Identifying..."),
              _wlan(DET, "Unidentified network"), _wlan(DET, "Network 2")]
    out = rarity.new_networks(make_ctx(events))
    assert [(f.rule, f.entity, f.severity) for f in out] == [("new_network", "CoffeeShop", "info")]


def test_new_networks_quiet_without_connections():
    assert rarity.new_networks(make_ctx([logon(DET)])) == []


# ---------------------------------------------------------------------------------------------
# baseline coverage: a log that starts inside the detection window yields no first-seen findings
# ---------------------------------------------------------------------------------------------
PNP = "Microsoft-Windows-Kernel-PnP"
PNP_CH = "Microsoft-Windows-Kernel-PnP/Configuration"


def _scenario_error_source():
    return [ev(DET, SYSCH, "NewProv", 7, level=2)], SYSCH, lambda c: by_rule(rules.health(c), "new_error_source")


def _scenario_device():
    return [ev(DET, PNP_CH, PNP, 410, {"DeviceInstanceId": r"USB\VID_1&PID_2\A"})], PNP_CH, \
        lambda c: by_rule(rules.devices_and_drivers(c), "new_device")


def _scenario_remote_source():
    return [logon(DET, ip="203.0.113.9")], "Security", lambda c: rarity.new_remote_sources(c)


@pytest.mark.parametrize("scenario", [_scenario_error_source, _scenario_device, _scenario_remote_source],
                         ids=["new_error_source", "new_device", "new_remote_source"])
def test_no_first_seen_finding_when_channel_retention_starts_in_detection_window(scenario):
    events, channel, run = scenario()
    assert run(make_ctx(events)) == []  # oldest retained record is in the detection window
    assert run(make_ctx(events, oldest={channel: "2026-12-13T00:00:00Z"})) == []
    assert len(run(make_ctx(events, oldest={channel: "2026-12-01T00:00:00Z"}))) == 1  # same events, real baseline
