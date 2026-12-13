"""windanal.detect.common: address/host/path helpers, signature lookup and baseline coverage."""

from __future__ import annotations

import pandas as pd
import pytest
from detect_helpers import BASE, BASELINE_END, DET, W_START, ev, make_ctx, sig_item, snap

from windanal.detect.common import covers_baseline, is_hostname, is_public_ip, norm_path, program_key, signature_of


@pytest.mark.parametrize("ip", [
    "10.1.2.3", "172.16.0.1", "172.31.255.255", "192.168.1.1", "100.64.0.1", "100.127.255.254", "127.0.0.1",
    "169.254.1.1", "224.0.0.1", "::1", "fe80::1", "fc00::1", "fd12:3456::1", "[::1]", "fe80::1%eth0",
    "::ffff:10.0.0.1",
])
def test_internal_addresses_are_not_public(ip):
    assert not is_public_ip(ip)


@pytest.mark.parametrize("ip", [
    "8.8.8.8", "172.32.0.1", "100.128.0.1", "11.0.0.1", "203.0.113.5", "198.51.100.7", "192.0.2.1", "2001:db8::1",
    "2606:4700::1", "::ffff:8.8.8.8",
])
def test_public_addresses_including_documentation_ranges(ip):
    assert is_public_ip(ip)


@pytest.mark.parametrize("value", [None, "", "not-an-ip", "-", float("nan")])
def test_is_public_ip_rejects_garbage(value):
    assert not is_public_ip(value)


@pytest.mark.parametrize("name", ["www.example.com", "a-b.example.co.uk", "_srv._tcp.example.com", "example.com.",
                                  "xn--bcher-kva.de"])
def test_is_hostname_accepts(name):
    assert is_hostname(name)


@pytest.mark.parametrize("name", [
    "SELECT * FROM Win32_Process", r"C:\Windows\System32\x.exe", "localhost", "", None, "-bad.example.com", "a..b.com",
    "exec query root\\cimv2.foo",
])
def test_is_hostname_rejects(name):
    assert not is_hostname(name)


def test_norm_path_variants():
    assert norm_path(r"System32\drivers\x.sys") == r"c:\windows\system32\drivers\x.sys"
    assert norm_path(r"\SystemRoot\System32\drivers\y.sys") == r"c:\windows\system32\drivers\y.sys"
    assert norm_path(r"%SystemRoot%\system32\a.exe") == r"c:\windows\system32\a.exe"
    assert norm_path(r"C:\Users\Alice\AppData\Local\x.exe") == r"c:\users\*\appdata\local\x.exe"
    assert norm_path('"C:\\Program Files\\A\\a.exe"') == r"c:\program files\a\a.exe"
    assert norm_path(r"\\?\C:\Windows\a.exe") == r"c:\windows\a.exe"


@pytest.mark.parametrize("value", [None, "", float("nan")])
def test_norm_path_empty(value):
    assert norm_path(value) is None


def test_program_key_strips_version_and_guid_segments():
    a = program_key(r"c:\users\*\appdata\local\app\1.2.3\app.exe")
    b = program_key(r"C:\Users\*\AppData\Local\App\1.2.4-beta1\app.exe")
    assert a == r"c:\users\*\appdata\local\app\<ver>\app.exe" == b
    g = program_key(r"c:\programdata\x\{0b8e2a3c-1111-2222-3333-444455556666}\y.exe")
    assert g == r"c:\programdata\x\<guid>\y.exe"
    assert program_key(r"c:\tools\7\a.exe") == r"c:\tools\7\a.exe"  # a bare number is not a version
    assert program_key(None) is None and program_key(float("nan")) is None


@pytest.mark.parametrize(("item", "path", "expected"), [
    (sig_item(r"C:\a\a.exe", "Valid"), r"C:\a\a.exe", (True, "CN=Contoso Ltd")),
    (sig_item(r"C:\a\a.exe", "NotSigned"), r"C:\a\a.exe", (False, None)),
    (sig_item(r"C:\a\a.exe", "HashMismatch"), r"C:\a\a.exe", (False, None)),
    (sig_item(r"C:\a\a.ps1", "UnknownError"), r"C:\a\a.ps1", (None, None)),
    (sig_item(r"C:\a\a.exe", "Valid", exists=False), r"C:\a\a.exe", (None, None)),
    (sig_item(r"C:\Users\Bob\x.exe", "Valid"), r"c:\users\alice\x.exe", (True, "CN=Contoso Ltd")),  # per-user path
    (None, r"C:\unknown\u.exe", (None, None)),
    (None, None, (None, None)),
])
def test_signature_of(item, path, expected):
    ctx = make_ctx(snapshots={"signatures": snap(*([item] if item else []))})
    assert signature_of(ctx, path) == expected


def test_signature_of_windowsapps_counts_as_signed():
    path = r"C:\Program Files\WindowsApps\Foo_1.0\foo.exe"
    assert signature_of(make_ctx(), path) == (True, "MSIX package signature")
    unsigned = make_ctx(snapshots={"signatures": snap(sig_item(path, "NotSigned"))})
    assert signature_of(unsigned, path)[0] is True
    missing = make_ctx(snapshots={"signatures": snap(sig_item(path, "NotSigned", exists=False))})
    assert signature_of(missing, path) == (None, None)


def test_covers_baseline_manifest_oldest():
    ch = "Microsoft-Windows-WMI-Activity/Operational"
    # retention starts inside the detection window: no baseline
    assert not covers_baseline(make_ctx(oldest={ch: "2026-12-13T00:00:00Z"}), ch)
    # two and a half days of baseline is not enough, exactly min_coverage_days (3) is
    assert not covers_baseline(make_ctx(oldest={ch: str(BASELINE_END - pd.Timedelta(days=2.5))}), ch)
    assert covers_baseline(make_ctx(oldest={ch: str(BASELINE_END - pd.Timedelta(days=3))}), ch)
    assert covers_baseline(make_ctx(oldest={ch: "2026-11-01T00:00:00Z"}), ch)  # older than the window: clipped, still covered
    ctx = make_ctx(oldest={ch: "2026-11-01T00:00:00Z"})
    ctx.settings["baseline"]["min_coverage_days"] = 20  # window only has 11 baseline days
    assert not covers_baseline(ctx, ch)


def test_covers_baseline_falls_back_to_oldest_event():
    ch = "Application"
    assert covers_baseline(make_ctx([ev(BASE, ch, "P", 1)]), ch)
    assert not covers_baseline(make_ctx([ev(DET, ch, "P", 1)]), ch)
    # manifest entry for another channel does not help
    assert not covers_baseline(make_ctx([ev(DET, ch, "P", 1)], oldest={"System": str(W_START)}), ch)
    # unknown channel / None
    assert not covers_baseline(make_ctx([ev(BASE, ch, "P", 1)]), "Nope")
    assert not covers_baseline(make_ctx([ev(BASE, ch, "P", 1)]), None)


def test_covers_baseline_takes_older_of_manifest_and_events():
    ch = "Application"
    ctx = make_ctx([ev(DET, ch, "P", 1)], oldest={ch: BASE})
    assert covers_baseline(ctx, ch)
