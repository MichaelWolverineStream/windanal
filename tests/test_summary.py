"""windanal.summary: the plain-language front page."""

from __future__ import annotations

import pandas as pd
from detect_helpers import make_ctx

from windanal.context import Finding
from windanal.summary import build_summary, short_entity


def _f(fid, rule, sev, entity, score, t="2026-12-13T10:00:00Z", occ=None, why="w", count=1):
    t = pd.Timestamp(t)
    return Finding(rule=rule, title=f"T {entity}", severity=sev, score=score, category="other", why=why, entity=entity,
                   t_start=t, t_end=t, id=fid, occurrences=occ or {t.strftime("%Y-%m-%d"): 1}, count=count)


def _data(trees=None):
    return {"process_trees": trees or {}, "activity": {"usual_hours": {}, "daily": []}, "capabilities": {"items": []}}


def test_items_are_grouped_curated_and_ordered():
    regular = {f"2026-12-{d:02d}": 2 for d in (1, 3, 5, 7, 9, 13)}  # since the baseline, on six days
    findings = [
        _f("F0001", "av_detection", "high", "Trojan:Win32/X", 80),
        _f("F0002", "new_service", "low", r"C:\Program Files\A\a.exe", 23),
        _f("F0003", "new_service", "low", "Contoso Agent", 23),
        _f("F0004", "suspicious_powershell", "medium", "powershell -w hidden -c get-appxpackage", 48, occ=regular),
        _f("F0005", "hourly_spike", "low", "x", 45),
        _f("F0006", "new_device", "info", "USB", 15),
        _f("F0007", "egress_spike", "medium", "unattributed traffic (srum id 1)", 70, why="… sent 82.4 GB in one hour"),
        _f("F0008", "egress_spike", "medium", r"c:\g\googledrivefs.exe", 70, why="… sent 74.8 GB in one hour"),
    ]
    s = build_summary(make_ctx(), findings, _data())
    assert [(i["level"], i["rule"], i["count"]) for i in s["items"]] == [
        ("check", "av_detection", 1), ("look", "egress_spike", 2), ("routine", "new_service", 2)]
    assert s["items"][0]["title"] == "Microsoft Defender detected a threat: Trojan:Win32/X"
    up = s["items"][1]
    assert up["title"] == "2 unusually large uploads"
    assert up["what"] == ("traffic without a program name sent 82.4 GB; googledrivefs.exe sent 74.8 GB. "
                          "All in the same hour, so probably one and the same upload.")
    assert s["hidden"]["regular"] == 1 and s["hidden"]["for_reference"] == 2  # recurring habit; burst + device
    assert s["headline"] == "1 thing to check and 1 worth a look."
    assert s["items"][2]["why"] and s["items"][2]["fine"] and s["items"][2]["check"]


def test_started_by_skips_shells_to_the_real_launcher():
    nodes = [{"id": "p1", "parent": None, "image": r"C:\x\claude.exe", "focus": False},
             {"id": "p2", "parent": "p1", "image": r"C:\Windows\System32\cmd.exe", "focus": False},
             {"id": "p3", "parent": "p2", "image": r"C:\Program Files\PowerShell\7\pwsh.exe", "focus": True}]
    f = _f("F0001", "suspicious_powershell", "high", '"C:\\Program Files\\PowerShell\\7\\pwsh.exe" -enc AAAA', 80,
           why="PowerShell ran once using an encoded (unreadable) command.")
    (item,) = build_summary(make_ctx(), [f], _data({"F0001": {"nodes": nodes, "truncated": False}}))["items"]
    assert item["started_by"] == "claude.exe"
    assert item["what"] == "PowerShell ran once using an encoded (unreadable) command. Command: pwsh.exe -enc AAAA"


def test_nothing_to_look_at_headline():
    s = build_summary(make_ctx(), [_f("F0001", "new_service", "low", "A", 23)], _data())
    assert s["headline"] == "Nothing stood out that needs a closer look."
    assert s["windanal"] is None and s["blind_spots"] == []


def test_short_entity():
    assert short_entity('"C:\\Program Files\\PowerShell\\7\\pwsh.exe"  -NoProfile\r\n -c x') == "pwsh.exe -NoProfile -c x"
    assert short_entity(r"\SoftLanding\S-1-5-21-1\ActionCenterTask") == "ActionCenterTask"
    assert short_entity(r"c:\program files\google\drive file stream\googledrivefs.exe") == "googledrivefs.exe"
    assert short_entity("unattributed traffic (srum id 1)") == "traffic without a program name"
    assert short_entity("x" * 80).endswith("…") and len(short_entity("x" * 80)) == 58


def test_summary_html_escapes_log_text_and_runs_no_scripts():
    from windanal.report_html import render_summary_html

    item = {"level": "check", "level_text": "Check this", "title": "<img src=x onerror=alert(1)>", "what": "a & <b>",
            "when": "Sun 13 Dec, 13:58", "started_by": "<svg>", "why": "w", "fine": "f", "check": ["c"]}
    uh = {"share_by_hour": [0.5] * 24, "days_by_hour": [3] * 24, "days_observed": 6, "usual": [9], "rare": [3]}
    data = {"host": {"name": "PC<1>"}, "activity": {"usual_hours": uh},
            "summary": {"headline": "1 thing to check.", "period": "14 Oct 2026 – 13 Dec 2026 (60 days)",
                        "usual_use": {"sentences": ["Used <often>."]}, "items": [item], "hidden": {"regular": 2},
                        "windanal": None, "blind_spots": ["x"]}}
    html = render_summary_html(data)
    assert "<img" not in html and "<svg>" not in html and "a &amp; &lt;b&gt;" in html
    assert "&lt;img src=x onerror=alert(1)&gt;" in html and "PC&lt;1&gt;" in html and "Used &lt;often&gt;." in html
    assert "<script" not in html and "default-src 'none'" in html
    assert html.count('class="u"') == 1 and html.count('class="r"') == 1 and "2 regular background activities" in html
