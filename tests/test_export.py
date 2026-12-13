"""End-to-end: synthetic fixture -> pipeline -> dashboard_data.json contract + expected findings."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pandas as pd
import pytest

sys.path.insert(0, str(Path(__file__).parent / "fixtures"))
import make_fixture  # noqa: E402

from windanal.export import FIELD_CHARS  # noqa: E402
from windanal.pipeline import run_analysis  # noqa: E402
from windanal.validate import referential_errors, validate_path  # noqa: E402

RANK = {"info": 0, "low": 1, "medium": 2, "high": 3}

# Expected findings that the detection engine (windanal/detect, not owned by the analyzer core) does not
# produce at the expected severity. strict xfail: the day the detector changes, this test reports it.
DETECTOR_ISSUES: dict[tuple[str, str], str] = {}  # (anomaly, rule) -> reason, for known detector gaps


FIXTURE_SETTINGS = "version: 1\nbaseline: {detection_days: 3, min_coverage_days: 2}\n"


def _write_fixture_settings(folder: Path) -> Path:
    p = folder / "fixture_settings.yaml"
    p.write_text(FIXTURE_SETTINGS, encoding="utf-8")
    return p


def _run(tmp_path_factory, name: str, anomalies: bool):
    root = tmp_path_factory.mktemp(name)
    src = root / "collection"
    make_fixture.make_collection(src, anomalies=anomalies)
    out = run_analysis(src, src / "analysis", _write_fixture_settings(root), None, None)
    data = json.loads((out / "dashboard_data.json").read_text(encoding="utf-8"))
    return src, out, data


@pytest.fixture(scope="module")
def anomalous(tmp_path_factory):
    return _run(tmp_path_factory, "fx_anom", True)


@pytest.fixture(scope="module")
def clean(tmp_path_factory):
    return _run(tmp_path_factory, "fx_clean", False)


def test_outputs_exist_and_validate(anomalous):
    src, out, _ = anomalous
    for name in ("dashboard_data.json", "dashboard_data.js", "events.parquet", "findings.json", "findings.csv"):
        assert (out / name).is_file(), name
    assert (out / "dashboard_data.js").read_text(encoding="utf-8").startswith("window.WINDANAL_DATA = {")
    assert validate_path(out) == []
    assert validate_path(src) == []  # collection (+ its analysis/ folder)
    assert validate_path(out / "dashboard_data.json") == []


def test_no_nan_or_infinity(anomalous):
    _, out, _ = anomalous
    text = (out / "dashboard_data.json").read_text(encoding="utf-8")

    def bad(c):
        raise AssertionError(f"non-finite constant {c} in dashboard_data.json")

    json.loads(text, parse_constant=bad)
    assert "NaN" not in text


def test_evidence_resolves_and_events_table(anomalous):
    _, out, data = anomalous
    assert referential_errors(data) == []
    ev = data["events"]
    assert ev["included"] == len(ev["rows"]["t"]) <= ev["total"]
    ev_keys = [f"{c}#{r}" for c, r in zip(
        [ev["dicts"]["channel"][i] for i in ev["rows"]["channel"]], ev["rows"]["record_id"], strict=True)]
    assert len(set(ev_keys)) == len(ev_keys)
    wanted = {e["key"] for f in data["findings"] for e in f["evidence"] if e["type"] == "event"}
    assert wanted and wanted <= set(ev_keys)
    assert any(x for x in ev["rows"]["findings"])
    df = pd.read_parquet(out / "events.parquet")
    assert len(df) == ev["total"] and "finding_ids" in df.columns
    assert df["ts_utc"].dt.tz is not None


def test_sections_populated(anomalous):
    _, _, data = anomalous
    assert data["timeline"]["hours"] == len(data["timeline"]["by_category"]["auth"])
    assert any(m["kind"] == "finding" for m in data["timeline"]["markers"])
    assert data["activity"]["daily"] and data["activity"]["heatmap"]["values"]
    assert data["programs"]["items"] and data["services"]["inventory"] and data["persistence"]["tasks"]
    assert data["auth"]["failures"] and data["auth"]["sources"]
    assert data["kpis"]["findings"]["high"] > 0 and data["capabilities"]["items"]
    assert data["coverage"]["channels"]


def test_events_cap_keeps_evidence(tmp_path):
    src = tmp_path / "c"
    make_fixture.make_collection(src, anomalies=True)
    settings = tmp_path / "settings.yaml"
    settings.write_text(FIXTURE_SETTINGS + "export: {events_cap: 50, message_chars: 20}\n", encoding="utf-8")
    out = run_analysis(src, tmp_path / "out", settings, None, None)
    data = json.loads((out / "dashboard_data.json").read_text(encoding="utf-8"))
    assert referential_errors(data) == []
    assert validate_path(out) == []
    assert data["events"]["included"] > 50  # evidence rows are forced in past the cap
    assert all(d is None or len(d) <= 20 for d in data["events"]["rows"]["detail"])


def _expected_params():
    params = []
    for anomaly, rule, severity, entity in make_fixture.EXPECTED:
        marks = []
        if (anomaly, rule) in DETECTOR_ISSUES:
            marks.append(pytest.mark.xfail(strict=True, reason=DETECTOR_ISSUES[(anomaly, rule)]))
        params.append(pytest.param(anomaly, rule, severity, entity, marks=marks, id=f"{anomaly}-{rule}"))
    return params


@pytest.mark.parametrize(("anomaly", "rule", "severity", "entity"), _expected_params())
def test_expected_findings(anomalous, anomaly, rule, severity, entity):
    _, _, data = anomalous
    match = [f for f in data["findings"] if f["rule"] == rule and entity.lower() in (f["entity"] or "").lower()]
    assert match, f"{anomaly}: no {rule} finding for entity containing {entity!r}"
    best = max(RANK[f["severity"]] for f in match)
    assert best >= RANK[severity], f"{anomaly}: {rule} severity {best} < expected {severity}"


def test_clean_fixture_has_no_high_findings(clean):
    _, _, data = clean
    assert validate_path(clean[1]) == []
    assert [f for f in data["findings"] if f["severity"] == "high"] == []


def test_detector_errors_are_surfaced(anomalous):
    ctx = run_analysis.last_context
    assert ctx.cache["detector_errors"] == []


def test_srum_feeds_network_programs_and_top_apps(tmp_path):
    from windanal.context import SrumData
    from windanal.export import build_dashboard_data, schema_errors
    from windanal.features import build_features

    src = tmp_path / "c"
    make_fixture.make_collection(src, anomalies=False)
    run_analysis(src, tmp_path / "o", _write_fixture_settings(tmp_path), None, None)
    ctx = run_analysis.last_context
    hours = pd.date_range(ctx.window_start.floor("h"), periods=48, freq="h")
    chrome = r"c:\program files\google\chrome\application\chrome.exe"
    newapp = r"c:\users\alice\appdata\roaming\new.exe"
    nu = pd.concat([
        pd.DataFrame({"ts_utc": hours, "app": chrome, "user_sid": "S-1-5-21-1", "bytes_sent": 1e6, "bytes_recv": 5e6,
                      "interface_luid": 1, "l2_profile_id": 1}),
        pd.DataFrame({"ts_utc": [ctx.window_end - pd.Timedelta(hours=2)], "app": newapp, "user_sid": "S-1-5-21-1",
                      "bytes_sent": 8e8, "bytes_recv": 1e3, "interface_luid": 1, "l2_profile_id": 1}),
    ], ignore_index=True)
    au = pd.DataFrame({"ts_utc": hours, "app": chrome, "user_sid": "S-1-5-21-1", "foreground_cycle_time": 5.0,
                       "background_cycle_time": 1.0, "foreground_bytes_read": 1.0, "foreground_bytes_written": 1.0,
                       "background_bytes_read": 1.0, "background_bytes_written": 1.0})
    tl = pd.DataFrame({"ts_utc": hours, "app": chrome, "user_sid": "S-1-5-21-1", "duration_ms": 3.6e6,
                       "in_focus_ms": 1.8e6, "user_input_ms": 1e3})
    con = pd.DataFrame({"ts_utc": hours[:1], "interface_luid": [1], "l2_profile_id": [1], "connected_seconds": [3600.0]})
    ctx.srum = SrumData(network_usage=nu, app_usage=au, connectivity=con, app_timeline=tl)
    ctx.features.clear()
    build_features(ctx)
    data, _, _ = build_dashboard_data(ctx, [])
    assert schema_errors(data) == []
    net = data["network"]
    assert net["egress_hourly"] is not None and len(net["egress_hourly"]["sent"]) == net["egress_hourly"]["hours"]
    assert net["egress_by_app"][0]["app"] == newapp and net["egress_by_app"][0]["new_in_detection"] is True
    top = data["activity"]["top_apps"][0]
    assert top["source"] == "srum" and top["foreground_seconds"] == pytest.approx(48 * 1800)
    prog = {p["image"].lower(): p for p in data["programs"]["items"]}
    assert prog[newapp]["bytes_sent"] == 8e8 and "srum" in prog[newapp]["sources"]


def test_dashboard_free_text_fields_capped_parquet_full(tmp_path):
    src = tmp_path / "c"
    make_fixture.make_collection(src, anomalies=True)
    man = json.loads((src / "manifest.json").read_text(encoding="utf-8"))
    long_cmd = "powershell.exe -enc " + "A" * 5000
    for ch in man["channels"]:
        if not ch["file"]:
            continue
        f = src / ch["file"]
        out_lines = []
        for line in f.read_text(encoding="utf-8").splitlines():
            rec = json.loads(line) if line.strip() else None
            if rec and rec.get("event_id") == 4688:
                rec["data"]["CommandLine"] = long_cmd
                rec["data"]["NewProcessName"] = "C:\\" + "d\\" * 1500 + "x.exe"
                rec["message"] = None
            out_lines.append(json.dumps(rec) if rec else line)
        f.write_text("\n".join(out_lines) + "\n", encoding="utf-8")
    out = run_analysis(src, tmp_path / "out", _write_fixture_settings(tmp_path), None, None)
    rows = json.loads((out / "dashboard_data.json").read_text(encoding="utf-8"))["events"]["rows"]
    for col in ("summary", "user", "image", "src", "dst"):
        assert all(v is None or len(v) <= FIELD_CHARS for v in rows[col]), col
    capped = [v for v in rows["summary"] + rows["image"] if v and v.endswith("\u2026")]
    assert capped and all(len(v) == FIELD_CHARS for v in capped)
    df = pd.read_parquet(out / "events.parquet")
    assert df["image"].dropna().str.len().max() > FIELD_CHARS  # full value kept in the parquet


def test_default_settings_match_config_yaml():
    from windanal.config import DEFAULT_SETTINGS, load_settings

    repo_settings = Path(__file__).resolve().parent.parent / "config" / "settings.yaml"
    loaded = load_settings(repo_settings)
    assert DEFAULT_SETTINGS["baseline"] == {"detection_days": 14, "min_coverage_days": 3.0}
    assert loaded["baseline"] == {"detection_days": 14, "min_coverage_days": 3}
