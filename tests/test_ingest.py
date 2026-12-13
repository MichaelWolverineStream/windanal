"""ingest.py robustness + pipeline on degenerate collections."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent / "fixtures"))
import make_fixture  # noqa: E402

from windanal.ingest import load_collection  # noqa: E402
from windanal.pipeline import run_analysis  # noqa: E402
from windanal.validate import validate_path  # noqa: E402


def _tamper(src: Path):
    man = json.loads((src / "manifest.json").read_text(encoding="utf-8"))
    first = next(c for c in man["channels"] if c["file"])
    f = src / first["file"]
    lines = f.read_text(encoding="utf-8").splitlines()
    lines.insert(1, "{this is not json")
    f.write_text("\n".join(lines) + "\n", encoding="utf-8")
    (src / "snapshot" / "services.json").unlink()
    return man, first, len(lines) - 1


def test_malformed_line_and_missing_snapshot(tmp_path):
    src = tmp_path / "c"
    make_fixture.make_collection(src, anomalies=False)
    _, first, expected_rows = _tamper(src)
    man, raw, snaps = load_collection(src)
    assert man["_ingest"]["skipped_lines"] == 1
    assert (raw["channel"] == first["name"]).sum() == expected_rows
    assert snaps["services"]["status"] == "error" and snaps["services"]["items"] == []
    assert str(raw["ts_utc"].dtype) == "datetime64[ns, UTC]"
    assert isinstance(raw["data"].iloc[0], dict)
    assert any("services" in e or "manifest" in e or "events" in e for e in validate_path(src))  # validate flags it


def test_empty_collection_runs_end_to_end(tmp_path):
    src = tmp_path / "c"
    make_fixture.make_collection(src, anomalies=False)
    man = json.loads((src / "manifest.json").read_text(encoding="utf-8"))
    for c in man["channels"]:
        c.update(file=None, status="empty", events_in_window=0)
    (src / "manifest.json").write_text(json.dumps(man), encoding="utf-8")
    out = run_analysis(src, tmp_path / "out", None, None, None)
    data = json.loads((out / "dashboard_data.json").read_text(encoding="utf-8"))
    assert data["events"]["total"] == 0 and data["kpis"]["events_total"] == 0
    assert validate_path(out) == []


def _escape_target(tmp_path: Path, kind: str, name: str) -> tuple[str, Path]:
    """(manifest `file` value, real file outside the collection that it points at)."""
    outside = tmp_path / name
    if kind == "dotdot":
        return "../" + name, outside
    return str(outside), outside


@pytest.mark.parametrize("kind", ["dotdot", "absolute"])
def test_manifest_channel_path_escape_rejected(tmp_path, caplog, kind):
    src = tmp_path / "c"
    make_fixture.make_collection(src, anomalies=False)
    man = json.loads((src / "manifest.json").read_text(encoding="utf-8"))
    ch = next(c for c in man["channels"] if c["file"])
    good = (src / ch["file"]).read_text(encoding="utf-8")
    rel, outside = _escape_target(tmp_path, kind, "outside.jsonl")
    outside.write_text(good, encoding="utf-8")  # a perfectly readable file, just not ours to read
    ch["file"] = rel
    (src / "manifest.json").write_text(json.dumps(man), encoding="utf-8")
    with caplog.at_level("WARNING"):
        man2, raw, _ = load_collection(src)
    assert rel in man2["_ingest"]["missing_files"]
    assert not (raw["channel"] == ch["name"]).any()
    assert any(rel in r.getMessage() and "escapes" in r.getMessage() for r in caplog.records)
    assert any(rel in e for e in validate_path(src))


@pytest.mark.parametrize("kind", ["dotdot", "absolute"])
def test_manifest_snapshot_path_escape_rejected(tmp_path, caplog, kind):
    src = tmp_path / "c"
    make_fixture.make_collection(src, anomalies=False)
    man = json.loads((src / "manifest.json").read_text(encoding="utf-8"))
    snap = next(s for s in man["snapshots"] if s.get("file") and s["name"] == "services")
    rel, outside = _escape_target(tmp_path, kind, "outside.json")
    outside.write_text((src / snap["file"]).read_text(encoding="utf-8"), encoding="utf-8")
    snap["file"] = rel
    (src / "manifest.json").write_text(json.dumps(man), encoding="utf-8")
    with caplog.at_level("WARNING"):
        _, _, snaps = load_collection(src)
    assert snaps["services"]["items"] == [] and snaps["services"]["status"] == "error"
    assert any(rel in r.getMessage() and "escapes" in r.getMessage() for r in caplog.records)
    assert any(rel in e for e in validate_path(src))
