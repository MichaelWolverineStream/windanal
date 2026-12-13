"""Validation of collections, analysis folders and dashboard_data.json against schema/."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from windanal.config import find_repo_dir
from windanal.ingest import safe_join

SCHEMA_DIR = Path(__file__).resolve().parent.parent / "schema"


def _schema_file(name: str) -> Path:
    for d in (SCHEMA_DIR, find_repo_dir("schema")):
        p = d / name
        if p.is_file():
            return p
    raise FileNotFoundError(
        f"Schema file {name!r} not found in {SCHEMA_DIR} or {Path.cwd() / 'schema'}. "
        "Run windanal from the repository root or install editably (pip install -e .)."
    )


class _Collector:
    def __init__(self, limit: int):
        self.limit = limit
        self.errors: list[str] = []

    def add(self, msg: str) -> bool:
        if len(self.errors) < self.limit:
            self.errors.append(msg)
        return len(self.errors) < self.limit

    @property
    def full(self) -> bool:
        return len(self.errors) >= self.limit


def _validator(def_name: str):
    import jsonschema

    root = json.loads(_schema_file("collection.schema.json").read_text(encoding="utf-8"))
    schema = {"$schema": root.get("$schema"), "$defs": root["$defs"], "$ref": f"#/$defs/{def_name}"}
    return jsonschema.Draft202012Validator(schema)


def _fmt(e: Any) -> str:
    return f"{'/'.join(str(p) for p in e.absolute_path) or '<root>'}: {e.message[:200]}"


def validate_collection(root: Path, col: _Collector) -> None:
    try:
        manifest = json.loads((root / "manifest.json").read_text(encoding="utf-8-sig"))
    except (OSError, ValueError) as exc:
        col.add(f"manifest.json: unreadable ({exc})")
        return
    for e in _validator("manifest").iter_errors(manifest):
        col.add(f"manifest.json {_fmt(e)}")
    ev_v = _validator("event")
    for ch in manifest.get("channels", []):
        rel = ch.get("file")
        if not rel:
            continue
        f = safe_join(root, rel)
        if f is None:
            col.add(f"{rel}: path escapes the collection folder (rejected)")
            continue
        if not f.exists():
            col.add(f"{rel}: listed in manifest but missing")
            continue
        n = 0
        with open(f, encoding="utf-8") as fh:
            for lineno, line in enumerate(fh, start=1):
                if col.full:
                    return
                line = line.strip()
                if not line:
                    continue
                n += 1
                try:
                    obj = json.loads(line)
                except ValueError as exc:
                    col.add(f"{rel}:{lineno}: invalid JSON ({exc})")
                    continue
                if not ev_v.is_valid(obj):
                    for e in list(ev_v.iter_errors(obj))[:2]:
                        col.add(f"{rel}:{lineno}: {_fmt(e)}")
        if n != ch.get("events_in_window"):
            col.add(f"{rel}: {n} lines but manifest says events_in_window={ch.get('events_in_window')}")
    snap_v = _validator("snapshot")
    for s in manifest.get("snapshots", []):
        rel = s.get("file")
        if not rel:
            if s.get("status") == "ok":
                col.add(f"snapshot {s.get('name')}: status ok but no file")
            continue
        f = safe_join(root, rel)
        if f is None:
            col.add(f"{rel}: path escapes the collection folder (rejected)")
            continue
        if not f.exists():
            col.add(f"{rel}: listed in manifest but missing")
            continue
        try:
            doc = json.loads(f.read_text(encoding="utf-8-sig"))
        except ValueError as exc:
            col.add(f"{rel}: invalid JSON ({exc})")
            continue
        for e in list(snap_v.iter_errors(doc))[:3]:
            col.add(f"{rel}: {_fmt(e)}")


def referential_errors(data: dict[str, Any]) -> list[str]:
    errs: list[str] = []
    ev = data.get("events") or {}
    rows = ev.get("rows") or {}
    dicts = ev.get("dicts") or {}
    n = ev.get("included", 0)
    for k, arr in rows.items():
        if len(arr) != n:
            errs.append(f"events.rows.{k}: length {len(arr)} != included {n}")
    keys = set()
    try:
        chans = dicts["channel"]
        for c, r in zip(rows["channel"], rows["record_id"], strict=False):
            keys.add(f"{chans[c]}#{r}")
        for col in ("channel", "provider", "category", "subcategory"):
            top = len(dicts[col])
            if any(i is None or i < 0 or i >= top for i in rows[col]):
                errs.append(f"events.rows.{col}: index outside events.dicts.{col}")
    except (KeyError, IndexError, TypeError) as exc:
        errs.append(f"events: cannot build key set ({exc!r})")
        return errs
    fids = {f["id"] for f in data.get("findings", [])}
    for f in data.get("findings", []):
        for e in f.get("evidence", []):
            if e.get("type") == "event" and e.get("key") not in keys:
                errs.append(f"finding {f['id']}: evidence event {e.get('key')} has no events row")
    for lst in rows.get("findings", []):
        for fid in lst or []:
            if fid not in fids:
                errs.append(f"events.rows.findings references unknown finding {fid}")
                break
    missing = [k for k in (data.get("event_details") or {}) if k not in keys]
    if missing:
        errs.append(f"event_details: {len(missing)} key(s) without an events row (e.g. {missing[0]})")
    for fid, tree in (data.get("process_trees") or {}).items():
        if fid not in fids:
            errs.append(f"process_trees references unknown finding {fid}")
            continue
        ids = {n.get("id") for n in tree.get("nodes", [])}
        if any(n.get("parent") is not None and n.get("parent") not in ids for n in tree.get("nodes", [])):
            errs.append(f"process_trees.{fid}: a node's parent is not in the tree")
    return errs


def validate_dashboard_json(path: Path, col: _Collector) -> None:
    import jsonschema

    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError) as exc:
        col.add(f"{path.name}: unreadable ({exc})")
        return
    schema = json.loads(_schema_file("dashboard_data.schema.json").read_text(encoding="utf-8"))
    for e in jsonschema.Draft202012Validator(schema).iter_errors(data):
        if not col.add(f"{path.name} {_fmt(e)}"):
            return
    for msg in referential_errors(data):
        col.add(f"{path.name}: {msg}")


def validate_analysis(folder: Path, col: _Collector) -> None:
    dj = folder / "dashboard_data.json"
    if not dj.exists():
        col.add(f"{folder}: dashboard_data.json missing")
        return
    validate_dashboard_json(dj, col)
    for name in ("dashboard_data.js", "events.parquet", "findings.json", "findings.csv"):
        if not (folder / name).exists():
            col.add(f"{folder}: {name} missing")
    pq = folder / "events.parquet"
    if pq.exists():
        try:
            import pyarrow.parquet as papq

            cols = set(papq.read_schema(pq).names)
            for need in ("ts_utc", "ts_local", "local_date", "local_hour", "local_dow", "tags", "finding_ids",
                         "data_json", "notable", "allowlisted"):
                if need not in cols:
                    col.add(f"events.parquet: column {need} missing")
        except Exception as exc:  # noqa: BLE001
            col.add(f"events.parquet: unreadable ({exc})")


def validate_path(path: Path | str, max_errors: int = 50) -> list[str]:
    p = Path(path)
    col = _Collector(max_errors)
    if not p.exists():
        return [f"{p}: does not exist"]
    if p.is_file():
        validate_dashboard_json(p, col)
    elif (p / "manifest.json").exists():
        validate_collection(p, col)
        if (p / "analysis" / "dashboard_data.json").exists():
            validate_analysis(p / "analysis", col)
    elif (p / "dashboard_data.json").exists():
        validate_analysis(p, col)
    else:
        col.add(f"{p}: neither a collection (manifest.json) nor an analysis folder (dashboard_data.json)")
    return col.errors
