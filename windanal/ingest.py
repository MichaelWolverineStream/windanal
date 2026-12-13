"""Read a collector output folder (docs/data-schema.md §1): manifest, event JSONL files, snapshots."""

from __future__ import annotations

import json
import logging
from pathlib import Path, PureWindowsPath
from typing import Any

import pandas as pd

log = logging.getLogger(__name__)

EVENT_COLUMNS = [
    "ts_utc", "ts_local", "host", "channel", "provider", "event_id", "version", "level", "task", "opcode",
    "keywords", "record_id", "pid", "tid", "user_sid", "activity_id", "data", "message",
]


def safe_join(root: Path, rel: str) -> Path | None:
    """root / rel, or None when rel is absolute or resolves outside root (e.g. via ..)."""
    try:
        win = PureWindowsPath(rel)
        if Path(rel).is_absolute() or win.is_absolute() or win.drive or win.root:
            return None
        f = (root / rel).resolve()
        return f if f.is_relative_to(root.resolve()) else None
    except (OSError, ValueError):
        return None


def _read_json(path: Path) -> Any:
    # utf-8-sig tolerates an accidental BOM even though the contract says none
    return json.loads(path.read_text(encoding="utf-8-sig"))


def _read_jsonl(path: Path) -> tuple[list[dict[str, Any]], int]:
    rows: list[dict[str, Any]] = []
    bad = 0
    with open(path, encoding="utf-8-sig", errors="replace") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except ValueError:
                bad += 1
                continue
            if not isinstance(obj, dict) or "ts_utc" not in obj or "channel" not in obj:
                bad += 1
                continue
            rows.append(obj)
    return rows, bad


def empty_events() -> pd.DataFrame:
    df = pd.DataFrame({c: pd.Series(dtype=object) for c in EVENT_COLUMNS})
    df["ts_utc"] = pd.to_datetime(df["ts_utc"], utc=True)
    return df


def load_collection(path: Path | str) -> tuple[dict[str, Any], pd.DataFrame, dict[str, dict[str, Any]]]:
    """Return ``(manifest, raw_events, snapshots)``.

    ``raw_events`` has the §1.2 columns with ``ts_utc`` parsed (tz-aware UTC) and ``data`` kept as dict.
    ``manifest["_ingest"]`` records skipped lines / missing files (not part of the contract).
    """
    root = Path(path)
    manifest = _read_json(root / "manifest.json")
    skipped_lines = 0
    missing_files: list[str] = []
    all_rows: list[dict[str, Any]] = []
    for ch in manifest.get("channels", []):
        rel = ch.get("file")
        if not rel:
            continue
        f = safe_join(root, rel)
        if f is None:
            missing_files.append(rel)
            log.warning("channel file path escapes the collection folder, rejected: %s", rel)
            continue
        if not f.exists():
            missing_files.append(rel)
            log.warning("channel file missing: %s", rel)
            continue
        rows, bad = _read_jsonl(f)
        skipped_lines += bad
        if bad:
            log.warning("%s: skipped %d malformed line(s)", rel, bad)
        all_rows.extend(rows)

    if all_rows:
        df = pd.DataFrame.from_records(all_rows, columns=EVENT_COLUMNS)
        df["ts_utc"] = pd.to_datetime(df["ts_utc"], utc=True, format="ISO8601", errors="coerce")
        df["ts_utc"] = df["ts_utc"].astype("datetime64[ns, UTC]")
        df = df[df["ts_utc"].notna()].reset_index(drop=True)
        df["data"] = [d if isinstance(d, dict) else {} for d in df["data"]]
    else:
        df = empty_events()

    snapshots: dict[str, dict[str, Any]] = {}
    declared = {s.get("name"): s for s in manifest.get("snapshots", [])}
    for name, meta in declared.items():
        rel = meta.get("file")
        f = safe_join(root, rel) if rel else None
        if rel and f is None:
            log.warning("snapshot %s: file path escapes the collection folder, rejected: %s", name, rel)
        if rel and f is not None and f.exists():
            try:
                env = _read_json(f)
                env.setdefault("items", [])
                if env["items"] is None:
                    env["items"] = []
                snapshots[name] = env
                continue
            except (ValueError, OSError) as exc:
                log.warning("snapshot %s unreadable: %s", name, exc)
                status, err = "error", str(exc)
        else:
            status, err = meta.get("status", "skipped"), meta.get("error")
            if status == "ok":
                status, err = "error", "snapshot file missing"
        snapshots[name] = {"snapshot": name, "status": status, "error": err, "items": []}
    manifest["_ingest"] = {"skipped_lines": skipped_lines, "missing_files": missing_files}
    return manifest, df, snapshots
