"""Settings loader (config/settings.yaml, docs/data-schema.md §3.2) with defaults."""

from __future__ import annotations

import copy
from pathlib import Path
from typing import Any

import yaml

PACKAGE_ROOT = Path(__file__).resolve().parent.parent


def find_repo_dir(subdir: str) -> Path:
    """Locate a repository directory (e.g. ``schema``, ``config``, ``dashboard``).

    Checks the editable checkout root beside this package first, then the current working
    directory (for non-editable installs run from a cloned repository).
    """
    for base in (PACKAGE_ROOT, Path.cwd()):
        cand = base / subdir
        if cand.is_dir():
            return cand
    return PACKAGE_ROOT / subdir


DEFAULT_SETTINGS: dict[str, Any] = {
    "version": 1,
    "baseline": {"detection_days": 14, "min_coverage_days": 3.0},
    "active_hours": {"mode": "learned", "fixed": {"start": 8, "end": 18}, "idle_minutes": 60, "min_input_seconds": 10,
                     "usual_coverage": 0.9, "rare_share": 0.1, "min_days": 7, "min_active_minutes": 5,
                     "machine_input": {"min_hours": 3, "max_spread": 0.05}},
    "detections": {
        "hourly_spike": {"z": 4.0, "min_count": 20, "min_ratio": 5.0, "max_findings": 10},
        "brute_force": {"threshold": 10, "window_minutes": 10},
        "egress_spike": {"z": 4.0, "min_bytes": 50_000_000, "peak_ratio": 1.5, "min_days": 5, "max_findings": 10},
    },
    "export": {"events_cap": 30000, "message_chars": 240, "detail_value_chars": 2048, "details_max": 5000,
               "context_minutes": 5, "context_per_finding": 150, "context_min_severity": "medium", "context_cap": 10000},
}


def _merge(base: dict[str, Any], over: dict[str, Any]) -> dict[str, Any]:
    out = copy.deepcopy(base)
    for k, v in (over or {}).items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _merge(out[k], v)
        else:
            out[k] = v
    return out


def load_settings(path: Path | None) -> dict[str, Any]:
    if path is None or not Path(path).exists():
        return copy.deepcopy(DEFAULT_SETTINGS)
    doc = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
    if doc.get("version", 1) != 1:
        raise ValueError(f"{path}: unsupported settings version {doc.get('version')}")
    return _merge(DEFAULT_SETTINGS, doc)
