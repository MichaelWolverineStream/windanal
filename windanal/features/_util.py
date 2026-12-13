"""Helpers shared by the feature builders."""

from __future__ import annotations

import json
import math
import re
from typing import Any

import numpy as np
import pandas as pd

from windanal.context import AnalysisContext
from windanal.stats import iso_utc

__all__ = ["iso", "n_hours", "hour_positions", "tag_rows", "tag_mask", "s", "clean", "first_mode", "data_dict",
           "to_py", "event_ref", "process_names"]


def iso(ts: Any) -> str | None:
    if ts is None:
        return None
    try:
        if pd.isna(ts):
            return None
    except (TypeError, ValueError):
        pass
    return iso_utc(pd.Timestamp(ts))


def n_hours(ctx: AnalysisContext) -> int:
    start = ctx.window_start.floor("h")
    return max(1, math.ceil((ctx.window_end - start) / pd.Timedelta(hours=1)))


def hour_positions(ctx: AnalysisContext, ts: pd.Series) -> np.ndarray:
    """Hour-bucket index of each timestamp relative to the floored window start; -1 when outside."""
    start = ctx.window_start.floor("h")
    pos = ((ts - start) // pd.Timedelta(hours=1)).to_numpy()
    hours = n_hours(ctx)
    return np.where((pos >= 0) & (pos < hours), pos, -1).astype(np.int64)


def _tag_index(ctx: AnalysisContext) -> dict[str, np.ndarray]:
    cached = ctx.cache.get("_tag_index")
    if cached is not None and cached[0] == len(ctx.events):
        return cached[1]
    tags = ctx.events["tags"]
    exploded = tags.explode().dropna()
    idx: dict[str, np.ndarray] = {}
    if not exploded.empty:
        pos = pd.Series(np.arange(len(tags)), index=tags.index).loc[exploded.index].to_numpy()
        df = pd.DataFrame({"tag": exploded.to_numpy(), "pos": pos})
        for tag, g in df.groupby("tag"):
            idx[str(tag)] = np.unique(g["pos"].to_numpy())
    ctx.cache["_tag_index"] = (len(ctx.events), idx)
    return idx


def tag_mask(ctx: AnalysisContext, *tags: str) -> np.ndarray:
    m = np.zeros(len(ctx.events), dtype=bool)
    idx = _tag_index(ctx)
    for t in tags:
        pos = idx.get(t)
        if pos is not None:
            m[pos] = True
    return m


def tag_rows(ctx: AnalysisContext, *tags: str) -> pd.DataFrame:
    """Rows of ``ctx.events`` carrying any of ``tags`` (all events, allowlisted included)."""
    return ctx.events[tag_mask(ctx, *tags)]


def s(v: Any) -> str | None:
    """Missing-safe string."""
    if v is None:
        return None
    try:
        if pd.isna(v):
            return None
    except (TypeError, ValueError):
        pass
    return str(v)


def clean(obj: Any) -> Any:
    """Recursively replace NaN/Inf with None and numpy scalars with Python values (JSON-safe)."""
    if isinstance(obj, dict):
        return {str(k): clean(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [clean(v) for v in obj]
    if isinstance(obj, np.ndarray):
        return [clean(v) for v in obj.tolist()]
    if isinstance(obj, (np.integer,)):
        return int(obj)
    if isinstance(obj, (np.floating, float)):
        f = float(obj)
        return None if (math.isnan(f) or math.isinf(f)) else f
    if isinstance(obj, np.bool_):
        return bool(obj)
    if obj is pd.NaT or obj is pd.NA:
        return None
    if isinstance(obj, pd.Timestamp):
        return iso(obj)
    return obj


def to_py(v: Any) -> Any:
    return clean(v)


def first_mode(values: pd.Series) -> str | None:
    v = values.dropna()
    if v.empty:
        return None
    return str(v.value_counts().index[0])


def data_dict(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, str):
        return {}
    try:
        d = json.loads(raw)
    except ValueError:
        return {}
    return d if isinstance(d, dict) else {}


def event_ref(row: pd.Series) -> str:
    return f"{row['channel']}#{int(row['record_id'])}"


_CMD_NAME_RE = re.compile(r'^\s*"?([^"\s\\/]+\.(?:exe|com|bat|cmd|scr|msi))', re.I)


def process_names(rows: pd.DataFrame) -> pd.Series:
    """Lower-cased program name per row: ``image_name``, else the leading executable name of ``cmdline``
    (Shell-Core 9707 logs only a bare command without its directory)."""
    names = rows["image_name"].copy()
    miss = names.isna() & rows["cmdline"].notna()
    if miss.any():
        found = rows.loc[miss, "cmdline"].map(lambda c: (m.group(1).lower() if (m := _CMD_NAME_RE.match(c)) else None))
        names = names.where(~miss, found)
    return names
