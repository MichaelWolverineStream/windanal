"""Small statistical helpers shared by feature builders and detectors (keep them pure and tested)."""

from __future__ import annotations

import math
from collections.abc import Iterable

import numpy as np
import pandas as pd

MAD_SCALE = 1.4826  # MAD -> sigma for normal data


def rarity(count: int, total: int) -> float:
    """Surprise score: -log10(count/total), 0 for ubiquitous, ~log10(total) for singletons."""
    if count <= 0 or total <= 0:
        return 0.0
    return max(0.0, -math.log10(count / total))


def robust_z(value: float, history: Iterable[float], min_sigma: float = 1.0) -> float:
    """Robust z-score of ``value`` against ``history`` using median/MAD.

    ``min_sigma`` floors the scale so that perfectly flat histories (MAD = 0) do not
    turn tiny deviations into enormous scores.
    """
    arr = np.asarray(list(history), dtype=float)
    if arr.size == 0:
        return 0.0
    med = float(np.median(arr))
    mad = float(np.median(np.abs(arr - med))) * MAD_SCALE
    sigma = max(mad, min_sigma)
    return (value - med) / sigma


def first_seen(ts: pd.Series, keys: pd.Series) -> pd.DataFrame:
    """Per key: first_seen, last_seen, count. ``ts`` tz-aware UTC, ``keys`` aligned; null keys dropped."""
    df = pd.DataFrame({"ts": ts, "key": keys}).dropna(subset=["key"])
    if df.empty:
        return pd.DataFrame(columns=["key", "first_seen", "last_seen", "count"])
    g = df.groupby("key")["ts"]
    out = pd.DataFrame({"first_seen": g.min(), "last_seen": g.max(), "count": g.size()}).reset_index()
    return out


def new_in_detection(first_seen_ts: pd.Timestamp | None, baseline_end: pd.Timestamp) -> bool:
    return first_seen_ts is not None and not pd.isna(first_seen_ts) and first_seen_ts >= baseline_end


def iso_utc(ts: pd.Timestamp | None) -> str | None:
    """Format a tz-aware timestamp as the contract's ISO-UTC string (millisecond precision)."""
    if ts is None or pd.isna(ts):
        return None
    ts = pd.Timestamp(ts)
    if ts.tzinfo is None:
        ts = ts.tz_localize("UTC")
    ts = ts.tz_convert("UTC")
    return ts.strftime("%Y-%m-%dT%H:%M:%S.") + f"{ts.microsecond // 1000:03d}Z"
