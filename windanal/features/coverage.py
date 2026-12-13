"""coverage section: per-channel collection status and unexplained logging gaps."""

from __future__ import annotations

from typing import Any

import pandas as pd

from windanal.context import AnalysisContext
from windanal.features._util import iso
from windanal.features.capabilities import channel_covers_window

MIN_EVENTS = 50
GAP_CAP = 100


def channels(ctx: AnalysisContext) -> list[dict[str, Any]]:
    out = []
    for c in ctx.manifest.get("channels", []):
        out.append({"name": c.get("name"), "status": c.get("status"), "enabled": c.get("enabled"),
                    "events_in_window": int(c.get("events_in_window") or 0), "oldest_utc": c.get("oldest_utc"),
                    "newest_utc": c.get("newest_utc"), "covers_window": channel_covers_window(ctx, c),
                    "max_size_bytes": c.get("max_size_bytes")})
    return out


def gaps(ctx: AnalysisContext) -> list[dict[str, Any]]:
    segs = [(a, b) for a, b, st in ctx.cache.get("segments", []) if st in ("off", "sleep")]
    out = []
    ev = ctx.events
    if ev.empty:
        return out
    counts = ev["channel"].value_counts()
    for ch in counts[counts >= MIN_EVENTS].index:
        ts = ev.loc[ev["channel"] == ch, "ts_utc"]
        d = ts.diff().dropna()
        thr = max(pd.Timedelta(hours=6), 10 * d.median())
        big = d[d > thr]
        for idx, dur in big.items():
            b = ts.loc[idx]
            a = b - dur
            covered = sum(max(0.0, (min(b, y) - max(a, x)).total_seconds()) for x, y in segs)
            if covered >= 0.8 * dur.total_seconds():
                continue
            out.append({"channel": ch, "start_utc": iso(a), "end_utc": iso(b),
                        "hours": round(dur.total_seconds() / 3600, 2),
                        "note": f"no events for {dur.total_seconds() / 3600:.1f} h while the machine was not known off/asleep"})
    out.sort(key=lambda g: g["hours"], reverse=True)
    return out[:GAP_CAP]


def build(ctx: AnalysisContext) -> dict[str, Any]:
    return {"channels": channels(ctx), "gaps": gaps(ctx)}


__all__ = ["build"]
