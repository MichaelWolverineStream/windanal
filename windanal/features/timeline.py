"""timeline section: hourly counts by category / level and event markers."""

from __future__ import annotations

from typing import Any

import numpy as np
import pandas as pd

from windanal import CATEGORIES
from windanal.context import AnalysisContext
from windanal.features._util import hour_positions, iso, n_hours, tag_mask

MARKER_KINDS = ["unexpected_shutdown", "shutdown", "boot", "sleep", "wake", "vpn_connect", "vpn_disconnect",
                "net_connect", "net_disconnect"]
COLLAPSE = pd.Timedelta(minutes=2)


def _counts(pos: np.ndarray, hours: int) -> list[int]:
    p = pos[pos >= 0]
    return np.bincount(p, minlength=hours).astype(int).tolist()


def markers(ctx: AnalysisContext) -> list[dict[str, Any]]:
    ev = ctx.events
    assigned = np.full(len(ev), "", dtype=object)
    for kind in reversed(MARKER_KINDS):  # earlier kinds in the list win
        assigned[tag_mask(ctx, kind)] = kind
    out: list[dict[str, Any]] = []
    for kind in MARKER_KINDS:
        idx = np.flatnonzero(assigned == kind)
        last: pd.Timestamp | None = None
        for i in idx:
            t = ev["ts_utc"].iat[i]
            if last is not None and t - last <= COLLAPSE:
                last = t
                continue
            last = t
            out.append({"t": iso(t), "kind": kind, "label": str(ev["summary"].iat[i])[:160],
                        "ref": f"{ev['channel'].iat[i]}#{int(ev['record_id'].iat[i])}"})
    out.sort(key=lambda m: m["t"])
    return out


def build(ctx: AnalysisContext) -> dict[str, Any]:
    ev = ctx.events
    hours = n_hours(ctx)
    pos = hour_positions(ctx, ev["ts_utc"]) if len(ev) else np.zeros(0, dtype=np.int64)
    by_cat = {}
    cat_arr = ev["category"].to_numpy(dtype=object)
    for c in CATEGORIES:
        by_cat[c] = _counts(pos[cat_arr == c], hours)
    lv = ev["level"].to_numpy()
    by_level = {
        "critical": _counts(pos[lv == 1], hours),
        "error": _counts(pos[lv == 2], hours),
        "warning": _counts(pos[lv == 3], hours),
        "info": _counts(pos[~np.isin(lv, [1, 2, 3])], hours),
    }
    return {"start_utc": iso(ctx.window_start.floor("h")), "hours": hours, "by_category": by_cat,
            "by_level": by_level, "markers": markers(ctx)}
