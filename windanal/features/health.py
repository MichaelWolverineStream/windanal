"""health section: error volume per provider, crashes, system events."""

from __future__ import annotations

from typing import Any

from windanal.context import AnalysisContext
from windanal.detect.common import covers_baseline
from windanal.features._util import iso, s, tag_rows

CAP = 1000


def by_provider(ctx: AnalysisContext) -> list[dict[str, Any]]:
    ev = ctx.events
    bad = ev[ev["level"].isin([1, 2, 3])]
    out = []
    for (ch, prov), g in bad.groupby(["channel", "provider"], sort=False):
        first = g["ts_utc"].min()
        lv = g["level"].value_counts()
        top = g["event_id"].value_counts().head(5)
        out.append({"channel": ch, "provider": prov, "critical": int(lv.get(1, 0)), "error": int(lv.get(2, 0)),
                    "warning": int(lv.get(3, 0)), "first_seen_utc": iso(first), "last_seen_utc": iso(g["ts_utc"].max()),
                    "days_present": int(g["local_date"].nunique()),
                    "new_in_detection": bool(first >= ctx.baseline_end and covers_baseline(ctx, ch)),
                    "top_event_ids": [{"event_id": int(k), "count": int(v)} for k, v in top.items()]})
    out.sort(key=lambda r: (r["critical"], r["error"], r["warning"]), reverse=True)
    return out[:500]


def crashes(ctx: AnalysisContext) -> list[dict[str, Any]]:
    out = []
    for r in tag_rows(ctx, "app_crash", "app_hang").tail(CAP).itertuples(index=False):
        out.append({"t": iso(r.ts_utc), "kind": "hang" if "app_hang" in r.tags else "crash",
                    "app": s(r.app) or s(r.image_name) or s(r.summary), "module": s(r.file_path),
                    "exception": s(r.result)})
    return out


def system_events(ctx: AnalysisContext) -> list[dict[str, Any]]:
    out = []
    for r in tag_rows(ctx, "bugcheck", "unexpected_shutdown", "disk_error", "hw_error").tail(CAP).itertuples(index=False):
        tags = set(r.tags)
        kind = ("bugcheck" if "bugcheck" in tags else "unexpected_shutdown" if "unexpected_shutdown" in tags
                else "disk" if "disk_error" in tags else "whea" if "hw_error" in tags else "other")
        out.append({"t": iso(r.ts_utc), "kind": kind, "detail": s(r.summary)})
    return out


def build(ctx: AnalysisContext) -> dict[str, Any]:
    return {"by_provider": by_provider(ctx), "crashes": crashes(ctx), "system_events": system_events(ctx)}
