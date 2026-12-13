"""kpis section (needs findings, so export calls it after detection)."""

from __future__ import annotations

from typing import Any

from windanal.context import AnalysisContext
from windanal.features._util import tag_mask


def uptime_pct(ctx: AnalysisContext) -> float | None:
    segs = ctx.cache.get("segments") or []
    total = sum((b - a).total_seconds() for a, b, _ in segs)
    if total <= 0:
        return None
    up = sum((b - a).total_seconds() for a, b, st in segs if st not in ("off", "sleep"))
    return round(100.0 * up / total, 1)


def build(ctx: AnalysisContext) -> dict[str, Any]:
    ev = ctx.events
    findings = ctx.cache.get("findings") or []
    sev = {"high": 0, "medium": 0, "low": 0, "info": 0}
    for f in findings:
        sev[f.severity] = sev.get(f.severity, 0) + 1
    chans = ctx.manifest.get("channels", [])
    f = ctx.features
    return {
        "events_total": int(len(ev)),
        "events_critical": int((ev["level"] == 1).sum()),
        "events_error": int((ev["level"] == 2).sum()),
        "events_warning": int((ev["level"] == 3).sum()),
        "findings": sev,
        "programs_unique": len((f.get("programs") or {}).get("items", [])),
        "destinations_unique": len((f.get("network") or {}).get("destinations", [])),
        "sessions": int(tag_mask(ctx, "session_logon").sum()),
        "uptime_pct": uptime_pct(ctx),
        "channels_collected": sum(1 for c in chans if c.get("status") == "collected"),
        "channels_denied": sum(1 for c in chans if c.get("status") == "denied"),
        "channels_disabled": sum(1 for c in chans if c.get("status") == "disabled"),
    }
