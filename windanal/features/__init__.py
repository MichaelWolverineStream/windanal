"""Feature builders: one module per dashboard_data section, each ``build(ctx) -> dict``."""

from __future__ import annotations

import logging
import time

from windanal.context import AnalysisContext
from windanal.features import (
    activity,
    auth,
    capabilities,
    coverage,
    health,
    kpis,
    network,
    persistence,
    programs,
    services,
    timeline,
)

log = logging.getLogger(__name__)

# order matters: activity first (detectors read ctx.features["activity"]["active_hours"]);
# coverage after activity (gap detection uses the activity segments); kpis last, after detection.
SECTIONS = [
    ("activity", activity.build),
    ("timeline", timeline.build),
    ("programs", programs.build),
    ("network", network.build),
    ("services", services.build),
    ("persistence", persistence.build),
    ("auth", auth.build),
    ("health", health.build),
    ("coverage", coverage.build),
    ("capabilities", capabilities.build),
]


def build_features(ctx: AnalysisContext) -> dict[str, float]:
    """Populate ``ctx.features`` for every section except ``kpis``; returns per-section seconds."""
    timings: dict[str, float] = {}
    for name, fn in SECTIONS:
        t0 = time.perf_counter()
        ctx.features[name] = fn(ctx)
        timings[name] = time.perf_counter() - t0
    return timings


__all__ = ["build_features", "kpis", "SECTIONS"]
