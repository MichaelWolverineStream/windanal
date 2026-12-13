"""End-to-end analysis: ingest -> normalise -> SRUM -> features -> detect -> export."""

from __future__ import annotations

import logging
import time
from pathlib import Path

import pandas as pd

from windanal.allowlist import load_allowlist
from windanal.catalog import load_catalog
from windanal.config import load_settings
from windanal.context import AnalysisContext
from windanal.detect import run_detections
from windanal.export import write_outputs
from windanal.features import build_features
from windanal.features.capabilities import baseline_item
from windanal.ingest import load_collection
from windanal.normalize import derive_tz_offsets, normalize_events
from windanal.self_activity import mark_self_activity
from windanal.srum import parse_srum

log = logging.getLogger(__name__)


def run_analysis(collection: Path | str, out_dir: Path | str | None = None, settings_path: Path | None = None,
                 allowlist_path: Path | None = None, dashboard_copy_dir: Path | None = None) -> Path:
    t_all = time.perf_counter()
    timings: dict[str, float] = {}

    def stage(name: str, t0: float) -> None:
        timings[name] = time.perf_counter() - t0
        log.info("stage %-10s %.2fs", name, timings[name])

    collection = Path(collection)
    out = Path(out_dir) if out_dir else collection / "analysis"

    t0 = time.perf_counter()
    settings = load_settings(settings_path)
    allowlist = load_allowlist(allowlist_path)
    stage("config", t0)

    t0 = time.perf_counter()
    manifest, raw, snapshots = load_collection(collection)
    stage("ingest", t0)

    t0 = time.perf_counter()
    events = normalize_events(raw, load_catalog(), allowlist)
    del raw
    stage("normalize", t0)

    t0 = time.perf_counter()
    srum = None
    srum_path = collection / "srum" / "SRUDB.dat"
    if srum_path.exists() and ((manifest.get("telemetry") or {}).get("srum") or {}).get("status") == "copied":
        srum = parse_srum(srum_path)
    stage("srum", t0)

    win = manifest["window"]
    w_start = pd.Timestamp(win["start_utc"]).tz_convert("UTC")
    w_end = pd.Timestamp(win["end_utc"]).tz_convert("UTC")
    baseline_end = w_end - pd.Timedelta(days=float(settings["baseline"]["detection_days"]))
    ctx = AnalysisContext(
        manifest=manifest, host=(manifest.get("host") or {}).get("name") or "", window_start=w_start,
        window_end=w_end, baseline_end=baseline_end, settings=settings, allowlist=allowlist, events=events,
        snapshots=snapshots, srum=srum, tz_offsets=derive_tz_offsets(events, manifest, w_start),
    )
    base = baseline_item(ctx)
    if base["status"] != "ok":
        log.warning("baseline too short: %s. %s", base["detail"], base["impact"])

    t0 = time.perf_counter()
    mark_self_activity(ctx, collection)
    stage("self", t0)

    t0 = time.perf_counter()
    for name, secs in build_features(ctx).items():
        log.debug("feature %-12s %.2fs", name, secs)
        timings[f"feat:{name}"] = secs
    stage("features", t0)

    t0 = time.perf_counter()
    findings = run_detections(ctx)
    stage("detect", t0)
    counts = {k: sum(1 for f in findings if f.severity == k) for k in ("high", "medium", "low", "info")}
    ctx.cache["finding_counts"] = counts
    for err in ctx.cache.get("detector_errors", []):
        log.warning("detector %s failed: %s", err["detector"], err["error"])

    t0 = time.perf_counter()
    write_outputs(ctx, findings, out, dashboard_copy_dir)
    stage("export", t0)

    ctx.cache["timings"] = timings
    log.info("analysis finished in %.1fs -> %s", time.perf_counter() - t_all, out)
    run_analysis.last_context = ctx  # type: ignore[attr-defined]  # for tests / reporting
    return out
