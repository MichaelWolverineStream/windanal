"""Shared in-memory contract between pipeline stages (ingest -> normalize -> features -> detect -> export).

The pipeline (windanal/pipeline.py) builds one AnalysisContext, feature builders add to
``ctx.features``, detectors return ``Finding`` objects, and export turns everything into
dashboard_data.json (docs/data-schema.md §5).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

import pandas as pd


@dataclass
class SrumData:
    """Parsed SRUM tables (windanal/srum.py). All timestamps tz-aware UTC; one row per app/user/hour sample.

    network_usage columns: ts_utc, app, user_sid, bytes_sent, bytes_recv, interface_luid, l2_profile_id
    app_usage columns:     ts_utc, app, user_sid, foreground_cycle_time, background_cycle_time,
                           foreground_bytes_read, foreground_bytes_written,
                           background_bytes_read, background_bytes_written
    connectivity columns:  ts_utc, interface_luid, l2_profile_id, connected_seconds
    ``app`` is the resolved SruDbIdMapTable string (exe path or package name), lower-cased.
    """

    network_usage: pd.DataFrame
    app_usage: pd.DataFrame
    connectivity: pd.DataFrame
    # optional App Timeline table: ts_utc, app, user_sid, duration_ms, in_focus_ms, user_input_ms (when present)
    app_timeline: pd.DataFrame | None = None


@dataclass
class Evidence:
    type: str  # "event" | "snapshot" | "srum"
    key: str  # event: "<channel>#<record_id>"; snapshot: item identifier; srum: app
    snapshot: str | None = None

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {"type": self.type, "key": self.key}
        if self.snapshot is not None:
            d["snapshot"] = self.snapshot
        return d


@dataclass
class Finding:
    """A detection result. ``id`` is assigned by export (F0001.. ordered by severity, score).

    ``score`` may be a ``windanal.detect.scoring.Score`` (a float that remembers its parts) and ``evidence`` an
    ``EvidenceList`` (a list that remembers per-day counts of *all* rows it was built from, not only the
    capped sample). Export reads both through ``getattr`` so plain floats/lists keep working.
    ``indicators``: what matched, as ``{"name": ..., "match": <matched text or None>}`` (for highlighting)."""

    rule: str
    title: str
    severity: str  # info | low | medium | high
    score: float
    category: str  # one of windanal.CATEGORIES
    why: str  # human explanation: observed vs baseline
    entity: str | None = None
    attack: list[str] = field(default_factory=list)
    t_start: pd.Timestamp | None = None
    t_end: pd.Timestamp | None = None
    count: int = 1
    evidence: list[Evidence] = field(default_factory=list)
    id: str | None = None
    indicators: list[dict[str, str | None]] = field(default_factory=list)
    occurrences: dict[str, int] | None = None

    def __post_init__(self) -> None:
        if self.occurrences is None:
            self.occurrences = getattr(self.evidence, "daily", None)


@dataclass
class AnalysisContext:
    manifest: dict[str, Any]
    host: str
    window_start: pd.Timestamp  # tz-aware UTC
    window_end: pd.Timestamp  # tz-aware UTC
    baseline_end: pd.Timestamp  # window_end - detection_days; [window_start, baseline_end) = baseline
    settings: dict[str, Any]
    allowlist: Any  # windanal.allowlist.Allowlist
    # Normalised events: columns of events.parquet (docs/data-schema.md §4) except finding_ids.
    # Sorted by ts_utc. Index is a RangeIndex. ``ts_utc`` is datetime64[ns, UTC].
    events: pd.DataFrame
    snapshots: dict[str, dict[str, Any]]  # snapshot name -> envelope dict (status, items, ...)
    srum: SrumData | None
    tz_offsets: list[tuple[pd.Timestamp, int]]  # (from_utc, offset_minutes), ascending
    features: dict[str, Any] = field(default_factory=dict)  # section name -> dashboard_data section
    cache: dict[str, Any] = field(default_factory=dict)  # private memo space (never exported)

    def snapshot_items(self, name: str) -> list[dict[str, Any]]:
        env = self.snapshots.get(name)
        if not env or env.get("status") != "ok":
            return []
        return list(env.get("items") or [])

    def snapshot_ok(self, name: str) -> bool:
        env = self.snapshots.get(name)
        return bool(env) and env.get("status") == "ok"

    @property
    def detection_events(self) -> pd.DataFrame:
        return self.events[self.events["ts_utc"] >= self.baseline_end]

    @property
    def baseline_events(self) -> pd.DataFrame:
        return self.events[self.events["ts_utc"] < self.baseline_end]

    def local_offset_minutes(self, ts: pd.Timestamp) -> int:
        off = self.tz_offsets[0][1] if self.tz_offsets else 0
        for start, minutes in self.tz_offsets:
            if ts >= start:
                off = minutes
            else:
                break
        return off


def event_key(channel: str, record_id: int) -> str:
    return f"{channel}#{int(record_id)}"
