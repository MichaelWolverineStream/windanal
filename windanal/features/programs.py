"""programs section: unique programs (events, SRUM, prefetch, running processes) and parent->child edges."""

from __future__ import annotations

from typing import Any

import pandas as pd

from windanal.context import AnalysisContext
from windanal.detect.common import norm_path, signature_of
from windanal.features._util import iso, process_names, tag_mask
from windanal.stats import rarity

CAP = 3000
SOURCE_PREFIX = {"Microsoft-Windows-Security-Auditing": "security", "Microsoft-Windows-Sysmon": "sysmon",
                 "PowerShell": "ps", "Microsoft-Windows-Shell-Core": "shellcore",
                 "Microsoft-Windows-TaskScheduler": "tasksched"}


def source_label(provider: str, event_id: int) -> str:
    pre = SOURCE_PREFIX.get(provider) or str(provider).rsplit("-", 1)[-1].lower().replace(" ", "")
    return f"{pre}_{event_id}"


class _Item:
    __slots__ = ("image", "name", "count", "first", "last", "users", "parents", "sources")

    def __init__(self, image: str, name: str):
        self.image, self.name = image, name
        self.count = 0
        self.first: pd.Timestamp | None = None
        self.last: pd.Timestamp | None = None
        self.users: set[str] = set()
        self.parents: set[str] = set()
        self.sources: set[str] = set()

    def see(self, first: pd.Timestamp, last: pd.Timestamp, n: int) -> None:
        self.count += n
        self.first = first if self.first is None or first < self.first else self.first
        self.last = last if self.last is None or last > self.last else self.last


def _sources_of(grp: pd.DataFrame) -> set[str]:
    pairs = grp[["provider", "event_id"]].drop_duplicates().itertuples(index=False)
    return {source_label(p, int(e)) for p, e in pairs}


def _name(path: str) -> str:
    return path.replace("/", "\\").rsplit("\\", 1)[-1].lower()


def build(ctx: AnalysisContext) -> dict[str, Any]:
    ev = ctx.events
    items: dict[str, _Item] = {}

    def get(path: str) -> _Item:
        key = norm_path(path) or path.lower()
        it = items.get(key)
        if it is None:
            it = items[key] = _Item(path, _name(path))
        return it

    # 1) process-start events
    mask = tag_mask(ctx, "process_start", "ps_engine_start") & ev["image"].notna().to_numpy()
    procs = ev[mask]
    edges: dict[tuple[str, str], list[Any]] = {}
    if not procs.empty:
        g = procs.groupby("image_norm", sort=False)
        for key, grp in g:
            it = items.setdefault(key, _Item(str(grp["image"].iloc[-1]), str(grp["image_name"].iloc[-1])))
            it.see(grp["ts_utc"].min(), grp["ts_utc"].max(), len(grp))
            it.users.update(grp["user"].dropna().unique().tolist()[:20])
            it.parents.update(grp["parent_name"].dropna().unique().tolist()[:20])
            it.sources.update(_sources_of(grp))
        pe = procs[procs["parent_name"].notna() & procs["image_name"].notna()]
        if not pe.empty:
            for (par, ch), grp in pe.groupby(["parent_name", "image_name"], sort=False):
                edges[(par, ch)] = [len(grp), grp["ts_utc"].min()]

    # 1b) process starts that only carry a bare command (no directory), e.g. Shell-Core 9707
    bare = ev[tag_mask(ctx, "process_start") & ev["image"].isna().to_numpy() & ev["cmdline"].notna().to_numpy()]
    if not bare.empty:
        bn = process_names(bare)
        by_name = {i.name: i for i in items.values()}
        for nm, grp in bare.groupby(bn):
            it = by_name.get(nm) or items.setdefault("name:" + nm, _Item(nm, nm))
            it.see(grp["ts_utc"].min(), grp["ts_utc"].max(), len(grp))
            it.users.update(grp["user"].dropna().unique().tolist()[:20])
            it.sources.update(_sources_of(grp))

    # 2) SRUM
    fg: dict[str, float] = {}
    sent: dict[str, float] = {}
    recv: dict[str, float] = {}
    srum = ctx.srum
    if srum is not None:
        for tbl in (srum.app_usage, srum.network_usage):
            if tbl is None or tbl.empty:
                continue
            t = tbl[tbl["app"].astype("string").str.contains("\\", regex=False, na=False)]
            for app, grp in t.groupby("app"):
                it = get(str(app))
                it.see(grp["ts_utc"].min(), grp["ts_utc"].max(), len(grp))
                it.sources.add("srum")
        if not srum.network_usage.empty:
            for app, grp in srum.network_usage.groupby("app"):
                k = norm_path(str(app)) or str(app)
                sent[k] = float(grp["bytes_sent"].sum())
                recv[k] = float(grp["bytes_recv"].sum())
        if srum.app_timeline is not None and not srum.app_timeline.empty:
            for app, grp in srum.app_timeline.groupby("app"):
                fg[norm_path(str(app)) or str(app)] = float(grp["in_focus_ms"].fillna(0).sum()) / 1000.0

    # 3) prefetch (executable names only)
    names = {it.name: it for it in items.values()}
    for p in ctx.snapshot_items("prefetch"):
        exe = p.get("executable")
        if not exe:
            continue
        nm = str(exe).lower()
        it = names.get(nm)
        created = pd.to_datetime(p.get("created_utc"), utc=True, errors="coerce")
        modified = pd.to_datetime(p.get("modified_utc"), utc=True, errors="coerce")
        if it is None:
            it = items.setdefault("prefetch:" + nm, _Item(str(exe), nm))
            names[nm] = it
            first = created if pd.notna(created) else modified
            if pd.notna(first):
                it.see(first, modified if pd.notna(modified) else first, 1)
        it.sources.add("prefetch")

    # 4) processes snapshot
    running: set[str] = set()
    snap_time = pd.to_datetime((ctx.snapshots.get("processes") or {}).get("collected_utc"), utc=True, errors="coerce")
    for p in ctx.snapshot_items("processes"):
        path = p.get("path")
        if not path:
            continue
        key = norm_path(path)
        running.add(key)
        if key not in items:
            created = pd.to_datetime(p.get("created_utc"), utc=True, errors="coerce")
            t = created if pd.notna(created) else snap_time
            it = items[key] = _Item(str(path), _name(str(path)))
            if pd.notna(t):
                it.see(t, t, 1)
        items[key].sources.add("snapshot")

    total = sum(i.count for i in items.values())
    out = []
    for key, it in items.items():
        if it.first is None:
            continue
        signed, signer = signature_of(ctx, it.image)
        # only process-event / SRUM sightings define "new"; snapshot-only items were not observed starting
        observed = it.sources - {"snapshot", "prefetch"}
        new = bool(observed) and it.first >= ctx.baseline_end
        out.append({
            "image": it.image, "name": it.name, "count": int(it.count),
            "first_seen_utc": iso(it.first), "last_seen_utc": iso(it.last),
            "users": sorted(it.users)[:10], "parents": sorted(it.parents)[:10],
            "signed": signed, "signer": signer, "sources": sorted(it.sources),
            "rarity": round(rarity(int(it.count), int(total)), 3), "new_in_detection": new,
            "running_now": key in running,
            "foreground_seconds": fg.get(key), "bytes_sent": sent.get(key), "bytes_recv": recv.get(key),
            "_last": it.last,
        })
    out.sort(key=lambda r: r["_last"], reverse=True)
    if len(out) > CAP:
        keep = [r for r in out if r["new_in_detection"] or r["count"] <= 2]
        rest = [r for r in out if not (r["new_in_detection"] or r["count"] <= 2)]
        out = (keep + rest)[:CAP]
        out.sort(key=lambda r: r["_last"], reverse=True)
    for r in out:
        del r["_last"]
    edge_out = [{"parent": p, "child": c, "count": int(v[0]), "first_seen_utc": iso(v[1]),
                 "new_in_detection": bool(v[1] >= ctx.baseline_end)} for (p, c), v in edges.items()]
    edge_out.sort(key=lambda e: e["count"], reverse=True)
    ctx.cache["programs_total"] = len(out)
    return {"items": out, "edges": edge_out[:5000]}


__all__ = ["build"]
