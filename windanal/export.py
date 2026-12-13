"""Build dashboard_data (docs/data-schema.md §5) and write the analysis/ outputs (§4)."""

from __future__ import annotations

import csv
import json
import logging
import re
from itertools import islice
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd

from windanal import ENTITIES, SCHEMA_VERSION, __version__
from windanal.config import find_repo_dir
from windanal.context import AnalysisContext, Finding
from windanal.detect.rule_docs import load_glossary, load_rule_docs
from windanal.features import kpis
from windanal.features._util import clean, data_dict, iso, s
from windanal.features.lineage import build_process_trees
from windanal.report_html import render_summary_html
from windanal.stats import iso_utc
from windanal.summary import build_summary

log = logging.getLogger(__name__)

SCHEMA_PATH = Path(__file__).resolve().parent.parent / "schema" / "dashboard_data.schema.json"
ATTACK_RE = re.compile(r"^T\d{4}(\.\d{3})?$")
FIELD_CHARS = 1024  # cap for free-text per-event strings in the dashboard export (events.parquet keeps full data)
SEV_RANK = {"high": 3, "medium": 2, "low": 1, "info": 0}
EVENT_COLUMNS = ["t", "channel", "provider", "event_id", "level", "category", "subcategory", "record_id",
                 "summary", "user", "image", "src", "dst", "detail", "findings"]
DETAIL_FIELDS = ENTITIES



def csv_safe(value):
    """Neutralise spreadsheet formula injection: titles, entities and explanations carry text taken from
    event data (service, task and program names, command lines), which Excel would evaluate if a cell
    starts with = + - @ or a tab/CR."""
    if value is None:
        return ""
    v = str(value)
    return "'" + v if v[:1] in ("=", "+", "-", "@", "\t", "\r") else v

def event_keys(df: pd.DataFrame) -> pd.Series:
    return df["channel"] + "#" + df["record_id"].astype("int64").astype("str")


def finding_dict(f: Finding) -> dict[str, Any]:
    d: dict[str, Any] = {
        "id": f.id, "rule": f.rule, "title": f.title, "severity": f.severity, "score": round(float(f.score), 2),
        "attack": [a for a in f.attack if ATTACK_RE.match(a)], "category": f.category,
        "t_start": iso_utc(f.t_start), "t_end": iso_utc(f.t_end), "entity": f.entity, "why": f.why,
        "count": max(1, int(f.count)), "evidence": [e.to_dict() for e in f.evidence],
    }
    parts = getattr(f.score, "parts", None)
    if parts:
        d["score_parts"] = {k: float(v) for k, v in parts.items()}
    if f.indicators:
        d["indicators"] = [{"name": str(i.get("name")), "match": None if i.get("match") is None else str(i["match"])}
                           for i in f.indicators]
    if f.occurrences:
        d["occurrences"] = {str(k): int(v) for k, v in f.occurrences.items()}
    return d


def timezone_section(ctx: AnalysisContext) -> dict[str, Any]:
    tz = ctx.manifest.get("timezone") or {}
    offs = ctx.tz_offsets or [(ctx.window_start, int(tz.get("current_utc_offset_minutes") or 0))]
    return {"id": tz.get("id") or "UTC", "offsets": [{"from_utc": iso(t), "offset_minutes": int(m)} for t, m in offs]}


def select_event_rows(ctx: AnalysisContext, ev: pd.DataFrame, evidence_keys: set[str]) -> tuple[np.ndarray, int]:
    """Row positions (ascending) of the events to export; evidence rows are always included."""
    cap = int(ctx.settings["export"]["events_cap"])
    notable_pos = np.flatnonzero(ev["notable"].to_numpy())
    if len(notable_pos) > cap:
        sub = ev.iloc[notable_pos]
        lv = sub["level"].where(sub["level"].isin([1, 2, 3]), 9)
        order = pd.DataFrame({"sev": -sub["severity"].map(SEV_RANK).fillna(0).astype(int).to_numpy(),
                              "lv": lv.to_numpy(), "ts": -sub["ts_utc"].astype("int64").to_numpy()})
        keep = order.sort_values(["sev", "lv", "ts"], kind="stable").index[:cap]
        notable_pos = np.sort(notable_pos[keep.to_numpy()])
    ev_pos = np.flatnonzero(event_keys(ev).isin(evidence_keys).to_numpy()) if evidence_keys else np.array([], dtype=int)
    return np.union1d(notable_pos, ev_pos).astype(int), len(notable_pos)


def context_positions(ctx: AnalysisContext, ev: pd.DataFrame, findings: list[Finding]) -> np.ndarray:
    """Row positions of the events around each finding (±export.context_minutes of t_start and t_end), so the
    dashboard can show what else happened then. Only findings at or above export.context_min_severity; per
    finding and time point at most export.context_per_finding rows nearest to it; at most export.context_cap
    rows overall, filled in finding order (severity, then score), so a lower-ranked finding never displaces a
    higher-ranked one's context. Allowlisted events are left out."""
    exp = ctx.settings.get("export", {})
    minutes = float(exp.get("context_minutes", 0) or 0)
    per = int(exp.get("context_per_finding", 0) or 0)
    cap = int(exp.get("context_cap", 0) or 0)
    floor = SEV_RANK.get(str(exp.get("context_min_severity", "medium")), 2)
    empty = np.array([], dtype=int)
    if minutes <= 0 or per <= 0 or cap <= 0 or ev.empty:
        return empty
    allowed = np.ones(len(ev), dtype=bool)
    for col in ("allowlisted", "self_activity"):
        if col in ev.columns:
            allowed &= ~ev[col].fillna(False).astype(bool).to_numpy()
    cand = np.flatnonzero(allowed)
    t = ev["ts_utc"].dt.as_unit("ns").astype("int64").to_numpy()[cand]
    order = np.argsort(t, kind="stable")
    cand, t = cand[order], t[order]
    half = int(minutes * 60 * 1e9)
    out = empty
    for f in findings:
        if SEV_RANK.get(f.severity, 0) < floor:
            continue
        mine, centers = empty, []
        for ts in {f.t_start, f.t_end}:
            if ts is None or pd.isna(ts):
                continue
            c = pd.Timestamp(ts).value
            centers.append(c)
            a, b = int(np.searchsorted(t, c - half, "left")), int(np.searchsorted(t, c + half, "right"))
            if b - a > per:
                mid = int(np.searchsorted(t, c, "left"))
                a = max(a, min(mid - per // 2, b - per))
                b = a + per
            mine = np.union1d(mine, np.arange(a, b))
        new = np.setdiff1d(cand[mine.astype(int)], out) if len(mine) else empty
        room = cap - len(out)
        if len(new) > room:  # keep this finding's nearest events, then stop: later findings rank lower
            tn = ev["ts_utc"].dt.as_unit("ns").astype("int64").to_numpy()[new]
            dist = np.min(np.abs(tn[:, None] - np.array(centers)[None, :]), axis=1)
            new = new[np.argsort(dist, kind="stable")[:room]]
        out = np.union1d(out, new)
        if len(out) >= cap:
            break
    return out.astype(int)


def _cap_middle(v: Any, limit: int) -> Any:
    """Strings longer than ``limit`` keep their head and tail around a visible marker: task XML keeps its
    actions at the end, command lines their program at the start."""
    if not isinstance(v, str) or len(v) <= limit:
        return v
    marker = f" \u2026[{len(v) - limit} chars cut]\u2026 "
    keep = max(2, limit - len(marker))
    return v[:keep - keep // 2] + marker + v[len(v) - keep // 2:]


def event_details_section(ctx: AnalysisContext, ev: pd.DataFrame, keys: pd.Series, findings: list[Finding]) -> dict[str, Any]:
    """Raw fields of evidence events: event key -> {fields, data, message, tags, user_sid, pid}. ``fields`` are the
    normalised entities, ``data`` the raw EventData; ``message`` only for events without named data (classic
    events with ``_1``, ``_2`` … keys), where the rendered text is the only readable form. Values are capped at
    export.detail_value_chars; at most export.details_max events, taken in finding order."""
    exp = ctx.settings.get("export", {})
    limit = int(exp.get("detail_value_chars", 2048) or 2048)
    most = int(exp.get("details_max", 0) or 0)
    wanted: list[str] = []
    seen: set[str] = set()
    for f in findings:
        for e in f.evidence:
            if e.type == "event" and e.key not in seen:
                seen.add(e.key)
                wanted.append(e.key)
    if most <= 0 or not wanted:
        return {}
    wanted = wanted[:most]
    mask = keys.isin(set(wanted))
    sub = ev[mask]
    cols = [c for c in DETAIL_FIELDS if c in sub.columns]
    out: dict[str, Any] = {}
    for key, (_, r) in zip(keys[mask], sub.iterrows(), strict=False):
        fields: dict[str, Any] = {}
        for c in cols:
            v = s(r[c])
            if v is not None:
                fields[c] = _cap_middle(v, limit)
        tags = r.get("tags")
        data = data_dict(r.get("data_json"))
        named = any(not str(k).startswith("_") for k in data)
        out[key] = {
            "fields": fields,
            "data": {str(k): _cap_middle(s(v), limit) for k, v in data.items()},
            "message": None if named else _cap_middle(s(r.get("message")), limit),
            "tags": [str(x) for x in tags] if tags is not None and len(tags) else [],
            "user_sid": s(r.get("user_sid")),
            "pid": None if s(r.get("pid")) is None else int(r["pid"]),
        }
    return out


def _obj(series: pd.Series) -> list[Any]:
    return series.astype(object).where(series.notna(), None).tolist()


def _capped(series: pd.Series, limit: int = FIELD_CHARS) -> list[Any]:
    """Like _obj, but strings longer than `limit` are cut and end with an ellipsis so truncation is visible."""
    return [v[:limit - 1] + "\u2026" if isinstance(v, str) and len(v) > limit else v for v in _obj(series)]


def events_section(ctx: AnalysisContext, ev: pd.DataFrame, pos: np.ndarray, fids: pd.Series,
                   selection: str = "notable") -> dict[str, Any]:
    sub = ev.iloc[pos]
    chars = int(ctx.settings["export"]["message_chars"])
    dicts: dict[str, list[str | None]] = {}
    idx: dict[str, list[int]] = {}
    for col in ("channel", "provider", "category", "subcategory"):
        codes, uniques = pd.factorize(sub[col])
        dicts[col] = [str(u) for u in uniques]
        idx[col] = codes.tolist()
    epoch = pd.Timestamp("1970-01-01", tz="UTC")
    t_ms = ((sub["ts_utc"] - epoch) // pd.Timedelta(milliseconds=1)).astype("int64").tolist()
    port = pd.to_numeric(sub["dst_port"], errors="coerce")
    dst = sub["dst_host"].fillna(sub["dst_ip"])
    dst = dst.where(port.isna() | dst.isna(), dst + ":" + port.fillna(0).astype("int64").astype("str"))
    msg = sub["message"].astype("str").str.slice(0, chars)
    msg = msg.where(sub["message"].notna(), None)
    fl = fids.iloc[pos].tolist()
    rows = {
        "t": t_ms, "channel": idx["channel"], "provider": idx["provider"], "event_id": sub["event_id"].astype(int).tolist(),
        "level": sub["level"].astype(int).tolist(), "category": idx["category"], "subcategory": idx["subcategory"],
        "record_id": sub["record_id"].astype(int).tolist(), "summary": _capped(sub["summary"]), "user": _capped(sub["user"]),
        "image": _capped(sub["image"]), "src": _capped(sub["src_ip"]), "dst": _capped(dst), "detail": _obj(msg),
        "findings": [x if x else None for x in fl],
    }
    return {"total": int(len(ev)), "included": int(len(sub)), "cap": int(ctx.settings["export"]["events_cap"]),
            "selection": selection, "dicts": dicts, "columns": EVENT_COLUMNS, "rows": rows}


def build_dashboard_data(ctx: AnalysisContext, findings: list[Finding]) -> tuple[dict[str, Any], pd.DataFrame, np.ndarray]:
    """Returns (dashboard_data, events frame with finding_ids, positions of exported event rows)."""
    ctx.cache["findings"] = findings
    ev = ctx.events.copy()
    keys = event_keys(ev)
    ev_by_finding: dict[str, list[str]] = {}
    for f in findings:
        for e in f.evidence:
            if e.type == "event":
                ev_by_finding.setdefault(e.key, []).append(f.id or "")
    known = set(keys.unique()) if ev_by_finding else set()
    unresolved = [k for k in ev_by_finding if k not in known]
    if unresolved:
        log.error("%d evidence event key(s) not found in events (e.g. %s)", len(unresolved), unresolved[:3])
    fid_map = {k: sorted(set(v)) for k, v in ev_by_finding.items()}
    fids = pd.Series([fid_map.get(k, []) for k in keys], index=ev.index, dtype=object) if len(ev) else pd.Series([], dtype=object)
    ev["finding_ids"] = fids
    ev["notable"] = ev["notable"] | keys.isin(fid_map.keys())
    pos, _ = select_event_rows(ctx, ev, set(fid_map))
    around = context_positions(ctx, ev, findings)
    added = np.setdiff1d(around, pos)
    if len(added):
        pos = np.union1d(pos, added).astype(int)

    feats = ctx.features
    timeline = dict(feats["timeline"])
    marks = list(timeline["markers"])
    for f in findings:
        if f.t_start is not None and not pd.isna(f.t_start):
            marks.append({"t": iso_utc(f.t_start), "kind": "finding", "label": f.title[:160], "ref": f.id})
    marks.sort(key=lambda m: m["t"])
    timeline["markers"] = marks

    kp = kpis.build(ctx)
    data: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "generated_utc": iso_utc(pd.Timestamp.now(tz="UTC")),
        "generator": {"name": "windanal", "version": __version__},
        "host": ctx.manifest.get("host") or {"name": ctx.host},
        "timezone": timezone_section(ctx),
        "window": {"start_utc": iso(ctx.window_start), "end_utc": iso(ctx.window_end),
                   "days": (ctx.manifest.get("window") or {}).get("days"), "baseline_end_utc": iso(ctx.baseline_end)},
        "capabilities": feats["capabilities"],
        "kpis": kp,
        "timeline": timeline,
        "activity": feats["activity"],
        "programs": feats["programs"],
        "network": feats["network"],
        "services": feats["services"],
        "persistence": feats["persistence"],
        "auth": feats["auth"],
        "health": feats["health"],
        "coverage": feats["coverage"],
        "findings": [finding_dict(f) for f in findings],
        "events": events_section(ctx, ev, pos, fids, "notable+context" if len(added) else "notable"),
        "event_details": event_details_section(ctx, ev, keys, findings),
        "rules": load_rule_docs(),
        "glossary": load_glossary(),
        "process_trees": build_process_trees(ctx, findings),
    }
    data["summary"] = build_summary(ctx, findings, data)
    return clean(data), ev, pos


def _schema_path() -> Path:
    if SCHEMA_PATH.is_file():
        return SCHEMA_PATH
    cand = find_repo_dir("schema") / "dashboard_data.schema.json"
    if cand.is_file():
        return cand
    raise FileNotFoundError(
        f"Schema file not found at {SCHEMA_PATH} or {cand}. "
        "Run windanal from the repository root or install editably (pip install -e .)."
    )


def schema_errors(data: dict[str, Any], limit: int = 20) -> list[str]:
    import jsonschema

    schema = json.loads(_schema_path().read_text(encoding="utf-8"))
    v = jsonschema.Draft202012Validator(schema)
    return [f"{'/'.join(str(p) for p in e.absolute_path)}: {e.message[:200]}" for e in islice(v.iter_errors(data), limit)]


def write_outputs(ctx: AnalysisContext, findings: list[Finding], out_dir: Path,
                  dashboard_copy_dir: Path | None = None) -> dict[str, Path]:
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    data, ev, _ = build_dashboard_data(ctx, findings)
    errs = schema_errors(data)
    for e in errs:
        log.error("dashboard_data schema violation: %s", e)
    ctx.cache["schema_errors"] = errs
    text = json.dumps(data, ensure_ascii=False, allow_nan=False, separators=(",", ":"))
    paths = {
        "dashboard_data.json": out_dir / "dashboard_data.json",
        "dashboard_data.js": out_dir / "dashboard_data.js",
        "events.parquet": out_dir / "events.parquet",
        "findings.json": out_dir / "findings.json",
        "findings.csv": out_dir / "findings.csv",
        "summary.html": out_dir / "summary.html",
    }
    paths["dashboard_data.json"].write_text(text, encoding="utf-8", newline="\n")
    paths["dashboard_data.js"].write_text("window.WINDANAL_DATA = " + text + ";\n", encoding="utf-8", newline="\n")
    paths["summary.html"].write_text(render_summary_html(data), encoding="utf-8", newline="\n")
    ev.to_parquet(paths["events.parquet"], engine="pyarrow", index=False)
    paths["findings.json"].write_text(json.dumps(data["findings"], ensure_ascii=False, indent=1, allow_nan=False),
                                      encoding="utf-8", newline="\n")
    with open(paths["findings.csv"], "w", encoding="utf-8", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["id", "rule", "severity", "score", "category", "title", "entity", "t_start", "t_end", "count",
                    "attack", "evidence_count", "why"])
        for f in data["findings"]:
            w.writerow([f["id"], f["rule"], f["severity"], f["score"], f["category"], csv_safe(f["title"]),
                        csv_safe(f["entity"]), f["t_start"], f["t_end"], f["count"], ";".join(f["attack"]),
                        len(f["evidence"]), csv_safe(f["why"])])
    if dashboard_copy_dir is not None:
        d = Path(dashboard_copy_dir)
        d.mkdir(parents=True, exist_ok=True)
        (d / "dashboard_data.js").write_text("window.WINDANAL_DATA = " + text + ";\n", encoding="utf-8", newline="\n")
    ctx.cache["export_stats"] = {"json_bytes": len(text.encode("utf-8")), "events_total": data["events"]["total"],
                                 "events_included": data["events"]["included"]}
    return paths
