"""Event catalog loader and classifier (docs/data-schema.md §2).

Precedence (first hit wins): ``events`` entry with ``when`` > ``events`` entry without ``when`` >
``providers`` fallback (provider match before channel match) > generic (category ``other``).
The matching entry is resolved once per unique (provider, channel, event_id); ``when`` conditions
are evaluated per row only for keys that have ``when`` entries.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd
import yaml

from windanal import CATEGORIES, ENTITIES, SEVERITIES, TAGS

CATALOG_PATH = Path(__file__).parent / "catalog" / "events.yaml"
SYSTEM_FIELDS = frozenset({"@user_sid", "@pid", "@tid", "@provider"})
PLACEHOLDER_RE = re.compile(r"\{([A-Za-z_][A-Za-z0-9_]*)\}")
LEVEL_SEVERITY = {1: "high", 2: "medium", 3: "low"}


@dataclass
class Entry:
    idx: int
    id: str
    category: str
    subcategory: str
    severity: str
    tags: list[str] = field(default_factory=list)
    attack: list[str] = field(default_factory=list)
    summary: str | None = None
    fields: dict[str, list[str]] = field(default_factory=dict)  # entity -> candidate keys / @system fields
    when: dict[str, frozenset[str]] | None = None
    kind: str = "event"  # event | provider | generic
    channel: str | None = None


class Catalog:
    def __init__(self, doc: dict[str, Any]):
        if doc.get("version") != 1:
            raise ValueError(f"unsupported catalog version {doc.get('version')}")
        self.entries: list[Entry] = []
        self._by_pe: dict[tuple[str, int], list[Entry]] = {}
        self._fallbacks: list[tuple[dict[str, str], Entry]] = []
        for raw in doc.get("events", []):
            self._add_event(raw)
        for raw in doc.get("providers", []):
            self._add_provider(raw)
        self.generic: dict[str, Entry] = {}
        for sev in SEVERITIES:
            e = Entry(len(self.entries), "generic", "other", "unclassified", sev, kind="generic")
            self.entries.append(e)
            self.generic[sev] = e

    # ---- loading / validation -----------------------------------------------------------------
    @staticmethod
    def _check(raw: dict[str, Any], where: str) -> None:
        if raw["category"] not in CATEGORIES:
            raise ValueError(f"{where}: unknown category {raw['category']!r}")
        if raw["severity"] not in SEVERITIES:
            raise ValueError(f"{where}: unknown severity {raw['severity']!r}")
        for t in raw.get("tags", []) or []:
            if t not in TAGS:
                raise ValueError(f"{where}: unknown tag {t!r}")
        for ent in raw.get("fields", {}) or {}:
            if ent not in ENTITIES:
                raise ValueError(f"{where}: unknown entity {ent!r}")

    def _add_event(self, raw: dict[str, Any]) -> None:
        self._check(raw, raw["id"])
        fields: dict[str, list[str]] = {}
        for ent, val in (raw.get("fields") or {}).items():
            keys = [val] if isinstance(val, str) else list(val)
            for k in keys:
                if k.startswith("@") and k not in SYSTEM_FIELDS:
                    raise ValueError(f"{raw['id']}: bad system field {k!r}")
            fields[ent] = keys
        m = raw["match"]
        when = {k: frozenset(str(x) for x in v) for k, v in m["when"].items()} if m.get("when") else None
        e = Entry(len(self.entries), raw["id"], raw["category"], raw["subcategory"], raw["severity"],
                  list(raw.get("tags") or []), list(raw.get("attack") or []), raw.get("summary"), fields, when,
                  channel=m.get("channel"))
        self.entries.append(e)
        ids = m["event_id"] if isinstance(m["event_id"], list) else [m["event_id"]]
        provider = m.get("provider")
        for i in ids:
            self._by_pe.setdefault((provider, int(i)), []).append(e)

    def _add_provider(self, raw: dict[str, Any]) -> None:
        self._check(raw, f"provider fallback {raw['match']}")
        e = Entry(len(self.entries), "provider-fallback", raw["category"], raw["subcategory"], raw["severity"],
                  list(raw.get("tags") or []), list(raw.get("attack") or []), None, {}, None, kind="provider")
        self.entries.append(e)
        self._fallbacks.append((dict(raw["match"]), e))

    # ---- resolution ---------------------------------------------------------------------------
    def resolve(self, provider: str, channel: str, event_id: int) -> tuple[list[Entry], Entry | None]:
        """(when-entries in catalog order, base entry or None for generic) for one unique key."""
        cands = [e for e in self._by_pe.get((provider, int(event_id)), ())
                 if e.channel in (None, channel)]
        whens = [e for e in cands if e.when]
        plain = [e for e in cands if not e.when]
        plain.sort(key=lambda e: 0 if e.channel == channel else 1)
        if plain:
            return whens, plain[0]
        best: Entry | None = None
        best_rank = 9
        for m, e in self._fallbacks:
            if "provider" in m and m["provider"] != provider:
                continue
            if "channel" in m and m["channel"] != channel:
                continue
            rank = 0 if "provider" in m else 1
            if rank < best_rank:
                best, best_rank = e, rank
        return whens, best

    def classify(self, df: pd.DataFrame) -> np.ndarray:
        """Entry index (into ``self.entries``) for every row of ``df`` (needs provider/channel/event_id/level/data)."""
        n = len(df)
        out = np.full(n, -1, dtype=np.int64)
        if n == 0:
            return out
        gid = df.groupby(["provider", "channel", "event_id"], sort=False, dropna=False).ngroup().to_numpy()
        first_pos = pd.Series(np.arange(n)).groupby(gid).first().to_numpy()  # row position of each group's first row
        prov = df["provider"].to_numpy(dtype=object)
        chan = df["channel"].to_numpy(dtype=object)
        eid = df["event_id"].to_numpy()
        base = np.full(len(first_pos), -1, dtype=np.int64)
        when_groups: dict[int, list[Entry]] = {}
        for g, p in enumerate(first_pos):
            whens, b = self.resolve(prov[p], chan[p], int(eid[p]))
            if b is not None:
                base[g] = b.idx
            if whens:
                when_groups[g] = whens
        out = base[gid]
        if when_groups:
            data = df["data"].to_numpy(dtype=object)
            for g, whens in when_groups.items():
                pos = np.flatnonzero(gid == g)
                assigned = np.zeros(len(pos), dtype=bool)
                res = out[pos].copy()
                for e in whens:
                    todo = np.flatnonzero(~assigned)
                    if todo.size == 0:
                        break
                    hit = np.array([self._when_ok(e.when, data[pos[t]]) for t in todo], dtype=bool)
                    sel = todo[hit]
                    res[sel] = e.idx
                    assigned[sel] = True
                out[pos] = res
        generic_rows = np.flatnonzero(out < 0)
        if generic_rows.size:
            lv = pd.to_numeric(df["level"], errors="coerce").to_numpy()[generic_rows]
            for k, row in enumerate(generic_rows):
                v = lv[k]
                sev = LEVEL_SEVERITY.get(int(v), "info") if v == v else "info"
                out[row] = self.generic[sev].idx
        return out

    @staticmethod
    def _when_ok(when: dict[str, frozenset[str]], data: dict[str, Any]) -> bool:
        for k, accepted in when.items():
            v = data.get(k)
            if v is None or str(v) not in accepted:
                return False
        return True


_CACHE: dict[str, Catalog] = {}


def load_catalog(path: Path | str | None = None) -> Catalog:
    p = Path(path) if path else CATALOG_PATH
    key = str(p.resolve())
    if key not in _CACHE:
        _CACHE[key] = Catalog(yaml.safe_load(p.read_text(encoding="utf-8")))
    return _CACHE[key]
