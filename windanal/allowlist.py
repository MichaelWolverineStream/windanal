"""Allowlist (config/allowlist.yaml, docs/data-schema.md §3.1)."""

from __future__ import annotations

import ipaddress
import re
import warnings
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pandas as pd
import yaml


@dataclass
class EventRule:
    provider: str | None = None
    channel: str | None = None
    event_ids: frozenset[int] | None = None
    levels: frozenset[int] | None = None
    match: dict[str, re.Pattern[str]] | None = None  # column -> regex (search), all must match
    reason: str = ""


@dataclass
class FindingRule:
    rule: str | None
    entity_re: re.Pattern[str] | None
    reason: str = ""


@dataclass
class Allowlist:
    events: list[EventRule] = field(default_factory=list)
    findings: list[FindingRule] = field(default_factory=list)
    programs: list[re.Pattern[str]] = field(default_factory=list)
    destinations: list[re.Pattern[str]] = field(default_factory=list)
    src_nets: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = field(default_factory=list)

    # ---- events -------------------------------------------------------------------------------
    def event_mask(self, df: pd.DataFrame) -> pd.Series:
        """Boolean Series aligned to ``df``: True where an event matches any suppress_events rule."""
        mask = pd.Series(False, index=df.index)
        if df.empty:
            return mask
        for r in self.events:
            m = pd.Series(True, index=df.index)
            if r.provider is not None:
                m &= df["provider"] == r.provider
            if r.channel is not None:
                m &= df["channel"] == r.channel
            if r.event_ids is not None:
                m &= df["event_id"].isin(list(r.event_ids))
            if r.levels is not None:
                m &= df["level"].fillna(0).astype(int).isin(list(r.levels))
            for col, rx in (r.match or {}).items():
                if col not in df.columns:
                    m &= False
                    break
                with warnings.catch_warnings():  # user regexes may contain groups; only the match matters
                    warnings.filterwarnings("ignore", "This pattern is interpreted as a regular expression")
                    m &= df[col].astype("string").str.contains(rx, na=False)
            mask |= m
        return mask

    # ---- findings -----------------------------------------------------------------------------
    def finding_suppressed(self, rule: str, entity: str | None) -> bool:
        for r in self.findings:
            if r.rule is not None and r.rule != rule:
                continue
            if r.entity_re is not None and not (entity and r.entity_re.search(entity)):
                continue
            return True
        return False

    # ---- known good ---------------------------------------------------------------------------
    def known_good_program(self, image_norm: str | None) -> bool:
        return bool(image_norm) and any(p.search(image_norm) for p in self.programs)

    def known_good_destination(self, value: str | None) -> bool:
        return bool(value) and any(p.search(value) for p in self.destinations)

    def known_good_src_ip(self, value: str | None) -> bool:
        if not value:
            return False
        try:
            ip = ipaddress.ip_address(str(value).strip("[]").split("%")[0])
        except ValueError:
            return False
        return any(ip in net for net in self.src_nets)


def _ids(v: Any) -> frozenset[int] | None:
    if v is None:
        return None
    if isinstance(v, list):
        return frozenset(int(x) for x in v)
    return frozenset({int(v)})


def load_allowlist(path: Path | None) -> Allowlist:
    if path is None or not Path(path).exists():
        return Allowlist()
    doc = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
    if doc.get("version", 1) != 1:
        raise ValueError(f"{path}: unsupported allowlist version {doc.get('version')}")
    al = Allowlist()
    for r in doc.get("suppress_events") or []:
        al.events.append(EventRule(
            provider=r.get("provider"), channel=r.get("channel"), event_ids=_ids(r.get("event_id")),
            levels=_ids(r.get("levels")), reason=r.get("reason", ""),
            match={str(k): re.compile(str(v)) for k, v in (r.get("match") or {}).items()} or None,
        ))
    for r in doc.get("suppress_findings") or []:
        rx = r.get("entity_regex")
        al.findings.append(FindingRule(rule=r.get("rule"), entity_re=re.compile(rx) if rx else None,
                                       reason=r.get("reason", "")))
    kg = doc.get("known_good") or {}
    al.programs = [re.compile(x, re.I) for x in kg.get("programs") or []]
    al.destinations = [re.compile(x, re.I) for x in kg.get("destinations") or []]
    for x in kg.get("src_ips") or []:
        al.src_nets.append(ipaddress.ip_network(str(x), strict=False))
    return al
