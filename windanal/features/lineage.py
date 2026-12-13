"""Process lineage for findings (dashboard_data.process_trees, docs/data-schema.md §5).

Process-creation events are linked into parent/child trees:

- Sysmon 1: ``ProcessGuid`` / ``ParentProcessGuid`` (exact).
- Security 4688: ``NewProcessId`` / ``ProcessId`` (hex PIDs). PIDs are reused, so the parent is the latest
  creation of that PID at or before the child, preferring one whose image matches ``ParentProcessName``.

A 4688 and a Sysmon 1 for the same start (same PID and image within 2 s) become one node. A parent whose
creation was not logged appears as an ``inferred`` node built from the child's parent image.

The focus processes of a finding are its process-creation evidence, Sysmon evidence events (by
``ProcessGuid``/``SourceProcessGuid``) and PowerShell-channel evidence (by the emitting process id).
"""

from __future__ import annotations

import bisect
import json
from dataclasses import dataclass, field
from typing import Any

import pandas as pd

from windanal.context import AnalysisContext, Finding, event_key
from windanal.stats import iso_utc

SYSMON_CHANNEL = "Microsoft-Windows-Sysmon/Operational"
PS_CHANNELS = frozenset({"Windows PowerShell", "Microsoft-Windows-PowerShell/Operational", "PowerShellCore/Operational"})
MAX_ANCESTORS = 4
MAX_DESC_DEPTH = 2
MAX_CHILDREN = 8
MAX_NODES = 40
MAX_FOCUS = 5
MAX_TREES = 300
CMD_CHARS = 1024
MERGE_SECONDS = 2.0
INTEGRITY = {"S-1-16-0": "Untrusted", "S-1-16-4096": "Low", "S-1-16-8192": "Medium", "S-1-16-8448": "Medium Plus",
             "S-1-16-12288": "High", "S-1-16-16384": "System", "S-1-16-20480": "Protected"}


@dataclass
class Proc:
    id: int
    t: pd.Timestamp | None
    pid: int | None
    ppid: int | None
    image: str | None
    parent_image: str | None = None
    parent_cmdline: str | None = None
    cmdline: str | None = None
    user: str | None = None
    integrity: str | None = None
    guid: str | None = None
    pguid: str | None = None
    key: str | None = None
    source: str = "inferred"  # sysmon | security | inferred
    keys: list[str] = field(default_factory=list)


def _pid(v: Any) -> int | None:
    if v is None or (isinstance(v, float) and pd.isna(v)):
        return None
    s = str(v).strip()
    try:
        return int(s, 16) if s.lower().startswith("0x") else int(s)
    except ValueError:
        return None


def _base(path: str | None) -> str:
    return str(path or "").replace("/", "\\").rsplit("\\", 1)[-1].lower()


def _s(v: Any) -> str | None:
    """String or None; "-" and the NULL SID (what 4688 writes for an absent target principal) count as missing."""
    if v is None or (isinstance(v, float) and pd.isna(v)) or v in ("", "-", "S-1-0-0"):
        return None
    return str(v)


def _data(raw: Any) -> dict[str, Any]:
    if isinstance(raw, dict):
        return raw
    try:
        return json.loads(raw) if raw else {}
    except (TypeError, ValueError):
        return {}


class Lineage:
    """Index over every process creation in the collection."""

    def __init__(self, events: pd.DataFrame):
        self.procs: list[Proc] = []
        self.by_guid: dict[str, Proc] = {}
        self.by_key: dict[str, Proc] = {}
        self.by_pid: dict[int, list[Proc]] = {}
        self._pid_t: dict[int, list[int]] = {}
        self._inferred: dict[tuple[int | None, str], Proc] = {}
        self.parent: dict[int, Proc | None] = {}
        self.children: dict[int, list[Proc]] = {}
        if events.empty:
            return
        sel = events[((events["channel"] == SYSMON_CHANNEL) & (events["event_id"] == 1))
                     | ((events["channel"] == "Security") & (events["event_id"] == 4688))]
        sysmon_by_pid: dict[int, list[Proc]] = {}
        security: list[Proc] = []
        for ch, rid, ts, raw in zip(sel["channel"], sel["record_id"], sel["ts_utc"], sel["data_json"], strict=False):
            d = _data(raw)
            key = event_key(ch, int(rid))
            if ch == SYSMON_CHANNEL:
                p = Proc(id=len(self.procs), t=ts, pid=_pid(d.get("ProcessId")), ppid=_pid(d.get("ParentProcessId")),
                         image=_s(d.get("Image")), parent_image=_s(d.get("ParentImage")),
                         parent_cmdline=_s(d.get("ParentCommandLine")), cmdline=_s(d.get("CommandLine")),
                         user=_s(d.get("User")), integrity=_s(d.get("IntegrityLevel")),
                         guid=_s(d.get("ProcessGuid")), pguid=_s(d.get("ParentProcessGuid")),
                         key=key, source="sysmon", keys=[key])
                self.procs.append(p)
                if p.pid is not None:
                    sysmon_by_pid.setdefault(p.pid, []).append(p)
            else:
                user = _s(d.get("TargetUserName")) or _s(d.get("SubjectUserName"))
                dom = _s(d.get("TargetDomainName")) if _s(d.get("TargetUserName")) else _s(d.get("SubjectDomainName"))
                label = _s(d.get("MandatoryLabel"))
                security.append(Proc(id=-1, t=ts, pid=_pid(d.get("NewProcessId")), ppid=_pid(d.get("ProcessId")),
                                     image=_s(d.get("NewProcessName")), parent_image=_s(d.get("ParentProcessName")),
                                     cmdline=_s(d.get("CommandLine")), user=f"{dom}\\{user}" if dom and user else user,
                                     integrity=INTEGRITY.get(label or "", label), key=key, source="security",
                                     keys=[key]))
        for p in security:
            twin = None
            for s in sysmon_by_pid.get(p.pid, []) if p.pid is not None else []:
                if _base(s.image) == _base(p.image) and abs((s.t - p.t).total_seconds()) <= MERGE_SECONDS:
                    twin = s
                    break
            if twin is not None:
                twin.keys.append(p.key or "")
                twin.cmdline = twin.cmdline or p.cmdline
                continue
            p.id = len(self.procs)
            self.procs.append(p)
        self.procs.sort(key=lambda x: x.t)
        for i, p in enumerate(self.procs):
            p.id = i
            for k in p.keys:
                self.by_key[k] = p
            if p.guid:
                self.by_guid[p.guid.lower()] = p
            if p.pid is not None:
                self.by_pid.setdefault(p.pid, []).append(p)
        self._pid_t = {pid: [int(x.t.value) for x in lst] for pid, lst in self.by_pid.items()}
        for p in list(self.procs):
            par = self._find_parent(p)
            self.parent[p.id] = par
            if par is not None:
                self.children.setdefault(par.id, []).append(p)

    def latest(self, pid: int | None, t: pd.Timestamp | None, image: str | None = None) -> Proc | None:
        """Latest creation of ``pid`` at or before ``t`` (1 s tolerance); with ``image``, the latest one whose
        image matches, else None."""
        if pid is None or pid not in self.by_pid:
            return None
        lst = self.by_pid[pid]
        hi = len(lst) if t is None else bisect.bisect_right(self._pid_t[pid], int(t.value) + 1_000_000_000)
        want = _base(image) if image else None
        for j in range(hi - 1, -1, -1):
            if want is None or _base(lst[j].image) == want:
                return lst[j]
        return None

    def _find_parent(self, p: Proc) -> Proc | None:
        if p.pguid and p.pguid.lower() in self.by_guid:
            par = self.by_guid[p.pguid.lower()]
            return par if par is not p else None
        if p.ppid is not None:
            par = self.latest(p.ppid, p.t, p.parent_image) if p.parent_image else self.latest(p.ppid, p.t)
            if par is not None and par is not p:
                return par
        if not p.parent_image:
            return None
        k = (p.ppid, p.parent_image.lower())
        if k not in self._inferred:
            inf = Proc(id=len(self.procs), t=None, pid=p.ppid, ppid=None, image=p.parent_image,
                       cmdline=p.parent_cmdline, source="inferred")
            self.procs.append(inf)
            self._inferred[k] = inf
            self.parent[inf.id] = None
        return self._inferred[k]

    def focus_for(self, rows: pd.DataFrame) -> list[Proc]:
        """Processes an event set points at (creation events, Sysmon process GUIDs, PowerShell process ids)."""
        out: list[Proc] = []
        for ch, rid, ts, pid, raw in zip(rows["channel"], rows["record_id"], rows["ts_utc"], rows["pid"],
                                         rows["data_json"], strict=False):
            p = self.by_key.get(event_key(ch, int(rid)))
            if p is None and ch == SYSMON_CHANNEL:
                d = _data(raw)
                g = _s(d.get("ProcessGuid")) or _s(d.get("SourceProcessGuid"))
                p = self.by_guid.get(g.lower()) if g else None
            if p is None and ch in PS_CHANNELS:
                p = self.latest(_pid(pid), ts)
            if p is not None and p not in out:
                out.append(p)
            if len(out) >= MAX_FOCUS:
                break
        return out

    def tree(self, focus: list[Proc]) -> dict[str, Any]:
        include: dict[int, Proc] = {}
        truncated = False
        for f in focus:
            chain, cur = [f], f
            for _ in range(MAX_ANCESTORS):
                cur = self.parent.get(cur.id)
                if cur is None:
                    break
                chain.append(cur)
            else:
                truncated = truncated or self.parent.get(cur.id) is not None
            for p in reversed(chain):
                include.setdefault(p.id, p)
        frontier = list(focus)
        for _ in range(MAX_DESC_DEPTH):
            nxt = []
            for p in frontier:
                kids = self.children.get(p.id, [])
                if len(kids) > MAX_CHILDREN:
                    truncated = True
                for c in kids[:MAX_CHILDREN]:
                    if len(include) >= MAX_NODES:
                        truncated = True
                        break
                    if c.id not in include:
                        include[c.id] = c
                        nxt.append(c)
            frontier = nxt
        focus_ids = {f.id for f in focus}
        nodes = []
        for p in sorted(include.values(), key=lambda x: (x.t is not None, x.t.value if x.t is not None else 0)):
            par = self.parent.get(p.id)
            cmd = p.cmdline
            if cmd and len(cmd) > CMD_CHARS:
                cmd = cmd[:CMD_CHARS - 1] + "\u2026"
            nodes.append({
                "id": f"p{p.id}", "parent": f"p{par.id}" if par is not None and par.id in include else None,
                "image": p.image, "cmdline": cmd, "pid": p.pid, "user": p.user, "integrity": p.integrity,
                "t": iso_utc(p.t) if p.t is not None else None, "key": p.key, "source": p.source,
                "focus": p.id in focus_ids,
            })
        return {"nodes": nodes, "truncated": truncated}


def build_process_trees(ctx: AnalysisContext, findings: list[Finding]) -> dict[str, dict[str, Any]]:
    """finding id -> {nodes, truncated}, for findings whose evidence points at a logged process."""
    ev = ctx.events
    wanted = {e.key for f in findings for e in f.evidence if e.type == "event"}
    if ev.empty or not wanted:
        return {}
    keys = ev["channel"] + "#" + ev["record_id"].astype("int64").astype("str")
    rows = ev[keys.isin(wanted)].assign(_key=keys[keys.isin(wanted)])
    if rows.empty:
        return {}
    relevant = rows["channel"].isin(PS_CHANNELS | {SYSMON_CHANNEL}) | (
        (rows["channel"] == "Security") & (rows["event_id"] == 4688))
    if not relevant.any():
        return {}
    lin = getattr(ctx, "cache", {}).get("lineage") or Lineage(ev)
    if not lin.procs:
        return {}
    by_key = {k: i for i, k in zip(rows.index, rows["_key"], strict=False)}
    out: dict[str, dict[str, Any]] = {}
    for f in findings:
        if len(out) >= MAX_TREES:
            break
        idx = [by_key[e.key] for e in f.evidence if e.type == "event" and e.key in by_key]
        if not idx or f.id is None:
            continue
        focus = lin.focus_for(rows.loc[idx])
        if focus:
            out[f.id] = lin.tree(focus)
    return out
