"""persistence section: scheduled tasks, autoruns, installs, WMI."""

from __future__ import annotations

from typing import Any

import pandas as pd

from windanal.context import AnalysisContext
from windanal.detect.common import signature_of
from windanal.features._util import data_dict, iso, s, tag_rows
from windanal.features.services import service_exe

INSTALL_CAP = 2000


def _task_key(p: Any) -> str:
    return str(p or "").strip().lstrip("\\").lower()


def _fmt_ts(v: Any) -> str | None:
    t = pd.to_datetime(v, utc=True, errors="coerce")
    if pd.isna(t) or t.year < 1990:
        return None
    return iso(t)


def tasks(ctx: AnalysisContext) -> list[dict[str, Any]]:
    changed = set()
    for r in tag_rows(ctx, "task_created", "task_updated").itertuples(index=False):
        if r.task_name:
            changed.add(_task_key(r.task_name))
    out = []
    for it in ctx.snapshot_items("scheduled_tasks"):
        acts = "; ".join(
            " ".join(x for x in (a.get("execute"), a.get("arguments")) if x) for a in (it.get("actions") or [])
            if isinstance(a, dict))
        trig = "; ".join(
            " ".join(x for x in (t.get("type"), "(disabled)" if t.get("enabled") is False else None,
                                 f"@{t['start']}" if t.get("start") else None,
                                 f"every {t['repetition_interval']}" if t.get("repetition_interval") else None) if x)
            for t in (it.get("triggers") or []) if isinstance(t, dict))
        out.append({"path": it.get("path") or it.get("name"), "state": s(it.get("state")), "author": it.get("author"),
                    "actions": acts, "triggers": trig, "last_run_utc": _fmt_ts(it.get("last_run_utc")),
                    "last_result": s(it.get("last_result")), "hidden": bool(it.get("hidden")),
                    "changed_in_window": _task_key(it.get("path") or it.get("name")) in changed})
    return out


def autoruns(ctx: AnalysisContext) -> list[dict[str, Any]]:
    out = []
    for it in ctx.snapshot_items("autoruns"):
        signed, signer = signature_of(ctx, service_exe(it.get("command")))
        out.append({"location": it.get("location"), "name": it.get("name"), "command": it.get("command"),
                    "signed": signed, "signer": signer})
    return out


def installs(ctx: AnalysisContext) -> list[dict[str, Any]]:
    rows = tag_rows(ctx, "install", "uninstall", "driver_install", "update_install")
    out = []
    for r in rows.tail(INSTALL_CAP).itertuples(index=False):
        tags = set(r.tags)
        prov = r.provider or ""
        if "driver_install" in tags:
            kind = "driver"
        elif "update_install" in tags and "MsiInstaller" not in prov:
            kind = "update"
        elif "AppX" in prov or "AppX" in (r.channel or ""):
            kind = "appx"
        elif prov == "MsiInstaller":
            kind = "msi_uninstall" if "uninstall" in tags else "msi_install"
        else:
            kind = "other"
        version = publisher = None
        if prov == "MsiInstaller":
            d = data_dict(r.data_json)
            version, publisher = d.get("_2"), d.get("_5")
        name = s(r.app) or s(r.file_path) or s(r.device) or s(r.summary)
        out.append({"t": iso(r.ts_utc), "kind": kind, "name": name, "version": version, "publisher": publisher,
                    "detail": s(r.summary)})
    for h in ctx.snapshot_items("hotfixes"):
        t = pd.to_datetime(h.get("installed_on"), utc=True, errors="coerce")
        if pd.notna(t) and ctx.window_start <= t <= ctx.window_end:
            out.append({"t": iso(t), "kind": "update", "name": h.get("id"), "version": None, "publisher": None,
                        "detail": h.get("description")})
    out.sort(key=lambda x: x["t"] or "")
    return out


def wmi(ctx: AnalysisContext) -> list[dict[str, Any]]:
    out = []
    for it in ctx.snapshot_items("wmi_subscriptions"):
        kind = it.get("kind") if it.get("kind") in {"filter", "consumer", "binding"} else "event"
        link = " -> ".join(x for x in (it.get("filter"), it.get("consumer")) if x)
        detail = it.get("query") or it.get("command") or link or it.get("class")
        out.append({"kind": kind, "name": it.get("name") or "?", "detail": s(detail)})
    for r in tag_rows(ctx, "wmi_persistence").itertuples(index=False):
        out.append({"kind": "event", "name": s(r.rule_name) or s(r.user) or "?", "detail": s(r.summary)})
    return out


def build(ctx: AnalysisContext) -> dict[str, Any]:
    return {"tasks": tasks(ctx), "autoruns": autoruns(ctx), "installs": installs(ctx), "wmi": wmi(ctx)}
