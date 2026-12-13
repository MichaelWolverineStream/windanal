"""services section: inventory (snapshot), service events, flapping."""

from __future__ import annotations

from typing import Any

from windanal.context import AnalysisContext
from windanal.detect.common import is_user_writable, signature_of
from windanal.features._util import iso, s, tag_rows
from windanal.normalize import path_from_cmdline

STATE_CAP = 2000
KINDS = {"service_installed": "installed", "service_start_type": "start_type", "service_failure": "failure",
         "service_state": "state"}


def service_exe(path: str | None) -> str | None:
    if not path:
        return None
    return path_from_cmdline(path) or path.strip().strip('"')


def inventory(ctx: AnalysisContext) -> list[dict[str, Any]]:
    out = []
    for it in ctx.snapshot_items("services"):
        exe = service_exe(it.get("path"))
        signed, signer = signature_of(ctx, exe)
        out.append({"name": it.get("name"), "display_name": it.get("display_name"), "state": it.get("state"),
                    "start_mode": it.get("start_mode"), "path": it.get("path"), "account": it.get("account"),
                    "signed": signed, "signer": signer, "user_writable_path": bool(is_user_writable(exe))})
    return out


def _kind_of(tags: list[str]) -> str | None:
    for t, k in KINDS.items():  # installed / start_type / failure take precedence over plain state
        if t in tags:
            return k
    return None


def build(ctx: AnalysisContext) -> dict[str, Any]:
    rows = tag_rows(ctx, *KINDS)
    changes: list[dict[str, Any]] = []
    state_n: dict[str, int] = {}
    fail_n: dict[str, int] = {}
    state_rows = []
    for r in rows.itertuples(index=False):
        kind = _kind_of(list(r.tags))
        if kind is None:
            continue
        svc = " ".join((s(r.service) or "?").split()) or "?"
        if kind == "state":
            state_n[svc] = state_n.get(svc, 0) + 1
            state_rows.append((r, svc))
            continue
        if kind == "failure":
            fail_n[svc] = fail_n.get(svc, 0) + 1
        changes.append({"t": iso(r.ts_utc), "kind": kind, "service": svc, "detail": s(r.summary),
                        "severity": r.severity})
    for r, svc in state_rows[-STATE_CAP:]:
        changes.append({"t": iso(r.ts_utc), "kind": "state", "service": svc, "detail": s(r.summary),
                        "severity": r.severity})
    changes.sort(key=lambda c: c["t"])
    flapping = [{"service": k, "state_changes": state_n.get(k, 0), "failures": fail_n.get(k, 0)}
                for k in set(state_n) | set(fail_n) if state_n.get(k, 0) > 20 or fail_n.get(k, 0) > 0]
    flapping.sort(key=lambda f: (f["failures"], f["state_changes"]), reverse=True)
    return {"inventory": inventory(ctx), "changes": changes, "flapping": flapping}
