"""auth section: logons, failures, sources, users, account changes."""

from __future__ import annotations

from typing import Any

import numpy as np
import pandas as pd

from windanal.context import AnalysisContext
from windanal.detect.common import covers_baseline, is_remote_address
from windanal.features._util import hour_positions, iso, n_hours, s, tag_rows

FAIL_CAP = 2000
STATUS_REASON = {
    "0xc000006a": "wrong password", "0xc0000064": "no such user", "0xc000006d": "bad user name or auth info",
    "0xc0000234": "account locked out", "0xc0000072": "account disabled", "0xc000006f": "outside logon hours",
    "0xc0000070": "workstation restriction", "0xc0000193": "account expired", "0xc0000071": "password expired",
    "0xc0000133": "clock skew", "0xc0000224": "must change password", "0xc000015b": "logon type not granted",
}
DEFAULT_TYPES = ["2", "3", "5", "7", "10", "11"]


def reason_for(status: str | None, sub: str | None) -> str | None:
    for code in (sub, status):
        if code and code.lower() in STATUS_REASON:
            return STATUS_REASON[code.lower()]
    return None


def build(ctx: AnalysisContext) -> dict[str, Any]:
    hours = n_hours(ctx)
    ok = tag_rows(ctx, "logon_success")
    fail = tag_rows(ctx, "logon_failure")
    # hourly by type
    by_type = {t: [0] * hours for t in DEFAULT_TYPES}
    if not ok.empty:
        pos = hour_positions(ctx, ok["ts_utc"])
        lts = ok["logon_type"].fillna("?").to_numpy(dtype=object)
        for t in sorted(set(lts) | set(DEFAULT_TYPES)):
            sel = pos[(lts == t) & (pos >= 0)]
            by_type[t] = np.bincount(sel, minlength=hours).astype(int).tolist()
        if "?" in by_type and not any(by_type["?"]):
            del by_type["?"]
    # failures
    failures = []
    for r in fail.tail(FAIL_CAP).itertuples(index=False):
        code = s(r.result) or s(r.status)
        failures.append({"t": iso(r.ts_utc), "user": s(r.user) or s(r.target_user), "src": s(r.src_ip),
                         "status": code, "reason": reason_for(s(r.status), s(r.result)),
                         "logon_type": s(r.logon_type)})
    heat = []
    if not fail.empty:
        g = fail.groupby(["local_dow", "local_hour"]).size()
        heat = [[int(d), int(h), int(c)] for (d, h), c in g.items()]
    # sources (remote only)
    cand = tag_rows(ctx, "logon_success", "logon_failure", "remote_access", "session_logon", "session_reconnect")
    cand = cand[cand["src_ip"].map(is_remote_address).astype(bool)] if not cand.empty else cand
    sources = []
    if not cand.empty:
        okm = cand["tags"].map(lambda t: bool({"logon_success", "session_logon", "session_reconnect"} & set(t))).astype(bool)
        flm = cand["tags"].map(lambda t: "logon_failure" in t).astype(bool)
        for src, g in cand.groupby("src_ip"):
            first = g["ts_utc"].min()
            sources.append({"src": str(src), "success": int(okm[g.index].sum()), "failure": int(flm[g.index].sum()),
                            "users": sorted(g["user"].dropna().unique().tolist())[:10],
                            "first_seen_utc": iso(first), "last_seen_utc": iso(g["ts_utc"].max()),
                            "new_in_detection": bool(first >= ctx.baseline_end
                                                     and any(covers_baseline(ctx, c) for c in g["channel"].unique()))})
        sources.sort(key=lambda x: x["success"] + x["failure"], reverse=True)
    # users
    priv = tag_rows(ctx, "special_privileges")
    priv_n = priv["user"].dropna().value_counts().to_dict() if not priv.empty else {}
    both = pd.concat([ok.assign(_ok=True), fail.assign(_ok=False)]) if not (ok.empty and fail.empty) else ok
    users = []
    if not both.empty:
        both = both.assign(_u=both["user"].fillna(both["target_user"]))
        for u, g in both.dropna(subset=["_u"]).groupby("_u"):
            types: dict[str, int] = {}
            for t, c in g.loc[g["_ok"], "logon_type"].dropna().value_counts().items():
                types[str(t)] = int(c)
            users.append({"user": str(u), "logons": int(g["_ok"].sum()), "failures": int((~g["_ok"]).sum()),
                          "privileged": int(priv_n.get(u, 0)), "types": types,
                          "first_seen_utc": iso(g["ts_utc"].min()), "last_seen_utc": iso(g["ts_utc"].max())})
        users.sort(key=lambda x: x["logons"] + x["failures"], reverse=True)
    # account changes
    chg = tag_rows(ctx, "account_change", "group_change", "lockout")
    changes = []
    for r in chg.tail(1000).itertuples(index=False):
        tags = set(r.tags)
        kind = "lockout" if "lockout" in tags else ("group_change" if "group_change" in tags else "account_change")
        changes.append({"t": iso(r.ts_utc), "kind": kind, "target": s(r.target_user), "actor": s(r.user),
                        "detail": s(r.summary)})
    return {"logons_hourly": {"start_utc": iso(ctx.window_start.floor("h")), "hours": hours, "by_type": by_type},
            "failures": failures, "failures_heatmap": heat, "sources": sources[:1000], "users": users[:500],
            "account_changes": changes}


__all__ = ["build"]
