"""network section: egress, destinations, ingress, network context, firewall changes."""

from __future__ import annotations

from typing import Any
from urllib.parse import urlsplit

import numpy as np
import pandas as pd

from windanal.context import AnalysisContext
from windanal.detect.common import is_remote_address, program_key, signature_of
from windanal.features._util import hour_positions, iso, n_hours, s, tag_mask, tag_rows
from windanal.features.network_kind import net_kind

LOOPBACK = {"127.0.0.1", "::1", "localhost"}
FW_PROVIDER = "Microsoft-Windows-Windows Firewall With Advanced Security"
FW_ADD, FW_MOD, FW_DEL = {2004, 2097}, {2005, 2099}, {2006, 2052, 2033, 2059}
SEC_FW = {4946: "add", 4947: "modify", 4948: "delete", 4950: "setting"}
CAP_EVENTS = 2000


def _host_port(url: str) -> tuple[str | None, int | None, str | None]:
    try:
        u = urlsplit(url if "://" in url else "//" + url)
        return (u.hostname.lower() if u.hostname else None), u.port, (u.scheme or None)
    except ValueError:
        return None, None, None


def egress(ctx: AnalysisContext) -> tuple[list[dict[str, Any]], dict[str, Any] | None]:
    srum = ctx.srum
    if srum is None or srum.network_usage is None or srum.network_usage.empty:
        return [], None
    # one row per program: auto-updating apps get a new version folder (and SRUM app id) on every update
    full = srum.network_usage.assign(key=lambda d: d["app"].map(lambda a: program_key(a) or a))
    first_all = full.groupby("key")["ts_utc"].min()
    nu = full[(full["ts_utc"] >= ctx.window_start) & (full["ts_utc"] <= ctx.window_end)]
    rows = []
    for key, g in nu.groupby("key"):
        latest = str(g.loc[g["ts_utc"].idxmax(), "app"])
        rows.append({"app": latest, "bytes_sent": float(g["bytes_sent"].sum()), "bytes_recv": float(g["bytes_recv"].sum()),
                     "first_seen_utc": iso(first_all[key]), "last_seen_utc": iso(g["ts_utc"].max()),
                     "new_in_detection": bool(first_all[key].floor("h") >= ctx.baseline_end)})
    rows.sort(key=lambda r: r["bytes_sent"], reverse=True)
    hours = n_hours(ctx)
    pos = hour_positions(ctx, nu["ts_utc"])
    ok = pos >= 0
    sent = np.bincount(pos[ok], weights=nu["bytes_sent"].fillna(0).to_numpy()[ok], minlength=hours)
    recv = np.bincount(pos[ok], weights=nu["bytes_recv"].fillna(0).to_numpy()[ok], minlength=hours)
    hourly = {"start_utc": iso(ctx.window_start.floor("h")), "hours": hours,
              "sent": sent.tolist(), "recv": recv.tolist()}
    return rows[:500], hourly


WFP_IDS = (5152, 5154, 5155, 5156, 5157, 5158, 5159)  # Filtering Platform connection/bind events


def destinations(ctx: AnalysisContext) -> list[dict[str, Any]]:
    ev = ctx.events
    parts: list[pd.DataFrame] = []
    # URLs
    u = ev[ev["url"].notna()]
    if not u.empty:
        hp = {x: _host_port(x) for x in u["url"].unique()}
        bits = u["provider"].str.contains("Bits-Client", na=False)
        parts.append(pd.DataFrame({
            "dest": u["url"].map(lambda x: hp[x][0]), "port": u["url"].map(lambda x: hp[x][1]),
            "protocol": u["url"].map(lambda x: hp[x][2]), "app": u["image_name"],
            "source": np.where(bits, "bits", "url"), "ts": u["ts_utc"]}))
    # DNS
    q = ev[ev["query"].notna() & tag_mask_series(ctx, "dns_query")]
    if not q.empty:
        parts.append(pd.DataFrame({"dest": q["query"].str.lower().str.rstrip("."), "port": None, "protocol": "dns",
                                   "app": q["image_name"], "source": "dns", "ts": q["ts_utc"]}))
    # connections with explicit destinations (Sysmon 3, WFP 5156, ...)
    c = ev[(ev["dst_host"].notna() | ev["dst_ip"].notna())]
    if not c.empty:
        prov = c["provider"].fillna("")
        wfp = prov.str.contains("Security-Auditing") & c["event_id"].isin(WFP_IDS)
        src = np.where(prov.str.contains("Sysmon"), "sysmon", np.where(wfp, "wfp", "events"))
        ports = pd.to_numeric(c["dst_port"], errors="coerce")
        parts.append(pd.DataFrame({
            "dest": c["dst_host"].fillna(c["dst_ip"]).str.lower(),
            "port": ports.where(ports.notna(), None), "protocol": c["protocol"], "app": c["image_name"],
            "source": src, "ts": c["ts_utc"]}))
    # established TCP connections (state at collection time)
    snap_t = pd.to_datetime((ctx.snapshots.get("tcp_connections") or {}).get("collected_utc"), utc=True, errors="coerce")
    srows = []
    for it in ctx.snapshot_items("tcp_connections"):
        if str(it.get("state")) not in {"Established", "5"}:
            continue
        ra = it.get("remote_address")
        if not is_remote_address(ra):
            continue
        srows.append({"dest": str(ra).lower(), "port": it.get("remote_port"), "protocol": "tcp",
                      "app": (it.get("process_name") or "").lower() or None, "source": "snapshot",
                      "ts": snap_t if pd.notna(snap_t) else ctx.window_end})
    if srows:
        parts.append(pd.DataFrame(srows))
    if not parts:
        return []
    allr = pd.concat(parts, ignore_index=True)
    allr = allr[allr["dest"].notna()]
    # the machine itself is not a destination (4648 to "localhost", loopback, its own name)
    own = {"localhost", "-", "", "::1", str(ctx.host or "").lower(), f"{str(ctx.host or '').lower()}.local"}
    d = allr["dest"].astype("string").str.lower()
    allr = allr[~d.isin(own) & ~d.str.startswith("127.", na=False)]
    allr["port"] = pd.to_numeric(allr["port"], errors="coerce")
    allr["pkey"] = allr["port"].fillna(-1)
    allr["prot"] = allr["protocol"].fillna("")
    out = []
    for (dest, pkey, prot), g in allr.groupby(["dest", "pkey", "prot"], sort=False):
        srcs = sorted(set(g["source"]))
        first = g["ts"].min()
        only_snap = srcs == ["snapshot"]
        app = g["app"].dropna()
        out.append({
            "dest": str(dest), "port": None if pkey < 0 else int(pkey), "protocol": prot or None,
            "app": str(app.value_counts().index[0]) if not app.empty else None, "count": int(len(g)),
            "first_seen_utc": iso(first), "last_seen_utc": iso(g["ts"].max()), "sources": srcs,
            "new_in_detection": bool(first >= ctx.baseline_end and not only_snap),
        })
    out.sort(key=lambda r: (not r["new_in_detection"], -r["count"]))
    return out[:4000]


def tag_mask_series(ctx: AnalysisContext, *tags: str) -> pd.Series:
    return pd.Series(tag_mask(ctx, *tags), index=ctx.events.index)


def listeners(ctx: AnalysisContext) -> list[dict[str, Any]]:
    out, seen = [], set()
    for proto, snap in (("tcp", "tcp_connections"), ("udp", "udp_endpoints")):
        for it in ctx.snapshot_items(snap):
            if proto == "tcp" and str(it.get("state")) not in {"Listen", "2"}:
                continue
            addr, port, pid = it.get("local_address"), it.get("local_port"), it.get("pid")
            k = (proto, addr, port, pid)
            if k in seen:
                continue
            seen.add(k)
            signed, _ = signature_of(ctx, it.get("process_path"))
            out.append({"protocol": proto, "address": addr, "port": port, "pid": pid,
                        "process": it.get("process_name"), "path": it.get("process_path"), "signed": signed,
                        "exposed": str(addr) not in LOOPBACK})
    out.sort(key=lambda r: (not r["exposed"], r["port"] if r["port"] is not None else 0))
    return out


def firewall_allow(ctx: AnalysisContext) -> list[dict[str, Any]]:
    return [{"name": it.get("display_name") or it.get("name"), "program": it.get("program"),
             "service": it.get("service"), "protocol": s(it.get("protocol")), "local_port": s(it.get("local_port")),
             "remote_address": s(it.get("remote_address")), "profile": s(it.get("profile"))}
            for it in ctx.snapshot_items("firewall_rules")][:2000]


def inbound_events(ctx: AnalysisContext) -> list[dict[str, Any]]:
    ev = ctx.events
    prov, eid = ev["provider"], ev["event_id"]
    remote = ev["src_ip"].map(is_remote_address).astype(bool)
    lt = ev["logon_type"]
    logon = tag_mask_series(ctx, "logon_success") & lt.isin(["3", "10"]) & remote
    lsm = prov.eq("Microsoft-Windows-TerminalServices-LocalSessionManager") & eid.isin([21, 25]) & remote
    rcm = prov.eq("Microsoft-Windows-TerminalServices-RemoteConnectionManager") & eid.eq(1149)
    rdpcore = prov.eq("Microsoft-Windows-RemoteDesktopServices-RdpCoreTS") & eid.eq(131)
    winrm = prov.eq("Microsoft-Windows-WinRM") & eid.eq(91)
    wfp = ev["catalog_id"].eq("sec-5156-wfp-allowed-inbound")
    fw = prov.eq(FW_PROVIDER) & eid.eq(2011)
    sel = ev[logon | lsm | rcm | rdpcore | winrm | wfp | fw]
    out = []
    for r in sel.tail(CAP_EVENTS).itertuples(index=False):
        if r.provider == "Microsoft-Windows-WinRM":
            kind = "winrm"
        elif r.logon_type == "10" or "TerminalServices" in r.provider or "RdpCoreTS" in r.provider:
            kind = "rdp"
        elif r.logon_type == "3":
            kind = "network_logon"
        elif r.catalog_id == "sec-5156-wfp-allowed-inbound" or r.provider == FW_PROVIDER:
            kind = "wfp"
        else:
            kind = "other"
        out.append({"t": iso(r.ts_utc), "kind": kind, "src": s(r.src_ip), "user": s(r.user), "detail": s(r.summary)})
    return out


def context(ctx: AnalysisContext) -> list[dict[str, Any]]:
    rows = tag_rows(ctx, "net_connect", "net_disconnect", "vpn_connect", "vpn_disconnect")
    # connect events of WFP (5156) are traffic, not network context
    rows = rows[~rows["provider"].fillna("").str.contains("Security-Auditing|Sysmon", regex=True)]
    if rows.empty:
        return []
    kinds = net_kind(rows)
    disc = rows["tags"].map(lambda t: bool({"net_disconnect", "vpn_disconnect"} & set(t))).astype(bool)
    out = []
    tail = rows.tail(CAP_EVENTS)
    for r, kd, dc in zip(tail.itertuples(index=False), kinds.tail(CAP_EVENTS), disc.tail(CAP_EVENTS), strict=True):
        name = s(r.ssid) or s(r.network_name) or "?"
        out.append({"t": iso(r.ts_utc), "event": "disconnect" if dc else "connect", "kind": kd, "name": name,
                    "detail": s(r.summary)})
    return out


def firewall_changes(ctx: AnalysisContext) -> list[dict[str, Any]]:
    rows = tag_rows(ctx, "fw_rule_change", "fw_setting_change")
    out = []
    for r in rows.tail(CAP_EVENTS).itertuples(index=False):
        eid = int(r.event_id)
        if r.provider == "Microsoft-Windows-Security-Auditing":
            action = SEC_FW.get(eid, "setting")
        elif eid in FW_ADD:
            action = "add"
        elif eid in FW_MOD:
            action = "modify"
        elif eid in FW_DEL:
            action = "delete"
        else:
            action = "setting"
        out.append({"t": iso(r.ts_utc), "action": action, "rule": s(r.rule_name) or "?", "app": s(r.image),
                    "detail": s(r.summary)})
    return out


def build(ctx: AnalysisContext) -> dict[str, Any]:
    by_app, hourly = egress(ctx)
    return {
        "egress_by_app": by_app,
        "egress_hourly": hourly,
        "destinations": destinations(ctx),
        "ingress": {"listeners": listeners(ctx), "firewall_allow": firewall_allow(ctx),
                    "inbound_events": inbound_events(ctx)},
        "context": context(ctx),
        "firewall_changes": firewall_changes(ctx),
    }


__all__ = ["build"]
