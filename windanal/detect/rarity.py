"""First-seen / rarity detectors (baseline days vs detection days)."""

from __future__ import annotations

import math
import re
from collections import Counter
from urllib.parse import urlsplit

import pandas as pd

from windanal.context import AnalysisContext, Finding
from windanal.detect.common import (
    SHELLS,
    USER_WRITABLE_RE,
    active,
    covered,
    covers_baseline,
    evidence_from,
    indicator,
    is_hostname,
    is_public_ip,
    is_remote_address,
    is_system_path,
    is_user_writable,
    program_key,
    signature_of,
    with_tag,
)
from windanal.detect.scoring import score
from windanal.stats import rarity

MS_UPDATE_HOSTS = re.compile(
    r"(?i)(\.|^)(windowsupdate\.com|update\.microsoft\.com|delivery\.mp\.microsoft\.com|microsoft\.com|"
    r"msedge\.net|office\.net|office\.com|live\.com|windows\.com|msftconnecttest\.com|azureedge\.net|"
    r"akamaized\.net|gvt1\.com|googleapis\.com|mozilla\.net)$"
)


def _program_sightings(ctx: AnalysisContext) -> pd.DataFrame:
    """One row per program sighting: key, image (display), ts, source, evidence-able event rows."""
    ev = active(ctx)
    rows = []
    procs = with_tag(ev, "process_start")
    if not procs.empty:
        p = procs[procs["image_norm"].notna()]
        rows.append(pd.DataFrame({
            "key": p["image_norm"].map(program_key), "image": p["image_norm"], "ts": p["ts_utc"],
            "source": "events", "channel": p["channel"], "record_id": p["record_id"],
        }))
    if ctx.srum is not None and ctx.srum.app_usage is not None and not ctx.srum.app_usage.empty:
        au = ctx.srum.app_usage
        au = au[au["app"].astype("string").str.contains(r"\\", regex=False, na=False)]
        rows.append(pd.DataFrame({
            "key": au["app"].map(program_key), "image": au["app"], "ts": au["ts_utc"], "source": "srum",
            "channel": None, "record_id": None,
        }))
    if not rows:
        return pd.DataFrame(columns=["key", "image", "ts", "source", "channel", "record_id"])
    out = pd.concat(rows, ignore_index=True)
    return out[out["key"].notna()]


def first_seen_programs(ctx: AnalysisContext) -> list[Finding]:
    s = _program_sightings(ctx)
    if s.empty:
        return []
    per = s.groupby("key").agg(first=("ts", "min"), last=("ts", "max"), n=("ts", "size"),
                               image=("image", "first"))
    total = int(per["n"].sum())
    findings: list[Finding] = []
    quiet: list[str] = []
    for key, r in per.iterrows():
        if r["first"] < ctx.baseline_end:
            continue
        if ctx.allowlist is not None and ctx.allowlist.known_good_program(key):
            continue
        mine = s[s["key"] == key]
        has_srum = bool((mine["source"] == "srum").any())  # SRUM keeps 30-60 days: always has a baseline
        if not has_srum and not any(covers_baseline(ctx, ch) for ch in mine["channel"].dropna().unique()):
            continue  # its only source log starts inside the detection window
        sel = mine[mine["record_id"].notna()]
        ev_rows = sel.rename(columns={"ts": "ts_utc"})
        signed, signer = signature_of(ctx, r["image"])
        writable = is_user_writable(r["image"])
        if writable:
            sev = "high" if signed is False else "medium"
            rule, title, attack = "exec_from_user_writable", "New program executed from a user-writable folder", ["T1204.002"]
        elif signed is False:
            sev, rule, title, attack = "medium", "first_seen_program", "New unsigned program", ["T1204.002"]
        elif signed is True and is_system_path(r["image"]):
            quiet.append(str(r["image"]))
            continue
        else:
            sev, rule, title, attack = "low", "first_seen_program", "New program", []
        rar = rarity(int(r["n"]), total)
        sig_txt = "signed by " + signer if signed and signer else ("unsigned" if signed is False else "signature unknown")
        marks = [indicator("user-writable folder", USER_WRITABLE_RE, str(r["image"]))] if writable else []
        if signed is False:
            marks.append(indicator("unsigned binary", None, None))
        findings.append(Finding(
            rule=rule, title=title, severity=sev, category="process", entity=str(r["image"]), attack=attack,
            score=score(sev, rarity=rar, in_detection=True, indicators=1 + int(writable) + int(signed is False)),
            why=(f"First seen {r['first']:%Y-%m-%d %H:%M} UTC (detection window), never in the baseline days; "
                 f"{int(r['n'])} sighting(s); {sig_txt}" + ("; path is user-writable." if writable else ".")),
            t_start=r["first"], t_end=r["last"], count=int(r["n"]), evidence=evidence_from(ev_rows), indicators=marks,
        ))
    if quiet:
        findings.append(Finding(
            rule="first_seen_program", title=f"{len(quiet)} new signed programs in system folders",
            severity="info", category="process", entity="(multiple)", score=score("info", in_detection=True),
            why="New in the detection window but signed and installed under Windows/Program Files "
                "(typically updates): " + ", ".join(sorted(quiet)[:15]) + (" …" if len(quiet) > 15 else ""),
            t_start=ctx.baseline_end, t_end=ctx.window_end, count=len(quiet),
        ))
    return findings


def first_seen_parent_child(ctx: AnalysisContext) -> list[Finding]:
    procs = with_tag(active(ctx), "process_start")
    if procs.empty or "parent_name" not in procs.columns:
        return []
    p = procs[procs["parent_name"].notna() & procs["image_name"].notna()]
    if p.empty:
        return []
    pair = p["parent_name"].str.lower() + " → " + p["image_name"].str.lower()
    p = p.assign(pair=pair)
    base_pairs = set(p.loc[p["ts_utc"] < ctx.baseline_end, "pair"])
    if not base_pairs:
        return []  # no baseline of process creation at all: first-seen would flag everything
    total = len(p)
    counts = Counter(p["pair"])
    findings: list[Finding] = []
    quiet = []
    det = covered(ctx, p[(p["ts_utc"] >= ctx.baseline_end) & ~p["pair"].isin(base_pairs)])
    for pr, rows in det.groupby("pair"):
        child = rows["image_name"].iloc[0].lower()
        if child in SHELLS:
            sev = "medium"
            findings.append(Finding(
                rule="first_seen_parent_child", title="New parent→child process chain spawning a shell/LOLBin",
                severity=sev, category="process", entity=pr, attack=["T1059"],
                score=score(sev, rarity=rarity(counts[pr], total), in_detection=True),
                why=f"'{pr}' occurred {len(rows)} time(s) in the detection window and never in the baseline days.",
                t_start=rows["ts_utc"].min(), t_end=rows["ts_utc"].max(), count=len(rows),
                evidence=evidence_from(rows),
            ))
        else:
            quiet.append(pr)
    if quiet:
        findings.append(Finding(
            rule="first_seen_parent_child", title=f"{len(quiet)} new parent→child process chains",
            severity="info", category="process", entity="(multiple)", score=score("info", in_detection=True),
            why="Chains not seen in the baseline days: " + ", ".join(sorted(quiet)[:15]) + (" …" if len(quiet) > 15 else ""),
            t_start=ctx.baseline_end, t_end=ctx.window_end, count=len(quiet),
        ))
    return findings


def new_remote_sources(ctx: AnalysisContext) -> list[Finding]:
    ev = active(ctx)
    cand = with_tag(ev, "logon_success", "logon_failure", "session_logon", "session_reconnect",
                    "remote_access").drop_duplicates(subset=["channel", "record_id"])
    if cand.empty or "src_ip" not in cand.columns:
        return []
    cand = cand[cand["src_ip"].map(is_remote_address)]
    if cand.empty:
        return []
    base = set(cand.loc[cand["ts_utc"] < ctx.baseline_end, "src_ip"].astype(str))
    findings: list[Finding] = []
    det = covered(ctx, cand[(cand["ts_utc"] >= ctx.baseline_end) & ~cand["src_ip"].astype(str).isin(base)])
    for src, rows in det.groupby(det["src_ip"].astype(str)):
        if ctx.allowlist is not None and ctx.allowlist.known_good_src_ip(src):
            continue
        success = with_tag(rows, "logon_success", "session_logon", "session_reconnect")
        lt = rows["logon_type"].astype("string") if "logon_type" in rows.columns else pd.Series(dtype="string")
        rdp = bool(lt.eq("10").any()) or rows["provider"].str.contains("TerminalServices|RdpCoreTS", na=False).any()
        public = is_public_ip(src)
        if success.empty:
            sev = "low"
        else:
            sev = "high" if (public or rdp) else "medium"
        users = sorted({str(u) for u in rows.get("user", pd.Series(dtype=object)).dropna()})[:5]
        findings.append(Finding(
            rule="new_remote_source", title="Logon activity from a new network source",
            severity=sev, category="auth", entity=src, attack=["T1021.001"] if rdp else ["T1021"],
            score=score(sev, in_detection=True, indicators=1 + int(public) + int(rdp) + int(not success.empty)),
            why=(f"{len(rows)} logon/session event(s) from {src} ({'public' if public else 'private'} address) in the "
                 f"detection window, never seen in the baseline days; {len(success)} successful"
                 + (f"; users: {', '.join(users)}" if users else "") + (" ; RDP." if rdp else ".")),
            t_start=rows["ts_utc"].min(), t_end=rows["ts_utc"].max(), count=len(rows), evidence=evidence_from(rows),
        ))
    return findings


def _host_of(url: str | None) -> str | None:
    if not url or pd.isna(url):
        return None
    try:
        h = urlsplit(str(url) if "://" in str(url) else "//" + str(url)).hostname
    except ValueError:
        return None
    return h.lower() if h else None


def _entropy(s: str) -> float:
    if not s:
        return 0.0
    c = Counter(s)
    n = len(s)
    return -sum(v / n * math.log2(v / n) for v in c.values())


def new_destinations(ctx: AnalysisContext) -> list[Finding]:
    ev = active(ctx)
    out: list[Finding] = []
    # URLs (BITS, process command lines handled by LOLBin rule)
    if "url" in ev.columns:
        u = ev[ev["url"].notna()].assign(host=lambda d: d["url"].map(_host_of))
        u = u[u["host"].notna()]
        base = set(u.loc[u["ts_utc"] < ctx.baseline_end, "host"])
        det = covered(ctx, u[(u["ts_utc"] >= ctx.baseline_end) & ~u["host"].isin(base)])
        for host, rows in det.groupby("host"):
            if (ctx.allowlist is not None and ctx.allowlist.known_good_destination(host)) or MS_UPDATE_HOSTS.search(host):
                continue
            raw_ip = bool(re.fullmatch(r"[0-9.]+|\[?[0-9a-f:]+\]?", host))
            bits = rows["provider"].str.contains("Bits-Client", na=False).any()
            sev = "medium" if raw_ip else ("low" if bits else "info")
            out.append(Finding(
                rule="new_destination", title="Transfer to a new destination" + (" (raw IP)" if raw_ip else ""),
                severity=sev, category="network", entity=host, attack=["T1197"] if bits else ["T1105"],
                score=score(sev, in_detection=True, indicators=1 + int(raw_ip) + int(bits)),
                why=(f"{len(rows)} request(s) to {host} in the detection window, not seen in the baseline days"
                     + ("; destination is a bare IP address" if raw_ip else "") + ("; via BITS." if bits else ".")),
                t_start=rows["ts_utc"].min(), t_end=rows["ts_utc"].max(), count=len(rows), evidence=evidence_from(rows),
            ))
    # DNS: only algorithmic-looking names (DGA heuristics); plain new domains are normal browsing
    if "query" in ev.columns:
        # `query` also holds WMI query text (WMI-Activity 5858/5860): keep DNS lookups with real host names
        q = with_tag(ev, "dns_query")
        q = q[q["query"].map(is_hostname)] if not q.empty else q
        if not q.empty:
            base = set(q.loc[q["ts_utc"] < ctx.baseline_end, "query"].str.lower())
            det = covered(ctx, q[(q["ts_utc"] >= ctx.baseline_end)])
            for name, rows in det.groupby(det["query"].str.lower().str.rstrip(".")):
                if name in base or (ctx.allowlist is not None and ctx.allowlist.known_good_destination(name)):
                    continue
                label = name.split(".")[0]
                if len(label) >= 12 and _entropy(label) >= 3.5 and sum(ch.isdigit() for ch in label) >= 2:
                    out.append(Finding(
                        rule="dga_like_domain", title="Algorithmic-looking domain lookup",
                        severity="low", category="network", entity=name, attack=["T1568.002"],
                        score=score("low", in_detection=True, extra=_entropy(label)),
                        why=f"New DNS name '{name}' with high-entropy label (H={_entropy(label):.2f}, {len(label)} chars).",
                        t_start=rows["ts_utc"].min(), t_end=rows["ts_utc"].max(), count=len(rows),
                        evidence=evidence_from(rows),
                    ))
    return out


# Names NetworkProfile reports while a network is being identified, or for unnamed networks.
PLACEHOLDER_NETWORKS = r"(?i)(identifying\.{0,3}|unidentified network|network( \d+)?|unknown|-)"


def new_networks(ctx: AnalysisContext) -> list[Finding]:
    ev = with_tag(active(ctx), "net_connect", "vpn_connect")
    if ev.empty:
        return []
    name = ev["ssid"].fillna(ev["network_name"]) if "ssid" in ev.columns else ev.get("network_name")
    if name is None:
        return []
    ev = ev.assign(netname=name)
    ev = ev[ev["netname"].notna() & ~ev["netname"].astype(str).str.fullmatch(PLACEHOLDER_NETWORKS)]
    base = set(ev.loc[ev["ts_utc"] < ctx.baseline_end, "netname"])
    out = []
    for n, rows in covered(ctx, ev[(ev["ts_utc"] >= ctx.baseline_end) & ~ev["netname"].isin(base)]).groupby("netname"):
        out.append(Finding(
            rule="new_network", title="Connected to a network not seen before", severity="info",
            category="network", entity=str(n), score=score("info", in_detection=True),
            why=f"First connection to '{n}' at {rows['ts_utc'].min():%Y-%m-%d %H:%M} UTC; not seen in the baseline days.",
            t_start=rows["ts_utc"].min(), t_end=rows["ts_utc"].max(), count=len(rows), evidence=evidence_from(rows),
        ))
    return out


__all__ = ["first_seen_programs", "first_seen_parent_child", "new_remote_sources", "new_destinations",
           "new_networks"]
