"""Helpers shared by detectors: tag lookups, data_json access, path heuristics, evidence building."""

from __future__ import annotations

import ipaddress
import json
import re
from collections.abc import Iterable
from typing import Any

import pandas as pd

from windanal.context import AnalysisContext, Evidence, event_key

WINDOWSAPPS = "c:\\program files\\windowsapps\\"
MAX_EVIDENCE = 50  # per finding; export force-includes evidence rows, so keep this bounded

# A folder matches with or without a trailing backslash ("...\\Downloads" as an exclusion path, "...\\Downloads\\x.exe").
USER_WRITABLE_RE = re.compile(
    r"(?i)(\\users\\[^\\]+\\(appdata|downloads|desktop|documents|music|pictures|videos)(\\|$)"
    r"|\\users\\\*\\(appdata|downloads|desktop|documents)(\\|$)"
    r"|\\users\\public(\\|$)|\\windows\\temp(\\|$)|\\\$recycle\.bin(\\|$)|\\perflogs(\\|$)"
    r"|^c:\\programdata\\[^\\]+\.(exe|dll|ps1|bat|cmd|vbs|js)$|\\temp(\\|$)|\\tmp(\\|$))"
)
SYSTEM_DIR_RE = re.compile(r"(?i)^(c:\\windows\\(system32|syswow64|winsxs|servicing)\\|c:\\program files( \(x86\))?\\)")
VERSION_SEG_RE = re.compile(r"\\([a-z]+[-_])?\d+(\.\d+){1,4}(-[0-9a-z.]+)?\\")  # \1.2.3\, \app-1.0.9273\
DRIVERSTORE_RE = re.compile(r"(\\filerepository\\[^\\]+?\.inf_[a-z0-9]+)_[0-9a-f]{16}\\")  # package hash
GUID_SEG_RE = re.compile(r"\\\{?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\}?\\", re.I)
SHELLS = frozenset({"cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe",
                    "rundll32.exe", "regsvr32.exe", "certutil.exe", "bitsadmin.exe", "wmic.exe", "msbuild.exe"})


def is_user_writable(path: str | None) -> bool:
    return bool(path) and bool(USER_WRITABLE_RE.search(str(path)))


def is_system_path(path: str | None) -> bool:
    return bool(path) and bool(SYSTEM_DIR_RE.search(str(path)))


def program_key(image_norm: str | None) -> str | None:
    """Stable identity for 'is this program new?': strips version and GUID path segments so
    auto-updating apps (…\\app\\1.2.3\\app.exe) are not reported as new on every update."""
    if not image_norm or pd.isna(image_norm):
        return None
    k = str(image_norm).lower()
    k = VERSION_SEG_RE.sub(r"\\<ver>\\", k)
    k = GUID_SEG_RE.sub(r"\\<guid>\\", k)
    k = DRIVERSTORE_RE.sub(r"\1_<hash>\\", k)
    return k


INTERNAL_NETS = tuple(ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10",  # RFC 1918 + carrier-grade NAT
    "127.0.0.0/8", "169.254.0.0/16", "0.0.0.0/8", "224.0.0.0/4", "255.255.255.255/32",
    "::1/128", "::/128", "fc00::/7", "fe80::/10", "ff00::/8",
))


def is_public_ip(value: str | None) -> bool:
    """True for an address outside the local/internal ranges.

    Deliberately not ``ipaddress.is_private``: that also covers the documentation and benchmark
    ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, 198.18.0.0/15), which never belong to
    the local network, so a logon from one of them must not be treated as internal."""
    if not value or pd.isna(value):
        return False
    try:
        ip = ipaddress.ip_address(str(value).strip("[]").split("%")[0])
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return not any(ip.version == n.version and ip in n for n in INTERNAL_NETS)


HOSTNAME_RE = re.compile(r"(?i)^(?=.{1,253}$)(?!-)[a-z0-9_-]{1,63}(?<!-)(\.(?!-)[a-z0-9_-]{1,63}(?<!-))+\.?$")


def is_hostname(value: str | None) -> bool:
    """Syntactically valid DNS name with at least one dot (rejects WMI queries, paths, free text)."""
    return bool(value) and bool(HOSTNAME_RE.match(str(value)))


def is_remote_address(value: str | None) -> bool:
    """True for a real network source (not loopback / unspecified / 'LOCAL' / '-')."""
    if value is None or pd.isna(value):
        return False
    v = str(value).strip()
    if not v or v in {"-", "LOCAL", "::1", "0.0.0.0", "::", "127.0.0.1"}:
        return False
    try:
        ip = ipaddress.ip_address(v.strip("[]").split("%")[0])
    except ValueError:
        return True  # host names count as remote
    return not (ip.is_loopback or ip.is_unspecified)


def data_of(row: pd.Series) -> dict[str, Any]:
    raw = row.get("data_json")
    if raw is None or (isinstance(raw, float) and pd.isna(raw)):
        return {}
    if isinstance(raw, dict):
        return raw
    try:
        return json.loads(raw)
    except (TypeError, ValueError):
        return {}


def data_get(row: pd.Series, *keys: str) -> str | None:
    d = data_of(row)
    for k in keys:
        v = d.get(k)
        if v not in (None, ""):
            return v
    return None


def active(ctx: AnalysisContext) -> pd.DataFrame:
    """Events that detectors may look at (allowlisted events and windanal's own activity excluded)."""
    ev = ctx.events
    for col in ("allowlisted", "self_activity"):
        if col in ev.columns:
            ev = ev[~ev[col].fillna(False).astype(bool)]
    return ev


def with_tag(df: pd.DataFrame, *tags: str) -> pd.DataFrame:
    """Rows whose ``tags`` list contains any of ``tags``."""
    if df.empty or "tags" not in df.columns:
        return df.iloc[0:0]
    wanted = set(tags)
    mask = df["tags"].map(lambda t: bool(wanted.intersection(t)) if t is not None and len(t) else False)
    return df[mask.astype(bool)]


class EvidenceList(list):
    """List of Evidence that also carries ``daily``: host-local date -> number of rows the evidence was drawn
    from (all of them, not only the first ``MAX_EVIDENCE``). ``Finding`` picks it up as ``occurrences``."""

    daily: dict[str, int] | None = None


def daily_counts(rows: pd.DataFrame) -> dict[str, int] | None:
    """Host-local date -> row count; None for fewer than two rows or without a ``local_date`` column."""
    if len(rows) < 2 or "local_date" not in rows.columns:
        return None
    vc = rows["local_date"].dropna().astype(str).value_counts()
    return {str(k): int(v) for k, v in sorted(vc.items())} or None


def evidence_from(rows: pd.DataFrame, limit: int = MAX_EVIDENCE) -> list[Evidence]:
    out = EvidenceList()
    if rows.empty:
        return out
    for ch, rid in zip(rows["channel"].head(limit), rows["record_id"].head(limit), strict=False):
        if ch is None or pd.isna(rid):
            continue
        out.append(Evidence("event", event_key(ch, int(rid))))
    out.daily = daily_counts(rows)
    return out


MATCH_CHARS = 200


def indicator(name: str, rx: re.Pattern[str] | None, text: str | None) -> dict[str, str | None]:
    """``{"name", "match"}`` for a finding's ``indicators``: the first text ``rx`` matched (stripped, capped),
    so the dashboard can highlight it. ``match`` is None when there is no regex or no hit."""
    m = rx.search(str(text)) if rx is not None and text else None
    hit = m.group(0).strip() if m else None
    return {"name": name, "match": hit[:MATCH_CHARS] if hit else None}


def span(rows: pd.DataFrame) -> tuple[pd.Timestamp | None, pd.Timestamp | None]:
    if rows.empty:
        return None, None
    return rows["ts_utc"].min(), rows["ts_utc"].max()


def first_non_null(values: Iterable[Any]) -> Any:
    for v in values:
        if v is not None and not (isinstance(v, float) and pd.isna(v)) and v != "":
            return v
    return None


def signature_index(ctx: AnalysisContext) -> dict[str, dict[str, Any]]:
    """norm_path(path) -> signatures snapshot item (status, signer_subject, is_os_binary, ...)."""
    cached = ctx.cache.get("sig_index")
    if cached is not None:
        return cached
    idx: dict[str, dict[str, Any]] = {}
    for item in ctx.snapshot_items("signatures"):
        k = norm_path(item.get("path"))
        if k:
            idx[k] = item
    ctx.cache["sig_index"] = idx
    return idx


def signature_of(ctx: AnalysisContext, path: str | None) -> tuple[bool | None, str | None]:
    """(signed?, signer) for a path; (None, None) when unknown."""
    key = norm_path(path) or ""
    item = signature_index(ctx).get(key)
    if item and item.get("exists") is False:
        return None, None  # file not present: nothing to judge
    status = str((item or {}).get("status") or "")
    if status == "Valid":
        return True, item.get("signer_subject")
    if key.startswith(WINDOWSAPPS):
        # Packaged (MSIX/AppX) apps: the folder is writable only by TrustedInstaller and every package
        # must be signed, but Get-AuthenticodeSignature does not see the package signature.
        return True, "MSIX package signature"
    if not item:
        return None, None
    if status in {"NotSigned", "HashMismatch", "NotTrusted"}:
        return False, None
    return None, None  # UnknownError / Incompatible: scripts and non-PE files cannot carry a signature


def file_exists(ctx: AnalysisContext, path: str | None) -> bool | None:
    """Whether the collector found the file when it checked signatures (None when not checked)."""
    item = signature_index(ctx).get(norm_path(path) or "")
    return None if not item or item.get("exists") is None else bool(item.get("exists"))


def norm_path(p: str | None) -> str | None:
    if not p or pd.isna(p):
        return None
    s = str(p).strip().strip('"').lower()
    s = re.sub(r"^(\\\\\?|\\\?\?)\\", "", s)  # \\?\ and \??\ device prefixes
    s = re.sub(r"^\\systemroot\\", r"c:\\windows\\", s)
    s = re.sub(r"^%systemroot%\\", r"c:\\windows\\", s)
    s = re.sub(r"^%windir%\\", r"c:\\windows\\", s)
    s = re.sub(r"^(system32|syswow64)\\", r"c:\\windows\\\1\\", s)  # service ImagePath without a root
    s = re.sub(r"^c:\\users\\[^\\]+\\", r"c:\\users\\*\\", s)
    return s


# ---------------------------------------------------------------------------------------------
# baseline coverage: a log that starts inside the detection window has no baseline, so nothing
# in it can be called "first seen" (short retention would otherwise make everything look new)
# ---------------------------------------------------------------------------------------------
def channel_oldest(ctx: AnalysisContext) -> dict[str, pd.Timestamp]:
    """channel -> oldest retained record (manifest coverage; falls back to the oldest collected event)."""
    cached = ctx.cache.get("chan_oldest")
    if cached is not None:
        return cached
    out: dict[str, pd.Timestamp] = {}
    if not ctx.events.empty:
        for ch, t in ctx.events.groupby("channel")["ts_utc"].min().items():
            out[str(ch)] = t
    for c in (ctx.manifest or {}).get("channels") or []:
        ts = c.get("oldest_utc")
        if c.get("name") and ts:
            try:
                t = pd.Timestamp(ts).tz_convert("UTC")
            except (ValueError, TypeError):
                continue
            prev = out.get(c["name"])
            out[c["name"]] = t if prev is None else min(prev, t)
    ctx.cache["chan_oldest"] = out
    return out


def baseline_days(ctx: AnalysisContext, channel: str | None) -> float:
    """Days of baseline (window start .. baseline end) that the channel's retained log covers."""
    oldest = channel_oldest(ctx).get(str(channel)) if channel is not None else None
    if oldest is None:
        return 0.0
    start = max(oldest, ctx.window_start)
    return max(0.0, (ctx.baseline_end - start).total_seconds() / 86400.0)


def covers_baseline(ctx: AnalysisContext, channel: str | None) -> bool:
    need = float(ctx.settings.get("baseline", {}).get("min_coverage_days", 3.0))
    return baseline_days(ctx, channel) >= need


def covered(ctx: AnalysisContext, df: pd.DataFrame) -> pd.DataFrame:
    """Rows whose channel has enough baseline coverage for a first-seen comparison."""
    if df.empty:
        return df
    ok = {ch: covers_baseline(ctx, ch) for ch in df["channel"].dropna().unique()}
    return df[df["channel"].map(ok).fillna(False).astype(bool)]
