"""Classify network-context events as wifi / wired / vpn / other."""

from __future__ import annotations

import numpy as np
import pandas as pd


def net_kind(rows: pd.DataFrame) -> pd.Series:
    """``wifi`` when an ssid exists or the WLAN provider; ``vpn`` for subcategory vpn; ``wired`` for
    NetworkProfile events without ssid; otherwise ``other``. VPN wins over the rest."""
    prov = rows["provider"].fillna("")
    vpn_tag = rows["tags"].map(lambda t: any(x.startswith("vpn_") for x in t) if t is not None else False)
    vpn = rows["subcategory"].eq("vpn") | vpn_tag.astype(bool)
    wifi = rows["ssid"].notna() | prov.str.contains("WLAN", regex=False)
    wired = prov.str.contains("NetworkProfile", regex=False) | prov.str.contains("Wired-AutoConfig", regex=False)
    kind = pd.Series(np.select([vpn, wifi, wired], ["vpn", "wifi", "wired"], default="other"), index=rows.index)
    # a NetworkProfile event for a profile that is also seen as a Wi-Fi SSID is the same (wireless) network
    ssids = set(rows["ssid"].dropna()) | set(rows.loc[rows["ssid"].notna(), "network_name"].dropna())
    if ssids:
        names = rows["network_name"].where(rows["network_name"].notna(), rows["ssid"])
        kind = kind.where(~((kind == "wired") & names.isin(ssids)), "wifi")
    return kind
