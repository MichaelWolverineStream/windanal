"""Detection engine. ``run_detections(ctx)`` is the only entry point the pipeline calls.

Detectors receive the fully built AnalysisContext (events normalised, features computed) and
return Finding objects. Each detector is isolated: an exception in one is recorded in
``ctx.cache["detector_errors"]`` and the others still run. Allowlist ``suppress_findings`` is
applied in ``scoring.finalize``; ids are assigned here (F0001.. by severity, score).
"""

from __future__ import annotations

import logging
import traceback
from collections.abc import Callable

from windanal.context import AnalysisContext, Finding
from windanal.detect import baseline, rarity, rules
from windanal.detect.scoring import finalize

log = logging.getLogger(__name__)

Detector = Callable[[AnalysisContext], list[Finding]]

DETECTORS: list[tuple[str, Detector]] = [
    # integrity
    ("log_cleared", rules.log_cleared),
    ("audit_policy_change", rules.audit_policy_changes),
    ("eventlog_stopped", rules.eventlog_stopped),
    ("time_change", rules.time_changes),
    # persistence / services
    ("new_service", rules.new_services),
    ("new_scheduled_task", rules.new_scheduled_tasks),
    ("wmi_persistence", rules.wmi_persistence),
    ("snapshot_persistence", rules.snapshot_persistence),
    # security product / firewall / listeners
    ("defender", rules.defender),
    ("firewall", rules.firewall),
    # auth
    ("brute_force", rules.brute_force),
    ("account_changes", rules.account_changes),
    ("new_remote_source", rarity.new_remote_sources),
    ("off_hours_activity", baseline.off_hours_activity),
    # process / scripting
    ("suspicious_powershell", rules.suspicious_powershell),
    ("lolbin", rules.lolbins),
    ("office_spawns_shell", rules.office_spawns_shell),
    ("first_seen_program", rarity.first_seen_programs),
    ("first_seen_parent_child", rarity.first_seen_parent_child),
    # network
    ("new_destination", rarity.new_destinations),
    ("new_network", rarity.new_networks),
    ("egress", baseline.egress_spikes),
    # volume / health / devices
    ("hourly_spike", baseline.hourly_spikes),
    ("health", rules.health),
    ("devices_and_drivers", rules.devices_and_drivers),
    ("sysmon", rules.sysmon),
]


def run_detections(ctx: AnalysisContext) -> list[Finding]:
    found: list[Finding] = []
    errors: list[dict[str, str]] = []
    for name, fn in DETECTORS:
        try:
            found.extend(fn(ctx))
        except Exception as exc:  # noqa: BLE001 - a broken detector must not sink the run
            log.warning("detector %s failed: %s", name, exc)
            errors.append({"detector": name, "error": f"{type(exc).__name__}: {exc}",
                           "trace": traceback.format_exc(limit=3)})
    ctx.cache["detector_errors"] = errors
    final = finalize(found, ctx.allowlist)
    for i, f in enumerate(final, start=1):
        f.id = f"F{i:04d}"
    return final
