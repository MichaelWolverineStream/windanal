# windanal detections

All detections are **explainable**: every finding carries a `why` (what was observed versus the
baseline), ATT&CK technique ids where they apply, and evidence (event keys, snapshot items or SRUM
apps) that the dashboard can open. There is no opaque ML scoring.

Code: `windanal/detect/` (`rules.py` deterministic rules, `rarity.py` first-seen/rarity,
`baseline.py` statistical baselines, `scoring.py` scoring/ordering, `__init__.py` registry).

## Time model

- **Window**: the collection window (default 30 days).
- **Baseline / detection split**: the last `baseline.detection_days` (default 14) are the
  *detection window*; earlier days are the *baseline*. **First-seen** detectors only report
  entities whose first sighting is in the detection window.
- **Baseline coverage**: many logs keep only days of history (WMI-Activity, AAD/Operational ...). A log whose
  oldest retained record is less than `baseline.min_coverage_days` (default 3) before the detection window
  has no baseline, so first-seen detectors ignore its events: otherwise everything in it would look new.
  The manifest's `oldest_utc` per channel is used (falling back to the oldest collected event).
- **Leave-one-day-out**: hourly spikes compare each day with the *other* days of the window, so they find
  anomalies anywhere in the window, not only in the detection days.
- **Usual hours** (`activity.usual_hours`, `docs/data-schema.md` §5) are counted per day: the share of days with use
  in each local hour, from the same evidence as the daily sessions. One busy day cannot move them.
- Rule-based detectors look at the whole window. Findings inside the detection window get a score bonus.
- **windanal's own activity** (collector and telemetry-script runs, their tools and script blocks, the setting
  changes they make, a Sysmon install with windanal's configuration) is marked `self_activity` and ignored by every
  detector (`windanal/self_activity.py`).

## Scoring

`score` runs from 0 to 100. Severity sets the base: high 70, medium 45, low 20, info 5. Modifiers add:

| Modifier | Bonus |
|---|---|
| rarity | up to +15 |
| inside detection window | +10 |
| at a rare hour (`off_hours_activity`) | +5 |
| each extra independent indicator | +3, up to +10 |

Findings are ordered by severity, then score. The dashboard and the summary show severities in plain words:
high = *Check this*, medium = *Worth a look*, low = *Likely routine*, info = *For reference*.

Each finding exports `score_parts` (base, rarity, detection window, off hours, indicators, rule-specific `extra`,
and `cap` for clamping), so the dashboard can show how its score was built. Rules that match text also export
`indicators`: the indicator name and the exact text that matched (for example `http://` or `-enc …`), which the
dashboard highlights in the entity, the evidence and the raw event data. `occurrences` counts the events behind a
finding per day, including those beyond the 50 kept as evidence.

## Investigation reference

[`windanal/detect/rule_docs.yaml`](../windanal/detect/rule_docs.yaml) holds, for every rule below, a short summary,
next steps, common benign causes and the capabilities it depends on, plus the same in plain words (`plain`: item
titles, why it can matter, why it is often harmless, what to check) for the summary page and the finding drawer.
It is exported as `dashboard_data.rules`. Add an entry, including `plain`, when you add a rule;
`tests/test_export.py` checks that its ids match the table below and that every rule has its plain text.

## Summary page

`windanal/summary.py` turns the findings into a short list for the start page and `analysis/summary.html`:
findings are grouped by rule and severity, and left out (but counted) when they are `info`, bursts of log
volume (`hourly_spike`), PowerShell's own keyword warnings (`powershell_autoflagged`), or medium/low findings
that occurred on at least 5 days starting in the baseline (a regular habit of this PC). Everything stays in the
All findings view.

## Rules

| Rule id | Severity | ATT&CK | Trigger (tags/entities from the catalog) |
|---|---|---|---|
| `log_cleared` | high | T1070.001 | `log_cleared` (Security 1102, System 104). Not suppressible by `suppress_events`. |
| `audit_policy_change` | medium | T1562.002 | `audit_policy_change` (4719), grouped per hour |
| `eventlog_stopped` | medium | T1562.002 | `eventlog_stopped` (Security 1100, or Sysmon 4 with State `Stopped`) with no shutdown/boot/sleep within ±10 min. The why says which service stopped. |
| `time_change` | medium | T1070.006 | `time_change` with a jump over 10 min. Not reported for Reason 2/3 or when the actor is svchost. |
| `new_service` | low…high | T1543.003 | `service_installed` (7045/4697). High for a script host/LOLBin in ImagePath, or a user-writable path that isn't validly signed; medium for an unsigned binary, a signed binary in a user-writable folder or outside Windows/Program Files, or an unknown signature (the reason says whether the file was gone or not checked); low for a signed binary under Windows/Program Files. `%SystemRoot%`, `\SystemRoot`, `\??\` and rootless `System32\` ImagePaths are expanded before the signature lookup. |
| `new_scheduled_task` | info…high | T1053.005 | `task_created` (4698/TaskScheduler 106). Only the task's actions (`<Exec>` `<Command>` + `<Arguments>`) are judged, never the rest of the XML (its namespace URL is not an indicator). High if an action uses a script host/LOLBin/encoded command/URL or a user-writable path; in Windows' own task folders (`\Microsoft\`, `\SoftLanding\`) such a task is medium and any other is info. Other tasks: low when every program is validly signed under Windows/Program Files, else medium. A deletion within 24 h is noted in the why but does not raise the severity. |
| `wmi_persistence` | low…high | T1546.003 | `wmi_persistence` (5861) or a snapshot CommandLine/ActiveScript consumer → high. Sysmon 20/21 give one finding per consumer: created and runs code (Command Line/Script type, or type unknown) → high, created otherwise → medium, only changed/deleted → low. Windows' own consumers (`SCM Event Log Consumer`, `BVTConsumer`) are ignored on all paths. |
| `unsigned_driver` | high | T1014, T1543.003 | Sysmon 6: a kernel driver loaded without `Signed = true` and `SignatureStatus = Valid`, one finding per driver path |
| `remote_thread` | medium | T1055 | Sysmon 8 (CreateRemoteThread), grouped by source → target program; names the start module. Overlays, debuggers and security tools do this too, so expect to allowlist some pairs. |
| `tool_named_pipe` | medium/high | T1021.002, T1570 | Sysmon 17/18 pipe names of remote-execution, credential-dumping and C2 tool defaults (PAExec/RemCom/CSExec, Mimikatz/WCE, Cobalt Strike `postex_`/`status_`/`msagent_`/`MSSE-*-server` …) → high; `\svcctl` (the Service Control Manager's own pipe, used by any remote service management) and `\Posh*` (PoshC2's prefix, short enough for other software to share) → medium |
| `sysmon_config_change` | low | T1562.001 | Sysmon 16: a new configuration was loaded. Expected after installing or updating Sysmon. |
| `suspicious_autorun` | info…high | T1547.001 | Snapshot Run-key/Startup entry that is unsigned, in a user-writable folder, or invokes a script host. Two or more reasons: high; one: medium; user-writable but validly signed (OneDrive, Discord ...): low; target file missing: info. |
| `suspicious_service` | low…high | T1543.003 | Snapshot auto-start service with an unsigned/user-writable image or a script host in ImagePath (same grading as autoruns) |
| `av_detection` | high | — | `av_detection` (Defender 1116), grouped per threat; says in words what was flagged (a file, a command and the program that ran it, a script, …) and any `av_action` (1117) for the same threat within 24 h, and whether it succeeded (Error Code 0) |
| `av_disabled` | high | T1562.001 | `av_disabled` events, or Defender real-time/AV off in the snapshot |
| `av_config_change` | medium/high | T1562.001 | 5007 adding an exclusion or disabling a protection; 5013 tamper protection blocked a change |
| `av_feature_failure` | medium | T1562.001 | Defender 3002: a real-time protection feature hit an error (not a deliberate disable, but protection is degraded) |
| `av_exclusions_present` | medium/high | T1562.001 | Snapshot exclusions. High when they cover a user-writable folder or a whole drive. |
| `firewall_disabled` | high | T1562.004 | Firewall setting change to off, or a profile disabled in the snapshot |
| `firewall_inbound_allow` | medium/high | T1562.004 | Inbound allow rule added for a user-writable program, by netsh/powershell/cmd, or opening a port for any program |
| `suspicious_listener` | medium/high | T1571 | Snapshot listener on a non-loopback address whose binary is unsigned or in a user-writable folder |
| `brute_force` | high / medium / low | T1110 | ≥ `brute_force.threshold` `logon_failure` events within `window_minutes` from one network source → high, with extra weight if a success from that source follows within 1 h. Failures without a network source (no IP or loopback: a local process asked for the logon) are keyed by the requesting process (`msedge.exe (local)`): medium when it is a Windows sign-in surface (lock screen, UAC, runas: `winlogon`, `logonui`, `lsass`, `consent`, `svchost`, …), low when an ordinary app asked for the Windows password/PIN (browsers' password managers retry on their own). The why names the logon type and the most common failure reason (SubStatus). |
| `account_lockout` | medium | T1110 | `lockout` (4740) |
| `account_created` | medium | T1136.001 | Security 4720 |
| `privileged_group_add` | medium/high | T1098 | 4728/4732/4756 into Administrators (high), Remote Desktop Users, Remote Management Users or Backup Operators. Matched by group SID, so it is locale-independent. |
| `account_enabled` | low/high | T1098 / T1078.001 | 4722. High for the built-in Administrator/Guest (RID 500/501). |
| `new_remote_source` | low…high | T1021(.001) | Logon/session events from a remote address first seen in the detection window. High for public IPs or RDP with a successful logon. |
| `off_hours_activity` | low/medium | T1078 | Signs of a person (interactive logon, unlock, user-SID process start, PowerShell started interactively, SRUM keyboard/mouse input) inside active time at a *rare* hour of `activity.usual_hours`. Signs at most 2 h apart form one episode (a night); an episode needs a sign-in, an unlock or input, or at least 3 program starts. Silent while `usual_hours.enough_data` is false. Medium if a sign-in was over Remote Desktop. PowerShell started `-NonInteractive` or with a hidden window is a script running by itself, not a sign of a person. |
| `suspicious_powershell` | low…high | T1059.001 (+T1027/T1105/…) | Indicators in PowerShell command lines or script blocks. Command lines count only when the process *is* PowerShell (`powershell`, `pwsh`, `powershell_ise`; for Run-key commands, the program the command starts): text that merely mentions an indicator (grep patterns, Python strings) is not PowerShell, and PowerShell launched by another program has its own process start. Module manifests and script blocks from PowerShell's own installation folder are skipped. *Strong*: encoded command, AMSI tampering, reflective load, credential tools → high. *Weak*: FromBase64String, IEX, download cradle, hidden window, policy bypass. High for download cradle + IEX/hidden/bypass/base64, or ≥3 weak; medium for 2 weak or a download cradle; low for 1. A 4104 warning (PowerShell's own keyword scan) adds context but never raises severity on its own. One finding per distinct text; multi-part script blocks are joined by ScriptBlockId. Command lines without a strong indicator or download cradle group by *shape* (executable, flags, first cmdlet or `-File` script name), which is also the finding's entity, e.g. `powershell -windowstyle hidden -executionpolicy bypass -command get-appxpackage`: stable for allowlisting. |
| `powershell_autoflagged` | info | T1059.001 | 4104 warnings with none of the indicators above, rolled into one finding. Proxy code PowerShell generates for CDXML modules (`$__cmdletization_`) is skipped. |
| `lolbin` | medium/high | per binary | certutil, mshta, regsvr32, rundll32 (incl. comsvcs MiniDump), bitsadmin, wmic, vssadmin, wbadmin, bcdedit, wevtutil, netsh, net/net1, schtasks, sc, reg, msiexec, procdump, cmstp, each with suspicious arguments |
| `office_spawns_shell` | high | T1566.001, T1204.002 | Office process parent → shell/LOLBin child |
| `exec_from_user_writable` | medium/high | T1204.002 | Program first seen in the detection window, running from Temp/Downloads/AppData/Public etc. High if unsigned. |
| `first_seen_program` | info…medium | T1204.002 (unsigned) | Program (version/GUID path segments stripped) first seen in the detection window. Signed binaries in system folders are rolled into one info finding. |
| `first_seen_parent_child` | info/medium | T1059 | New parent→child chain. Medium if the child is a shell/LOLBin; others are rolled into one info finding. Needs process creation in the baseline. |
| `new_destination` | info…medium | T1105 / T1197 | URL host first seen in the detection window (BITS etc.). Medium for raw IPs, low via BITS, Microsoft update hosts skipped. |
| `dga_like_domain` | low | T1568.002 | New DNS lookup (`dns_query` events, syntactically valid host names only) whose first label is ≥12 chars, entropy ≥3.5 and contains ≥2 digits |
| `new_network` | info | — | Wi-Fi/VPN/network name first connected in the detection window (placeholders such as "Identifying..." ignored) |
| `new_app_egress` | medium | T1041 | SRUM app first seen (whole SRUM history) in the detection window that sent ≥ `egress_spike.min_bytes`. Apps are compared by program identity (version folders such as `app-1.0.9273` or `131.0.6778.86` stripped), so updates are not new apps. |
| `egress_spike` | medium / low | T1048 | An hour in the collection window in which an app sent ≥ `min_bytes`, robust z ≥ `egress_spike.z` against that app's active hours on other days, **and** more than `peak_ratio` × its largest hour on any other day of the whole SRUM history (needs ≥ `min_days` other days). Consecutive hours form one finding; medium in the detection window, low before it; capped at `max_findings` with a roll-up. SRUM's per-hour totals (an unnamed app id that carries all traffic, `docs/data-schema.md` §1.4) are dropped when parsing, so they never count as an app. |
| `hourly_spike` | info/low | — | Hourly volume per (channel, category) against the same local hour on other days *on which that channel logged anything*: count ≥ `min_count`, ≥ `min_ratio` × typical and robust z ≥ `z`. Spikes that overlap in time merge into one finding. Low if at least half the events are in security categories or are warnings/errors, else info (installs, updates). The top `max_findings` by score are listed; the rest are rolled into one info finding. |
| `bugcheck` | medium | — | `bugcheck` (WER-SystemErrorReporting 1001) |
| `unexpected_shutdown` | low/medium | — | Clusters of `unexpected_shutdown` events within 24 h. Medium for ≥2. |
| `new_error_source` | info/low | — | Provider with critical/error events in the detection window but none in the baseline |
| `new_crashing_app` | low | — | App with ≥3 crashes/hangs in the detection window and none in the baseline |
| `new_device` | info/low | T1200 / T1052.001 | Device first connected in the detection window. Low for USB storage (always reported on its own). ≥ 3 devices first seen ≤ 15 min apart become one finding (driver/Windows updates re-enumerate hardware). Volume shadow copies (`STORAGE\VolumeSnapshot\…`) are not devices and are ignored. |
| `driver_install` | low | T1543.003 | `driver_install` in the detection window. UserPnp 20001 carries both `device_connect` and `driver_install`, so a new device that gets a driver yields both findings. |

## Data dependencies

Many rules can only fire if the right telemetry exists. The dashboard's capability banner lists
which inputs were missing.

| Rule(s) | Needs |
|---|---|
| process rules (`lolbin`, `office_spawns_shell`, `first_seen_*`, `exec_from_user_writable`) | Process Creation auditing (4688) with command lines, or Sysmon 1. SRUM/Prefetch give program sightings without command lines. |
| `brute_force`, `new_remote_source`, account rules | Security log (elevated collection), with Logon/Account Management auditing |
| `new_scheduled_task` | Security 4698 (Other Object Access auditing) or TaskScheduler/Operational |
| DNS rules | DNS-Client/Operational (disabled by default; see `docs/telemetry.md`) or Sysmon 22 |
| `egress_spike`, `new_app_egress` | SRUM (elevated collection) |
| `suspicious_powershell` (script blocks) | Script block logging (4104). Windows logs suspicious blocks as warnings even without it. |
| `unsigned_driver`, `remote_thread`, `tool_named_pipe`, `sysmon_config_change`, Sysmon WMI | Sysmon, collected elevated (its log is readable by Administrators and Event Log Readers only), with a config that includes those event types. SwiftOnSecurity's config logs driver loads, remote threads (minus 8 known sources), tool pipes and all WMI events, but no process access (10) or image loads (7). |

## Signatures and addresses

- Signature status comes from the collector's `signatures` snapshot. `Valid` → signed; `NotSigned`/`HashMismatch`/
  `NotTrusted` → unsigned; `UnknownError`/`Incompatible` (scripts, non-PE files) and missing files → unknown.
  Binaries under `C:\Program Files\WindowsApps\` count as signed: the folder is writable only by TrustedInstaller
  and packages must be signed, but Authenticode does not see the package signature.
- "Public" address = anything outside RFC 1918, carrier-grade NAT, loopback, link-local, multicast and IPv6 ULA.
  Documentation/benchmark ranges count as public (`ipaddress.is_private` would treat them as internal).

## Tuning

- `config/allowlist.yaml` (copy from `config/allowlist.yaml.example`, which is used as the fallback default):
  - `suppress_events` removes noisy events from detection. They are still counted in the timeline.
  - `suppress_findings` drops findings by rule, with an optional `entity_regex`.
  - `known_good` zeroes first-seen/rarity for trusted programs, destinations and source IPs.
- `config/settings.yaml` holds the thresholds (`detections.*`), the detection-window length, and the usual hours (`learned` or `fixed`, with the thresholds that classify hours as usual or rare).
