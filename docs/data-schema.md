# windanal data contracts (collection schema_version 1, dashboard_data schema_version 2)

This document is the **source of truth** for every file exchanged between the collector
(PowerShell), the analyzer (Python) and the dashboard (static JS). Machine-checkable versions
live in `schema/collection.schema.json` and `schema/dashboard_data.schema.json`; if this document
and a schema disagree, fix both in the same change.

General rules

- All files are UTF-8 **without BOM**. JSON Lines files have one compact JSON object per line, `\n` line endings.
- Timestamps: `*_utc` fields are ISO-8601 with a trailing `Z` (e.g. `2026-12-01T08:15:02.1234567Z`).
  `*_local` fields are ISO-8601 with the host's UTC offset at that instant (e.g. `2026-12-01T09:15:02.1234567+01:00`).
- Missing/unknown values are JSON `null`, never `""`, `"-"`, or `"N/A"` (the collector normalises these).
- Every collected record carries `host` so multiple hosts can be merged later.
- Every top-level JSON document carries `schema_version`: `1` for the collection files (§1), `2` for
  `dashboard_data.json` (§5). Bump it on any breaking change.
- **Locale independence**: analysis must use numeric IDs and structured fields, never rendered
  message text (the OS UI language can vary). `message` exists only for human display.

---

## 1. Collection folder (collector output)

```
output/<HOST>_<yyyyMMdd-HHmmss>/          # local time of collection start
  manifest.json
  collector.log                           # free-text progress/warnings
  events/<sanitized-channel>.jsonl        # one file per channel that produced events
  snapshot/<name>.json                    # point-in-time state (see §1.3)
  srum/                                   # elevated only: raw copy of C:\Windows\System32\sru\*
```

`<sanitized-channel>`: the channel name with every character outside `[A-Za-z0-9._-]` replaced by `_`
(e.g. `Microsoft-Windows-Windows Defender/Operational` → `Microsoft-Windows-Windows_Defender_Operational.jsonl`).
Consumers must use `manifest.channels[].file` rather than re-deriving names.

### 1.1 `manifest.json`

| Field | Type | Notes |
|---|---|---|
| `schema_version` | int | `1` |
| `collector` | object | `{name:"windanal-collector", version, ps_version, ps_edition, pid, repo_root}`; `pid` and `repo_root` (the folder holding `collector\`) let the analyzer recognise windanal's own activity |
| `host` | object | `{name, fqdn, os_caption, os_version, os_build, domain, domain_joined}` |
| `timezone` | object | `{id, display, base_utc_offset_minutes, current_utc_offset_minutes, supports_dst}` |
| `collected_utc` | string | collection start |
| `window` | object | `{start_utc, end_utc, days}` (`days` may be fractional when `-Start/-End` used) |
| `mode` | object | `{elevated: bool, source: "live"\|"evtx", evtx_paths: [string]}` |
| `options` | object | `{include_message, max_events_per_channel, skip_snapshots, include_ps_history}` |
| `channels` | array | see below |
| `telemetry` | object | see below |
| `snapshots` | array | `{name, file, status, count, error}`; `status` ∈ `ok, denied, error, skipped` |
| `errors` | array | `{stage, target, message}` — every non-fatal error the collector hit |
| `duration_seconds` | number | |
| `history` | object | optional. Earlier windanal activity on this machine: `{collections: [{start_utc, duration_seconds, pid}], telemetry: [{created_utc, file}]}`, read from the other run folders in the output folder and from `Enable-WindanalTelemetry` backups. Empty in `-EvtxPath` mode. Older collections lack it; the analyzer then reads the sibling run folders and `<output>\telemetry\` of the same host itself |

`channels[]` — one entry for **every channel considered** (including denied/disabled ones, so coverage can be reported):

| Field | Type | Notes |
|---|---|---|
| `name` | string | exact channel name, e.g. `Microsoft-Windows-PowerShell/Operational` |
| `file` | string\|null | relative path to the JSONL file, null if no events were written |
| `status` | string | `collected` (≥1 event written), `empty` (readable, 0 events in window), `denied` (access denied), `disabled` (log disabled and empty), `error`, `skipped` (excluded by options) |
| `enabled` | bool\|null | `IsEnabled` |
| `log_type` | string\|null | `Administrative`, `Operational`, `Analytical`, `Debug` |
| `max_size_bytes` | int\|null | `MaximumSizeInBytes` |
| `record_count_total` | int\|null | `RecordCount` (whole log, not just window) |
| `events_in_window` | int | events written (after `max_events_per_channel` cap) |
| `truncated` | bool | true if the cap was hit |
| `oldest_utc` / `newest_utc` | string\|null | oldest/newest record in the **whole log** (retention) |
| `error` | string\|null | |

`telemetry` (what logging was available — drives the dashboard capability banner):

| Field | Type | Notes |
|---|---|---|
| `audit_policy` | array\|null | elevated only: `{subcategory, guid, inclusion_setting, setting_value}` from `auditpol /get /category:* /r`; null if unelevated. `inclusion_setting` is **localized text**; `setting_value` (optional, from `auditpol /backup`) is numeric and locale-independent: 0 none, 1 success, 2 failure, 3 both (null if unavailable). Consumers should prefer `setting_value` and key on `guid`. |
| `process_cmdline_auditing` | bool\|null | `HKLM\...\Policies\System\Audit\ProcessCreationIncludeCmdLine_Enabled == 1` |
| `script_block_logging` | bool\|null | `HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging\EnableScriptBlockLogging == 1` |
| `firewall_logging` | array\|null | `{profile, enabled, log_allowed, log_blocked, log_file, log_max_kb}` |
| `sysmon` | object | `{installed: bool, service: string\|null, channel_readable: bool\|null}` |
| `srum` | object | `{status: copied\|denied\|error\|skipped, path: "srum/SRUDB.dat"\|null, recovered: bool\|null, error}` |
| `prefetch` | object | `{status: ok\|denied\|error\|skipped, enabled: bool\|null, error}` |

### 1.2 Event record (`events/*.jsonl`)

```json
{"ts_utc":"2026-12-12T10:29:00.3380393Z","ts_local":"2026-12-12T11:29:00.3380393+01:00","host":"WS01",
 "channel":"System","provider":"Service Control Manager","event_id":7036,"version":0,"level":4,
 "task":0,"opcode":0,"keywords":"0x8080000000000000","record_id":84007,"pid":4,"tid":464,
 "user_sid":null,"activity_id":null,"data":{"param1":"Windows Update","param2":"running"},"message":"..."}
```

| Field | Type | Notes |
|---|---|---|
| `ts_utc`, `ts_local` | string | from `TimeCreated` (`ts_local` via .NET `ToLocalTime()` so DST is correct; in evtx mode use the collecting machine's zone and note it in manifest) |
| `host` | string | `<System><Computer>` (`MachineName`) |
| `channel` | string | `<System><Channel>` (`LogName`) |
| `provider` | string | `<Provider Name>` |
| `event_id` | int | low 16 bits (`Id`) |
| `version`, `level`, `task`, `opcode` | int\|null | numeric. Level: 0 LogAlways, 1 Critical, 2 Error, 3 Warning, 4 Information, 5 Verbose |
| `keywords` | string\|null | hex string `0x…` |
| `record_id` | int | `EventRecordID` (unique per host+channel) |
| `pid`, `tid` | int\|null | `<Execution>` |
| `user_sid` | string\|null | `<Security UserID>` |
| `activity_id` | string\|null | `<Correlation ActivityID>` |
| `data` | object | flattened EventData/UserData, see rules below; `{}` if none |
| `message` | string\|null | rendered message truncated to 2048 chars; null with `-NoMessage` or when rendering fails |
| `truncated_fields` | array | optional; names of `data` keys whose value was truncated |

`data` flattening rules (collector MUST follow exactly; analyzer and catalog rely on them):

1. `<EventData><Data Name="X">v</Data>` → `data.X = "v"`.
2. Unnamed `<Data>` elements (classic events, e.g. MsiInstaller) → keys `_1`, `_2`, … in document order (1-based).
3. `<EventData><Binary>` → `data._binary` (hex string, truncated to 1024 chars).
4. `<UserData><Wrapper>…children…</Wrapper></UserData>`: each child element of the single wrapper becomes
   `data.<localName>`. Deeper nesting is flattened with `.` (`Parent.Child`). Attributes are ignored.
5. Duplicate keys get a numeric suffix: `X`, `X_2`, `X_3`.
6. All values are **strings** (or null). Values `""`, `"-"`, `"(NULL)"`, `"NULL"` become null.
7. Values longer than 16384 chars are truncated and their key added to `truncated_fields`
   (`_binary` is also listed there when it was cut at 1024 chars).

Clarifications (as implemented by the collector):

- `_N` numbering counts **only unnamed** `<Data>` elements (named ones don't consume a number).
- **evtx mode**: `manifest.host`/`timezone` describe the *collecting* machine; the source host of each
  event is its `host` field. Multiple .evtx files for the same channel are appended into one
  `events/<channel>.jsonl`. Analyze one source host per collection folder.
- A skipped snapshot has a manifest entry with `file: null`, `count: 0` and the reason in `error`; no file is written.
- Snapshot value formats: `installed_on` / `install_date` are `yyyy-MM-dd`; `autoruns.scope` is
  `HKLM`/`HKCU` (registry) or `AllUsers`/`CurrentUser` (startup folders); `triggers[].start` is the raw
  task `StartBoundary` string; `last_result` is an integer; firewall rule `profile`/`protocol`/`local_port`
  are strings (port lists comma-joined); `tcp_connections.state` is the state name (`Listen`, `Established`, …).

### 1.3 Snapshots (`snapshot/<name>.json`)

Envelope (every snapshot file):

```json
{"schema_version":1,"snapshot":"processes","host":"WS01","collected_utc":"…","elevated":true,
 "status":"ok","error":null,"items":[ … ]}
```

`status` ∈ `ok`, `denied`, `error`, `skipped`. `items` is always an array (single-object snapshots use a 1-element array).
All snapshots describe **state at collection time** and must be labelled as such in the UI.

Item fields per snapshot (all keys present; null when unknown):

| Snapshot | Item fields |
|---|---|
| `processes` | `pid, ppid, name, path, cmdline, created_utc, owner, session_id` |
| `services` | `name, display_name, state, start_mode, path, account, pid, service_type, description` |
| `drivers` | `name, display_name, state, start_mode, path, service_type` |
| `scheduled_tasks` | `path` (TaskPath+TaskName), `name, state, enabled, hidden, author, principal_user, run_level, actions:[{execute, arguments, working_dir, class_id}], triggers:[{type, enabled, start, repetition_interval}], last_run_utc, next_run_utc, last_result, xml` (xml only when elevated, else null) |
| `tcp_connections` | `local_address, local_port, remote_address, remote_port, state, pid, process_name, process_path, created_utc` |
| `udp_endpoints` | `local_address, local_port, pid, process_name, process_path, created_utc` |
| `dns_cache` | `entry, name, type, data, ttl, status, section` (`type` numeric DNS RR type) |
| `network_adapters` | `name, description, mac, status, interface_index, ipv4:[], ipv6:[], gateways:[], dns_servers:[], dhcp, profile_name, network_category` |
| `firewall_profiles` | `name, enabled, default_inbound, default_outbound, log_allowed, log_blocked, log_file, log_max_kb` |
| `firewall_rules` | enabled **inbound allow** rules only: `name, display_name, group, profile, program, service, protocol, local_port, remote_port, remote_address, edge_traversal, policy_source` |
| `installed_software` | `name, version, publisher, install_date, install_location, uninstall_string, scope` (`HKLM`, `HKLM_WOW64`, `HKCU`), `key` |
| `autoruns` | `location, name, command, scope, type` (`registry` \| `startup_folder`) |
| `local_users` | `name, sid, enabled, last_logon_utc, password_last_set_utc, description` |
| `local_admins` | `name, sid, object_class, principal_source` |
| `hotfixes` | `id, description, installed_on, installed_by` |
| `defender_status` | 1 item: `am_running_mode, antivirus_enabled, realtime_enabled, behavior_monitor_enabled, ioav_enabled, tamper_protected, signature_updated_utc, quick_scan_end_utc, full_scan_end_utc, exclusion_path:[], exclusion_process:[], exclusion_extension:[]` (exclusions visible only when elevated, else null) |
| `defender_threats` | `threat_id, threat_name, severity_id, initial_detection_utc, last_status_change_utc, process_name, resources:[], action_success, user, status_id` |
| `smb_shares` | `name, path, description, special, share_type` |
| `hosts_file` | `address, hostname, line` (non-comment entries only) |
| `proxy` | 1 item: `winhttp_proxy, user_proxy_enable, user_proxy_server, user_auto_config_url` |
| `signatures` | one per unique executable path seen in processes/services/drivers/tasks/autoruns: `path, exists, status, signer_subject, issuer, thumbprint, is_os_binary` |
| `prefetch` (elevated) | `file, executable, hash, created_utc, modified_utc, size` |
| `wmi_subscriptions` (elevated) | `kind` (`filter`\|`consumer`\|`binding`), `name, class, query, command, consumer, filter` |
| `ps_history` (opt-in) | `user, line_no, command` |

### 1.4 SRUM (elevated)

`srum/SRUDB.dat` (+ `SRU*.log`, `SRU.chk` when copyable) is a raw ESE database copied with
`esentutl /y <src> /vss /d <dst>`. The analyzer (`windanal/srum.py`) reads:

| Table | Use |
|---|---|
| `SruDbIdMapTable` | `IdIndex` → app path / user SID (`IdType`, `IdBlob`) |
| `{973F5D5C-1D90-4944-BE8E-24B94231A174}` Network Data Usage | per app/user/hour: `BytesSent`, `BytesRecvd`, `InterfaceLuid`, `L2ProfileId` |
| `{D10CA2FE-6FCF-4F6D-848E-B2E99266FA89}` Application Resource Usage | per app/user/hour: `ForegroundCycleTime`, `BackgroundCycleTime`, `ForegroundBytesRead/Written`, … |
| `{DD6636C4-8929-4683-974E-22C046A43763}` Network Connectivity | per interface/profile connected time (`ConnectedTime` in seconds, `ConnectStartTime` a FILETIME) |
| `{5C8CF1C7-7257-4F13-B223-970EF5939312}` App Timeline | per app: `InFocusS`, `UserInputS` (seconds; exported as `in_focus_ms`, `user_input_ms`), `DurationMS` — the source of foreground time |

Notes from real databases:

- `TimeStamp` can come back as an integer holding the bit pattern of an OLE automation double; the
  reader reinterprets it. `FaceTime` in Application Resource Usage is **not** foreground time
  (nearly every row is non-zero), so foreground time comes only from App Timeline.
- In-focus time is flat across all 24 hours on a machine that stays on and unlocked (a window keeps the
  focus overnight); keyboard/mouse input time follows the day. Session "active" time therefore uses only
  App Timeline hours with at least `active_hours.min_input_seconds` of input; the Top applications chart
  still ranks by in-focus time.
- Some apps report input that no person makes: Discord logged ~370 s of input in every hour of a night,
  without focus time. Runs of at least `active_hours.machine_input.min_hours` consecutive hourly records
  of one app whose input differs by at most `max_spread` of their median are not counted as evidence.
- App names are normalised: lower case; App Timeline program ids (`!!discord.exe!<date>!<hash>!`)
  become the exe name, packaged ids (`<package full name>!<app id>!<exe>!…`) become `package (exe)`
  for every version, package full names become the package family name; `\device\harddiskvolumeN\`
  becomes `c:\` for the volume that holds `\windows\` (other volumes keep the device path, since the
  drive letter is not recorded). Egress rows are merged per program (version folders stripped).
- An `AppId` that is present in the id map without a name is shown as `unattributed traffic (srum id N)`,
  one that is missing from the map as `unknown app (srum id N)`. On Windows 11, id 1 is such an unnamed entry
  that carries, hour by hour, the total of all traffic: the named apps add up to 85–100 % of it (typically ~98 %)
  and never exceed it. It is not extra traffic (and not the `System` process, which has its own entry). Unnamed
  apps that look like that in at least 90 % of their hours are dropped from `network_usage`, so totals are not
  counted twice.

---

## 2. Event catalog (`windanal/catalog/events.yaml`)

The catalog turns raw events into categorised, entity-rich records. It is declarative; the analyzer
(`windanal/catalog.py` + `normalize.py`) interprets it.

```yaml
version: 1
events:
  - id: sec-4624-logon                  # unique, kebab-case
    match:
      provider: Microsoft-Windows-Security-Auditing   # exact; recommended (IDs collide across providers)
      channel: Security                 # optional, exact
      event_id: 4624                    # int or list of ints
      when: {LogonType: ["10"]}         # optional: raw data key -> accepted string values
    category: auth
    subcategory: logon
    severity: info                      # info | low | medium | high  (hint, not a finding)
    attack: [T1078]                     # optional MITRE ATT&CK technique ids
    tags: [logon_success]
    summary: "Logon type {logon_type} {user_domain}\\{user} from {src_ip}"
    fields:                             # entity -> data key | [keys, first non-null wins] | "@system_field"
      user: TargetUserName
      user_domain: TargetDomainName
      logon_type: LogonType
      src_ip: IpAddress
      image: ProcessName
providers:                              # fallbacks for IDs not listed in `events`
  - match: {channel: "Cisco Secure Client - AnyConnect VPN"}   # or {provider: ...}
    category: network
    subcategory: vpn
    severity: info
```

Matching precedence (first hit wins): `events` entry with `when` → `events` entry without `when`
→ `providers` fallback (provider match before channel match) → generic: `category: other`,
severity from level (1→high, 2→medium, 3→low, else info).

`fields` values: a data key (`"TargetUserName"`), a list of keys (first non-null wins), or a system
field prefixed with `@`: `@user_sid`, `@pid`, `@tid`, `@provider`. Summary placeholders use entity
names; missing entities render as `?`.

### 2.1 Categories (closed set)

| Category | Covers |
|---|---|
| `auth` | logon/logoff, credential validation, lock/unlock, session notifications, account & group management |
| `process` | process start/stop and other program-execution evidence |
| `service` | service install, state change, start-type change, failures |
| `persistence` | scheduled tasks, WMI subscriptions, Run keys / autostart changes |
| `network` | connections, DNS, BITS transfers, network context (Wi-Fi/wired/VPN/DHCP), remote access (RDP/WinRM) |
| `firewall` | firewall rule/setting changes, blocked-app notifications, WFP filtering |
| `security_product` | Defender, CodeIntegrity, SmartScreen, ASR, exploit mitigations |
| `scripting` | PowerShell engine, script block / module logging, WSH |
| `software` | MSI/AppX/Store installs & removals, driver installs, Windows Update |
| `device` | PnP / USB / storage device arrival and removal |
| `system` | boot, shutdown, sleep/wake, time change, power |
| `health` | crashes, hangs, bugchecks, disk/NTFS/WHEA errors, generic errors |
| `integrity` | log cleared, audit policy changed, event log service stopped |
| `other` | uncategorised |

### 2.2 Tags (closed set — feature builders key off these, not off raw IDs)

| Group | Tags |
|---|---|
| Sessions | `session_logon, session_logoff, session_lock, session_unlock, session_disconnect, session_reconnect` |
| Power | `boot, shutdown, unexpected_shutdown, sleep, wake` |
| Process | `process_start, process_end` |
| Services | `service_installed, service_state, service_start_type, service_failure` |
| Persistence | `task_created, task_deleted, task_updated, task_run, wmi_persistence, autorun_run` |
| Network | `net_connect, net_disconnect, vpn_connect, vpn_disconnect, net_outbound, net_inbound, dns_query, remote_access` |
| Firewall | `fw_rule_change, fw_setting_change, fw_block` |
| Auth | `logon_success, logon_failure, logoff, explicit_creds, special_privileges, account_change, group_change, lockout, credential_validation` |
| Security product | `av_detection, av_action, av_config_change, av_disabled, code_integrity` |
| Scripting | `script_block, ps_engine_start, ps_pipeline` |
| Software | `install, uninstall, driver_install, update_install` |
| Devices | `device_connect, device_disconnect` |
| Health | `app_crash, app_hang, bugcheck, disk_error, hw_error` |
| Integrity | `time_change, log_cleared, audit_policy_change, eventlog_stopped` |

### 2.3 Entities (closed set — normalised columns)

`user, user_domain, target_user, logon_type, logon_id, src_ip, src_port, src_host, dst_ip, dst_port,
dst_host, protocol, direction, image, parent_image, cmdline, pid_data, service, service_path,
start_type, task_name, url, bytes_sent, bytes_recv, file_path, hash, status, rule_name, threat_name,
app, network_name, ssid, device, query, result, script_text, privileges`

Derived by `normalize.py` (never set in the catalog): `image_name` (lower-cased basename of `image`),
`parent_name`, `image_norm` (lower-cased path with `c:\users\<name>\` → `c:\users\*\`).

---

## 3. Config files

### 3.1 `config/allowlist.yaml` (template: `config/allowlist.yaml.example`)

```yaml
version: 1
suppress_events:          # still counted in timeline/coverage; excluded from notable events and detections
  - {provider: Microsoft-Windows-DistributedCOM, event_id: 10016, reason: "DCOM permission noise"}
  - {channel: "Cisco Secure Client - ISE Posture", levels: [0, 4, 5], reason: "posture chatter"}
suppress_findings:        # drop findings after detection
  - {rule: first_seen_program, entity_regex: '(?i)^c:\\program files\\', reason: "installed software"}
known_good:               # lowers rarity/first-seen scores to zero
  programs: []            # regexes on image_norm
  destinations: []        # regexes on dst_host / dst_ip / url host
  src_ips: []             # exact or CIDR
```

Keys inside a rule are ANDed: `provider`, `channel`, `event_id` (int or list), `levels` (list of ints),
`match` (map of normalized event column → regex, searched case-sensitively; every entry must match,
e.g. `match: {script_text: '\$__cmdletization_'}`).

### 3.2 `config/settings.yaml`

```yaml
version: 1
baseline:
  detection_days: 14      # last N days = detection window; earlier days = baseline
  min_coverage_days: 3    # first-seen only for logs whose retention covers >= this many baseline days
active_hours:
  mode: learned           # learned | fixed
  fixed: {start: 8, end: 18}  # fixed: these local hours are "usual", all others "rare"
  # learned: per local hour, the share of days with use (>= min_active_minutes of active time in that hour)
  usual_coverage: 0.90    # usual hours = the fewest hours holding this share of all used day-hours (ties included)
  rare_share: 0.10        # rare hours = used on < this share of days and not next to a usual hour
  min_days: 7             # fewer days with use: too little history, off_hours_activity stays silent
  min_active_minutes: 5
  idle_minutes: 60        # session time without user-activity evidence for this long counts as unknown
  min_input_seconds: 10   # SRUM hour counts as user activity only with at least this much keyboard/mouse input
  machine_input: {min_hours: 3, max_spread: 0.05}  # near-identical input every hour from one app = a program, not a person
detections:
  hourly_spike: {z: 4.0, min_count: 20, min_ratio: 5.0, max_findings: 10}
  brute_force: {threshold: 10, window_minutes: 10}
  egress_spike: {z: 4.0, min_bytes: 50000000, peak_ratio: 1.5, min_days: 5, max_findings: 10}
export:
  events_cap: 30000
  message_chars: 240
  detail_value_chars: 2048  # event_details values; longer ones keep head + tail around "…[N chars cut]…"
  details_max: 5000         # evidence events that get event_details, in finding order
  context_minutes: 5        # also export events within ±N minutes of each finding's t_start/t_end (0 = off)
  context_per_finding: 150  # per finding and time point, the nearest events
  context_min_severity: medium  # findings below this severity get no context events
  context_cap: 10000        # total context events
```

---

## 4. Analysis outputs (`<collection>/analysis/`)

| File | Content |
|---|---|
| `events.parquet` | every normalised event (columns below) |
| `findings.json` / `findings.csv` | the `findings` array from §5 |
| `summary.html` | the `summary` section (§5) as one static, printable page: no scripts (a CSP forbids them), every log string HTML-escaped |
| `dashboard_data.json` | §5 |
| `dashboard_data.js` | `window.WINDANAL_DATA = <dashboard_data.json>;` — also copied to `dashboard/data/dashboard_data.js` |

`events.parquet` columns: `ts_utc` (timestamp UTC), `ts_local` (string), `local_date` (string `YYYY-MM-DD`),
`local_hour` (int), `local_dow` (int, 0=Mon), `host, channel, provider, event_id, level, record_id, pid, tid,
user_sid, catalog_id, category, subcategory, severity, tags` (list), `summary`, all §2.3 entities + derived ones,
`data_json` (string), `message`, `allowlisted` (bool), `self_activity` (bool), `notable` (bool), `finding_ids` (list).

`self_activity` marks windanal's own footprint (`windanal/self_activity.py`): process trees of the collector and
`Enable-WindanalTelemetry.ps1` runs (and their Pester tests), their PowerShell script blocks and engine events,
windanal's helper tools started by PowerShell during a recorded run, audit-policy and firewall-setting changes
within 5 minutes of a telemetry apply, and a Sysmon install that loaded a configuration from a windanal folder.
Like allowlisted events, these still count in the timeline and coverage but are excluded from detections, from
user-activity evidence and from context events.

`notable` = not allowlisted, not `self_activity` AND (severity ∈ {low, medium, high} OR level ∈ {1, 2, 3} OR referenced
as finding evidence).

---

## 5. `dashboard_data.json`

Times inside lists are ISO strings (`*_utc`). Hourly series are arrays aligned to
`timeline.start_utc + i hours`. The dashboard formats times in **host local time** using
`timezone.offsets` (UTC instants at which the host offset changed, derived from `ts_local`).
Lookup rule: use the last entry with `from_utc` ≤ t; times before the first entry use the first entry.

Further conventions:
- `score` is 0–100 (see `docs/detections.md`); display it as an integer.
- `timeline.markers[].ref` is the finding id (`F0001`) when `kind` is `finding`, otherwise null.
- `events.rows` has no severity column. The dashboard's severity filter applies to an event
  through the highest severity of the findings that cite it; uncited events count as `info`.

```jsonc
{
  "schema_version": 2,
  "generated_utc": "…", "generator": {"name": "windanal", "version": "0.1.0"},
  "host": { /* manifest.host */ },
  "timezone": {"id": "W. Europe Standard Time", "offsets": [{"from_utc": "…", "offset_minutes": 60}]},
  "window": {"start_utc": "…", "end_utc": "…", "days": 14, "baseline_end_utc": "…"},
  "capabilities": {
    "elevated": true,
    "items": [{"key": "security_log", "label": "Security log", "status": "ok|partial|missing",
               "detail": "…", "impact": "…"}]
  },
  "kpis": {"events_total": 0, "events_critical": 0, "events_error": 0, "events_warning": 0,
           "findings": {"high": 0, "medium": 0, "low": 0, "info": 0},
           "programs_unique": 0, "destinations_unique": 0, "sessions": 0, "uptime_pct": 0.0,
           "channels_collected": 0, "channels_denied": 0, "channels_disabled": 0},
  "timeline": {
    "start_utc": "…", "hours": 336,
    "by_category": {"auth": [0, …], "process": [ … ]},          // every §2.1 category, length = hours
    "by_level": {"critical": [ … ], "error": [ … ], "warning": [ … ], "info": [ … ]},
    "markers": [{"t": "…", "kind": "boot|shutdown|unexpected_shutdown|sleep|wake|net_connect|net_disconnect|vpn_connect|vpn_disconnect|finding",
                 "label": "…", "ref": null}]
  },
  "activity": {
    "heatmap": {"metric": "active_minutes", "values": [[0, 9, 42.0]]},  // [dow 0=Mon, local hour, value]
    "usual_hours": {"source": "learned|fixed", "share_by_hour": [0.0, …],   // 24 values, share of days with use
                    "days_by_hour": [0, …], "days_observed": 33,
                    "usual": [8, 9, …], "occasional": [7, 18], "rare": [0, 1, …], "enough_data": true,
                    "thresholds": {"usual_coverage": 0.9, "rare_share": 0.1, "min_days": 7}},
    "daily": [{"date": "2026-12-01", "first_activity_utc": "…", "last_activity_utc": "…", "active_minutes": 0,
               "segments": [{"start_utc": "…", "end_utc": "…", "state": "active|locked|sleep|off|unknown"}]}],
    "top_apps": [{"app": "…", "foreground_seconds": 0, "launches": 0, "source": "srum|events|prefetch"}],
    "networks": [{"name": "…", "kind": "wifi|wired|vpn|other", "first_seen_utc": "…", "last_seen_utc": "…", "connects": 0}]
  },
  "programs": {
    "items": [{"image": "…", "name": "…", "count": 0, "first_seen_utc": "…", "last_seen_utc": "…",
               "users": [], "parents": [], "signed": true, "signer": "…", "sources": ["security_4688"],
               "rarity": 0.0, "new_in_detection": false, "running_now": false,
               "foreground_seconds": null, "bytes_sent": null, "bytes_recv": null}],
    "edges": [{"parent": "…", "child": "…", "count": 0, "first_seen_utc": "…", "new_in_detection": false}]
  },
  "network": {
    "egress_by_app": [{"app": "…", "bytes_sent": 0, "bytes_recv": 0, "first_seen_utc": "…", "last_seen_utc": "…", "new_in_detection": false}],
    "egress_hourly": {"start_utc": "…", "hours": 336, "sent": [], "recv": []},   // null when no SRUM
    "destinations": [{"dest": "…", "port": null, "protocol": null, "app": null, "count": 0,
                      "first_seen_utc": "…", "last_seen_utc": "…", "sources": ["bits"], "new_in_detection": false}],
    "ingress": {
      "listeners": [{"protocol": "tcp", "address": "0.0.0.0", "port": 445, "pid": 4, "process": "System",
                     "path": null, "signed": null, "exposed": true}],
      "firewall_allow": [{"name": "…", "program": null, "service": null, "protocol": "TCP",
                          "local_port": "…", "remote_address": "…", "profile": "…"}],
      "inbound_events": [{"t": "…", "kind": "rdp|winrm|smb|network_logon|wfp|other", "src": null, "user": null, "detail": "…"}]
    },
    "context": [{"t": "…", "event": "connect|disconnect", "kind": "wifi|wired|vpn|other", "name": "…", "detail": null}],
    "firewall_changes": [{"t": "…", "action": "add|modify|delete|setting", "rule": "…", "app": null, "detail": null}]
  },
  "services": {
    "inventory": [{"name": "…", "display_name": "…", "state": "…", "start_mode": "…", "path": "…",
                   "account": "…", "signed": null, "signer": null, "user_writable_path": false}],
    "changes": [{"t": "…", "kind": "installed|start_type|failure|state", "service": "…", "detail": null, "severity": "info"}],
    "flapping": [{"service": "…", "state_changes": 0, "failures": 0}]
  },
  "persistence": {
    "tasks": [{"path": "…", "state": "…", "author": null, "actions": "…", "triggers": "…", "last_run_utc": null,
               "last_result": null, "hidden": false, "changed_in_window": false}],
    "autoruns": [{"location": "…", "name": "…", "command": "…", "signed": null, "signer": null}],
    "installs": [{"t": "…", "kind": "msi_install|msi_uninstall|appx|driver|update|other", "name": "…",
                  "version": null, "publisher": null, "detail": null}],
    "wmi": [{"kind": "filter|consumer|binding|event", "name": "…", "detail": null}]
  },
  "auth": {
    "logons_hourly": {"start_utc": "…", "hours": 336, "by_type": {"2": [], "3": [], "5": [], "7": [], "10": [], "11": []}},
    "failures": [{"t": "…", "user": null, "src": null, "status": null, "reason": null, "logon_type": null}],
    "failures_heatmap": [[0, 3, 2]],
    "sources": [{"src": "…", "success": 0, "failure": 0, "users": [], "first_seen_utc": "…", "last_seen_utc": "…", "new_in_detection": false}],
    "users": [{"user": "…", "logons": 0, "failures": 0, "privileged": 0, "types": {"2": 0}, "first_seen_utc": "…", "last_seen_utc": "…"}],
    "account_changes": [{"t": "…", "kind": "…", "target": null, "actor": null, "detail": null}]
  },
  "health": {
    "by_provider": [{"channel": "…", "provider": "…", "critical": 0, "error": 0, "warning": 0,
                     "first_seen_utc": "…", "last_seen_utc": "…", "days_present": 0, "new_in_detection": false,
                     "top_event_ids": [{"event_id": 0, "count": 0}]}],
    "crashes": [{"t": "…", "kind": "crash|hang", "app": "…", "module": null, "exception": null}],
    "system_events": [{"t": "…", "kind": "bugcheck|unexpected_shutdown|disk|whea|other", "detail": null}]
  },
  "coverage": {
    "channels": [{"name": "…", "status": "collected", "enabled": true, "events_in_window": 0,
                  "oldest_utc": null, "newest_utc": null, "covers_window": true, "max_size_bytes": null}],
    "gaps": [{"channel": "…", "start_utc": "…", "end_utc": "…", "hours": 0.0, "note": null}]
  },
  "findings": [{"id": "F0001", "rule": "new_service", "title": "…", "severity": "high|medium|low|info",
                "score": 0.0, "attack": ["T1543.003"], "category": "service",
                "t_start": "…", "t_end": "…", "entity": "…", "why": "…", "count": 1,
                "evidence": [{"type": "event", "key": "System#84007"},
                             {"type": "snapshot", "snapshot": "services", "key": "…"},
                             {"type": "srum", "key": "…"}],
                // optional (older files lack them):
                "score_parts": {"base": 70.0, "rarity": 0.0, "detection_window": 10.0, "off_hours": 0.0,
                                "indicators": 3.0, "extra": 0.0, "cap": 0.0},
                "indicators": [{"name": "download cradle", "match": "Invoke-RestMethod"}],
                "occurrences": {"2026-12-12": 14, "2026-12-13": 2}}],
  "events": {
    "total": 0, "included": 0, "cap": 30000, "selection": "notable|notable+context",
    "dicts": {"channel": [], "provider": [], "category": [], "subcategory": []},
    "columns": ["t", "channel", "provider", "event_id", "level", "category", "subcategory", "record_id",
                "summary", "user", "image", "src", "dst", "detail", "findings"],
    "rows": {"t": [], "channel": [], "provider": [], "event_id": [], "level": [], "category": [],
             "subcategory": [], "record_id": [], "summary": [], "user": [], "image": [], "src": [],
             "dst": [], "detail": [], "findings": []}
  },
  // optional sections (older files lack them; the dashboard then hides the panels that need them)
  "event_details": {"Security#2210176": {"fields": {"user": "…", "task_name": "…"}, "data": {"TaskContent": "…"},
                                         "message": null, "tags": ["task_created"], "user_sid": "S-1-5-…", "pid": 1234}},
  "rules": {"new_service": {"title": "…", "summary": "…", "false_positives": ["…"], "next_steps": ["…"],
                            "needs": ["security_log"],
                            "plain": {"one": "New background service: {short}", "many": "{n} new background services were installed",
                                      "why": "…", "fine": "…", "check": ["…"]}}},
  "glossary": {"Service": "A background program that Windows starts by itself, …"},
  "summary": {
    "headline": "2 things to check and 5 worth a look.", "period": "14 Oct 2026 – 13 Dec 2026 (60 days)",
    "usual_use": {"days_used": 18, "days_total": 60, "usual_hours": [8, …], "usual_text": "08:00–18:00 and 19:00–23:00",
                  "enough_data": true, "avg_active_minutes": 277, "top_apps": [{"name": "Discord", "app": "discord.exe", "hours": 54.6, "launches": 0}],
                  "networks": [{"name": "…", "kind": "wifi", "connects": 174}], "typical_sent_bytes": 0, "typical_recv_bytes": 0,
                  "sentences": ["This PC was in use on 18 of the 60 days …"]},
    "items": [{"level": "check|look|routine", "level_text": "Check this", "rule": "egress_spike", "title": "…", "what": "…",
               "when": "Sun 29 Nov, 18:00–19:00", "t_start": "…", "t_end": "…", "count": 2, "findings": ["F0003", "F0004"],
               "started_by": "claude.exe", "seen": "Seen on 12 days since 18 Oct.", "why": "…", "fine": "…", "check": ["…"], "score": 70.0}],
    "hidden": {"regular": 6, "for_reference": 24, "more_important": 0, "more_routine": 0},
    "windanal": {"text": "windanal itself left traces here …", "events": 2860, "collector_runs": 6, "telemetry_changes": 3,
                 "sysmon_setup": {"time_utc": "…", "config": "…"}},
    "blind_spots": ["Program starts have only been recorded since …"],
    "levels": {"check": "Check this", "look": "Worth a look", "routine": "Likely routine", "info": "For reference"}
  },
  "process_trees": {"F0003": {"truncated": false, "nodes": [
    {"id": "p12", "parent": null, "image": "…\\explorer.exe", "cmdline": null, "pid": 4120, "user": null,
     "integrity": null, "t": null, "key": null, "source": "inferred", "focus": false},
    {"id": "p40", "parent": "p12", "image": "…\\pwsh.exe", "cmdline": "…", "pid": 9001, "user": "HOST\\user",
     "integrity": "High", "t": "…", "key": "Microsoft-Windows-Sysmon/Operational#302", "source": "sysmon", "focus": true}]}}
}
```

Optional finding fields:
- `score_parts`: how `score` was built (see `docs/detections.md`); the values sum to `score`, `cap` absorbs
  clamping to 0–100 and rounding.
- `indicators`: what the rule matched. `match` is the matched text (≤ 200 chars) for highlighting, or null when
  the indicator has no text (e.g. "unsigned binary").
- `occurrences`: events behind the finding per host-local day, counting **all** of them, not only the evidence
  (which is capped at 50). Absent for single-event findings.

`events.selection` is `notable+context` when rows were added around findings (`export.context_*`, §3.2): for each
finding at or above `context_min_severity`, up to `context_per_finding` non-allowlisted events nearest to its
`t_start` and `t_end` within ±`context_minutes`, at most `context_cap` in total (filled in finding order). On a
busy host the context is therefore a sample of the window, not every event in it.

`event_details` holds the raw data of evidence events, keyed by event key (every key has an `events` row):
`fields` are the non-null §2.3 entities, `data` the raw EventData, `message` the rendered text only for events
without named data (classic `_1`, `_2` … keys). Values are capped at `export.detail_value_chars`, keeping head
and tail. At most `export.details_max` events, taken in finding order.

`rules` is the investigation reference for each rule id (`windanal/detect/rule_docs.yaml`); `needs` lists
`capabilities.items` keys. `plain` says the same in plain words for the summary page and the finding drawer:
item titles for one finding (`{short}` = short entity) and for a group (`{n}` = count), why it can matter, why it
is often harmless, and 1–3 things to check. `glossary` (`windanal/glossary.yaml`) explains the terms the
dashboard cannot avoid.

`activity.usual_hours` replaces schema 1's `active_hours` band. It is counted per day, never by event volume: an
hour of a day is *used* when that day had at least `min_active_minutes` of active time in it (the daily
segments), and `share_by_hour[h]` is the share of days with any use that used hour `h`. `usual` = the fewest
hours holding `usual_coverage` of all used day-hours (ties included); `rare` = hours used on fewer than
`rare_share` of the days that are not next to a usual hour; the rest are `occasional`. `enough_data` is false
below `min_days` days with use (the dashboard then makes no judgement about the hour). Fixed mode marks its band
usual and the rest rare.

`summary` is the plain-language start page (`windanal/summary.py`), also written as `analysis/summary.html`.
`items` are findings grouped by rule and level (`check` = high, `look` = medium, `routine` = low), ordered by
level and score, at most 10 `check`/`look` and 6 `routine` items. Left out, and counted in `hidden`:
`info` findings, `hourly_spike` and `powershell_autoflagged` (`for_reference`), and medium/low findings that
occurred on at least 5 days starting in the baseline (`regular`: a habit of this PC, not news). `started_by` is
the most common launcher of the processes behind an item, skipping shells (cmd, PowerShell, bash). `windanal`
is null when the logs show no windanal activity. `blind_spots` holds at most 3 plain sentences from
`capabilities` (and a late start of process-start logging).

Schema 1 files (no `summary`, `activity.active_hours` instead of `usual_hours`) still load: the dashboard
starts on the Key figures view and derives the hour classes from the band.

`process_trees` (keyed by finding id) links process creations (Sysmon 1 by process GUID, Security 4688 by PID and
time) around the processes a finding's evidence points at: up to 4 ancestor and 2 descendant levels, at most 40
nodes. `source: inferred` marks a parent whose creation was not logged (built from the child's parent image).
`key` is the creation event (null for inferred nodes); it is not necessarily in `events`.

`events.rows` is columnar: every array has length `included`. `t` = epoch milliseconds UTC.
`channel`/`provider`/`category`/`subcategory` are indexes into `events.dicts`. `findings` entries are
arrays of finding ids or null. An event key is `"<channel>#<record_id>"`; every `evidence` item of
type `event` MUST resolve to a row in `events` (export always includes evidence rows, even past the cap).
`detail` is cut to `export.message_chars`; `summary`, `user`, `image`, `src` and `dst` are cut to 1024
characters ending in `…`, so a flood of huge command lines cannot bloat the file. `events.parquet`,
`findings.json` and `findings.csv` keep the full values.

`capabilities.items` keys: `security_log`, `process_auditing`, `cmdline_auditing`, `script_block_logging`,
`dns_log`, `task_scheduler_log`, `firewall_logging`, `sysmon`, `srum`, `prefetch`, `wfp_auditing`,
`retention`, and `baseline`. `baseline` is `missing` when the detection window
(`baseline.detection_days`) covers the whole collection, and `partial` when the baseline before it is
shorter than `baseline.min_coverage_days`. First-seen and rarity rules are silent in both cases, and the
analyzer logs a warning.

Manifest `file` paths are resolved inside the collection folder. An absolute path, or one that escapes
with `..`, is rejected: `analyze` treats it as missing, and `validate` reports it.
