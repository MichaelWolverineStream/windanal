# Telemetry hardening (`Enable-WindanalTelemetry.ps1`)

windanal can only analyse what Windows records. Out of the box a Windows 11 machine records
little: small logs, no process-creation or logon-detail auditing, DNS-Client and TaskScheduler
logs off, no firewall log. `collector/Enable-WindanalTelemetry.ps1` is an **opt-in** script that
turns on the useful sources and can **exactly revert** them. The collector never runs it; you do,
in an elevated terminal. How the collector reports what is on is described in
`docs/data-schema.md` section 1.1 (`telemetry`, plus `channels[].enabled` / `max_size_bytes`).

It works in Windows PowerShell 5.1 and PowerShell 7. It never downloads or installs anything.

## Run it

```powershell
# 1. Preview the target configuration. Works unelevated. Reads and changes nothing.
.\collector\Enable-WindanalTelemetry.ps1 -ShowPlan

# 2. Elevated terminal: show before -> after for THIS machine. Changes nothing, writes no backup.
.\collector\Enable-WindanalTelemetry.ps1 -WhatIf

# 3. Apply. Writes output\telemetry\telemetry-backup-<yyyyMMdd-HHmmss>.json first, then changes.
.\collector\Enable-WindanalTelemetry.ps1

# 3b. Optional extras (both are noisy, see below)
.\collector\Enable-WindanalTelemetry.ps1 -IncludeWfp -LogAllowedFirewall

# 4. Verify
auditpol /get /category:*
wevtutil gl Microsoft-Windows-DNS-Client/Operational
wevtutil gl Security
Get-NetFirewallProfile -PolicyStore PersistentStore | Format-List Name,LogBlocked,LogAllowed,LogMaxSizeKilobytes

# 5. Revert exactly (supports -WhatIf too). Use the real file name, e.g. telemetry-backup-20261213-145902.json,
#    or 'latest' for the newest backup in output\telemetry. An unknown name lists the backups that exist.
.\collector\Enable-WindanalTelemetry.ps1 -Revert latest -WhatIf
.\collector\Enable-WindanalTelemetry.ps1 -Revert telemetry-backup-20261213-145902.json
```

Behaviour you can rely on:

- Without elevation every mode except `-ShowPlan` stops with an error and a non-zero exit code.
- The backup holds the exact prior state of every setting the run covers and is written before the
  first change. Running again when nothing differs reports "no changes" and writes **no** backup, so
  the file from the first run is the one to keep.
- Each later run that does change something (a new target, such as the Sysmon log after installing
  Sysmon) writes its own backup. `-Revert latest` undoes only the most recent run; to get back to
  the state before the first run, revert the backups newest first.
- `-Revert` accepts a path, a bare file name (looked up in `-BackupDir`, default `output\telemetry`)
  or `latest`.
- Log sizes are only raised, never shrunk; audit flags are only added (a subcategory already at
  Success and Failure is left alone even where the plan asks for one flag).
- Revert restores prior values exactly: registry values that did not exist are deleted (and registry
  keys the script created are removed if left empty), logs that were disabled are disabled again,
  firewall values return to `True`, `False` or `NotConfigured`, audit flags return per flag.
  Anything that cannot be restored (for example a max size below the log's current file size)
  produces a warning and the rest continues; the exit code is then 2.
- Exit codes: 0 ok, 1 refused or bad input, 2 some change failed.
- Backups contain no event data, but they are listed in `.gitignore` (`telemetry-backup-*.json`, and
  `output/`). Keep them: they are your only exact record of the old state.

Backups are trusted input to an elevated run, so they are protected:

- A new backup is created under a name that must not exist yet, then owned by Administrators with its
  own permissions: Administrators and SYSTEM full control, your account read-only. Ordinary programs
  running as you cannot change it. The script refuses to write into a backup folder that is a junction
  or symbolic link.
- `-Revert` refuses a backup whose owner is not Administrators or SYSTEM. A file planted by an
  unelevated program, such as a fake `telemetry-backup-99999999-999999.json` aimed at `-Revert
  latest`, is owned by its creator.
- `-Revert` also refuses a backup that names anything the script does not manage: another registry
  value, event log, audit subcategory or firewall profile, a value of the wrong type, or a registry key
  to remove outside the value's own path. Nothing is changed in that case.
- Older backups that inherit the folder's permissions allow your account to modify them. They still pass
  the checks above, but `-Revert` warns; run it with `-WhatIf` first and read the planned changes.

## What each setting gives the analysis

| Setting | Gives | Notes |
|---|---|---|
| Audit **Process Creation** + registry `ProcessCreationIncludeCmdLine_Enabled` | Security 4688 with full command line | Most valuable single source on a stock machine. |
| Audit **Logon**, **Logoff**, **Special Logon**, **Account Lockout**, **Other Logon/Logoff Events** | 4624/4625, 4634, 4672, 4740, 4800/4801 (lock/unlock) | Brute force, session timeline, privileged logons. |
| Audit **Credential Validation** | 4776 | Local and NTLM credential checks. |
| Audit **User Account Management**, **Security Group Management** | 4720/4722/4724/4726/4738, 4732/4728 | Account creation, password reset, group adds. |
| Audit **Audit Policy Change**, **MPSSVC Rule-Level Policy Change** | 4719, 4946-4948 | Tampering with logging; firewall rule changes. |
| Audit **Other Object Access Events** | 4698-4702 | Scheduled task create, delete, enable, disable, update (persistence). |
| Audit **Security State Change**, **Security System Extension** | 4608/4616 etc., 4697 | Startup, time change, service installed. |
| Audit **Filtering Platform Connection** (`-IncludeWfp`) | 5156/5157 per-connection allow/block | Process-to-network attribution. Very noisy. |
| `SCENoApplyLegacyAuditPolicy = 1` | Makes the subcategory settings above actually apply | Equivalent of "Force audit policy subcategory settings". |
| Script block logging (Windows PowerShell and PowerShell 7 policy keys) | `Microsoft-Windows-PowerShell/Operational` 4104, `PowerShellCore/Operational` | De-obfuscated script content. |
| `Microsoft-Windows-DNS-Client/Operational` enabled | 3006/3008/3020 DNS queries | Off by default. |
| `Microsoft-Windows-TaskScheduler/Operational` enabled | 106/140/141/200/201 task registration and execution | Off by default. |
| Larger logs (Security, System, Application, PowerShell, WMI-Activity, BITS-Client, TerminalServices-LocalSessionManager, Firewall, Defender, WinRM) | Longer retention so the window you analyse still exists | Defaults are about 1 to 20 MB and wrap in hours on a busy host. |
| `Microsoft-Windows-Sysmon/Operational` at 256 MB (only if Sysmon is installed) | 14+ days of Sysmon events | The installer creates the log at 64 MB, which a community config fills in days. Skipped when Sysmon is absent; re-run the script after installing Sysmon. |
| Firewall log (`LogBlocked`, 32767 KB; `LogAllowed` with `-LogAllowedFirewall`) | `pfirewall.log` dropped (and optionally allowed) connections | Plain text file, not an event log. |

Event IDs are the usual ones for these sources; confirm against `windanal/catalog` for what the
analysis actually consumes.

## Volume and disk impact

These are rough orders of magnitude; they depend entirely on how busy the machine is.

- Log size increases are **ceilings**, not allocations. `.evtx` files grow only as events arrive:
  worst case about 256 MB (Security) + 3 x 64 MB (System, Application, Windows PowerShell) +
  3 x 64 MB (PowerShell/Operational, PowerShellCore/Operational, TaskScheduler/Operational)
  + 64 MB (DNS-Client) + 6 x 32 MB, roughly 900 MB total, plus 256 MB for Sysmon when installed.
- Process Creation + command line: hundreds to a few thousand events per hour on a desktop in use.
- Script block logging: small normally; large when something runs many scripts (profile loading,
  module imports, build tooling).
- DNS-Client Operational: typically tens of thousands of events per day on a browsing desktop.
- Firewall log with `LogBlocked` only: modest. With `-LogAllowedFirewall` it grows to the 32 MB cap
  within hours to a day and then wraps; useful only for a bounded investigation.
- `-IncludeWfp` (5156/5157): can be tens of events per second. It will wrap a 256 MB Security log
  in hours and pushes everything else out of it. Use it for short, deliberate captures and revert it
  afterwards.
- The audit setting itself costs negligible CPU on modern hardware.

## Privacy caveats

- **Command-line auditing (4688) records full command lines.** Anything typed or passed on a
  command line, such as `--password`, tokens in URLs, connection strings, `net use` credentials, is
  stored in the Security log in clear text, readable by anyone who can read that log (Administrators
  and Event Log Readers) and by backup or forensic copies.
- **Script block logging records script text**, including secrets that scripts contain or build
  (API keys, `ConvertTo-SecureString -AsPlainText` arguments, decoded payloads). It logs the
  de-obfuscated text. PowerShell Protected Event Logging can encrypt this; this script does not
  enable it.
- **DNS-Client and firewall logs** record which hosts, IPs and sites this machine contacts.
- **WFP auditing** adds process path, source/destination addresses and ports for every connection.
- windanal treats collected data as sensitive: `output/` is git-ignored. Do not commit, share or
  upload collected data without reviewing it. Only enable what you are willing to have stored, and
  revert when you are done.
- The collector's `include_message` option and any exports inherit the same sensitivity.

## Windows 11 Home notes

- There is no `gpedit.msc`, so Group Policy and Local Security Policy UIs are unavailable. All of
  the settings above are plain registry values (the same ones the policies write) and `auditpol`,
  `wevtutil` and `Set-NetFirewallProfile`, which work on Home when elevated.
- The "Policies" registry keys are honoured by PowerShell on Home. A domain or MDM policy would
  override local values; on a standalone Home machine that does not apply.
- Audit subcategory settings take effect because the script sets `SCENoApplyLegacyAuditPolicy = 1`.
- The script reads and sets audit policy by subcategory GUID, so it works on non-English Windows.
  The *current* value is read from `auditpol /backup` (numeric "Setting Value" column: 0 none,
  1 success, 2 failure, 3 both), which is language-independent. Only if that fails does it fall back
  to the English `/get /r` wording; unrecognised rows are then skipped rather than guessed.
- Firewall settings are written to the local (persistent) store only.
- Windows Security (Defender) may flag nothing here, but EDR or tamper-protection products can
  block audit or log changes; failures are reported per setting.

## Sysmon (optional, not installed by this script)

Sysmon adds high-quality process, network and DNS telemetry beyond the Windows built-ins. windanal
parses every Sysmon event ID (1-29 and 255; field names checked against the Sysmon 15 manifest)
and has Sysmon-specific rules for unsigned drivers (6), remote threads (8), offensive-tool named
pipes (17/18), WMI subscriptions (19-21), configuration changes (16) and the service stopping (4).
See `docs/detections.md`. What actually arrives depends on the config: SwiftOnSecurity's, for
example, logs no process access (10) or image loads (7).

- Download: <https://learn.microsoft.com/sysinternals/downloads/sysmon>
- Maintained configurations: [SwiftOnSecurity/sysmon-config](https://github.com/SwiftOnSecurity/sysmon-config)
  (single file, well commented) or [olafhartong/sysmon-modular](https://github.com/olafhartong/sysmon-modular)
  (modular, ATT&CK-tagged).
- Install from an elevated terminal after reading the config: `sysmon64.exe -accepteula -i config.xml`.
  Uninstall: `sysmon64.exe -u`.
- Sysmon logs to `Microsoft-Windows-Sysmon/Operational` and has its own privacy profile (command
  lines, hashes, DNS names). That log is readable only by Administrators and Event Log Readers, so
  collect elevated.
- After installing, run this script again: it raises the Sysmon log to 256 MB (and writes a new
  backup for that one change).

## Audit subcategory GUIDs

The script uses GUIDs only. They are the standard `0CCE92xx-69AE-11D9-BED3-505054503030` values and
were checked against `auditpol /list /subcategory:* /v` on Windows 11 (see the comment
above `Get-TelemetryAuditTarget` in the script). Run that command yourself to confirm on your build.
