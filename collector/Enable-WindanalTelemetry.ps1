<#
.SYNOPSIS
    Opt-in Windows logging hardening for windanal, with an exact revert.

.DESCRIPTION
    Turns on the event logs, audit policy, registry policies and firewall logging
    that the windanal analysis benefits from. Nothing is changed unless you run it
    yourself in an elevated terminal. Every change is recorded in a JSON backup
    (written BEFORE anything is changed) so -Revert can restore the exact prior state.

    Modes:
      -ShowPlan            Print the target configuration. Works unelevated. No reads, no changes.
      -WhatIf              (elevated) Read current state, print the before -> after diff, change nothing,
                           write no backup.
      (default)            (elevated) Read state, diff, write backup, apply, print summary table.
      -Revert <file>       (elevated) Restore exactly what the backup recorded. Supports -WhatIf.
                           <file> may be a path, a file name in -BackupDir, or 'latest'.

    Idempotent: when nothing needs to change, no backup is written.
    Log sizes are only ever raised, never shrunk, and audit flags are only ever added.
    Sysmon is never downloaded or installed; a recommendation is printed instead.
    See docs/telemetry.md.

.PARAMETER IncludeWfp
    Also audit Filtering Platform Connection (events 5156/5157). Very noisy.

.PARAMETER LogAllowedFirewall
    Also log allowed connections in the Windows Firewall log (blocked are always logged).

.PARAMETER BackupDir
    Where telemetry-backup-<yyyyMMdd-HHmmss>.json is written. Default: <repo>\output\telemetry.

.PARAMETER Revert
    Backup file to restore: a path, a file name in BackupDir, or 'latest' for the newest backup there.
    Each backup holds the state from just before one apply run, so 'latest' undoes the most recent run.
    To return to the state before the first run, revert the backups newest first.

.PARAMETER ShowPlan
    Print the plan and exit 0; needs no elevation.

.EXAMPLE
    .\collector\Enable-WindanalTelemetry.ps1 -ShowPlan

.EXAMPLE
    .\collector\Enable-WindanalTelemetry.ps1 -WhatIf

.EXAMPLE
    .\collector\Enable-WindanalTelemetry.ps1 -Revert .\output\telemetry\telemetry-backup-20260101-120000.json

.EXAMPLE
    .\collector\Enable-WindanalTelemetry.ps1 -Revert latest -WhatIf
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [switch]$IncludeWfp,
    [switch]$LogAllowedFirewall,
    [string]$BackupDir,
    [string]$Revert,
    [switch]$ShowPlan
)

# ---------------------------------------------------------------------------
# Constants / targets
# ---------------------------------------------------------------------------

# Audit subcategory GUIDs. Names are localized, GUIDs are not, so only GUIDs are used for set/get.
# Verification: every GUID below and its subcategory name was checked on 2026-12-13 against
# `auditpol /list /subcategory:* /v` (runs unelevated) on Windows 11 build 10.0.26300; all 15 matched.
# The GUIDs are the fixed 0CCE92xx-69AE-11D9-BED3-505054503030 set documented for the
# Advanced Security Audit Policy subcategories on Microsoft Learn.
function Get-TelemetryAuditTarget {
    param([switch]$IncludeWfp)
    $list = @(
        @{ guid = '{0CCE9215-69AE-11D9-BED3-505054503030}'; name = 'Logon';                           success = $true;  failure = $true  }
        @{ guid = '{0CCE9216-69AE-11D9-BED3-505054503030}'; name = 'Logoff';                          success = $true;  failure = $false }
        @{ guid = '{0CCE9217-69AE-11D9-BED3-505054503030}'; name = 'Account Lockout';                 success = $false; failure = $true  }
        @{ guid = '{0CCE921B-69AE-11D9-BED3-505054503030}'; name = 'Special Logon';                   success = $true;  failure = $false }
        @{ guid = '{0CCE921C-69AE-11D9-BED3-505054503030}'; name = 'Other Logon/Logoff Events';       success = $true;  failure = $true  }
        @{ guid = '{0CCE923F-69AE-11D9-BED3-505054503030}'; name = 'Credential Validation';           success = $true;  failure = $true  }
        @{ guid = '{0CCE9235-69AE-11D9-BED3-505054503030}'; name = 'User Account Management';         success = $true;  failure = $true  }
        @{ guid = '{0CCE9237-69AE-11D9-BED3-505054503030}'; name = 'Security Group Management';       success = $true;  failure = $false }
        @{ guid = '{0CCE922B-69AE-11D9-BED3-505054503030}'; name = 'Process Creation';                success = $true;  failure = $false }
        @{ guid = '{0CCE922F-69AE-11D9-BED3-505054503030}'; name = 'Audit Policy Change';             success = $true;  failure = $false }
        @{ guid = '{0CCE9232-69AE-11D9-BED3-505054503030}'; name = 'MPSSVC Rule-Level Policy Change'; success = $true;  failure = $false }
        @{ guid = '{0CCE9227-69AE-11D9-BED3-505054503030}'; name = 'Other Object Access Events';     success = $true;  failure = $false }
        @{ guid = '{0CCE9210-69AE-11D9-BED3-505054503030}'; name = 'Security State Change';           success = $true;  failure = $false }
        @{ guid = '{0CCE9211-69AE-11D9-BED3-505054503030}'; name = 'Security System Extension';       success = $true;  failure = $false }
    )
    if ($IncludeWfp) {
        $list += @{ guid = '{0CCE9226-69AE-11D9-BED3-505054503030}'; name = 'Filtering Platform Connection'; success = $true; failure = $true }
    }
    return $list
}

function Get-TelemetryTarget {
    param([switch]$IncludeWfp, [switch]$LogAllowedFirewall)

    $logs = @(
        @{ name = 'Security';                                                          enable = $false; minMaxBytes = 256MB }
        @{ name = 'System';                                                            enable = $false; minMaxBytes = 64MB }
        @{ name = 'Application';                                                       enable = $false; minMaxBytes = 64MB }
        @{ name = 'Windows PowerShell';                                                enable = $false; minMaxBytes = 64MB }
        @{ name = 'Microsoft-Windows-PowerShell/Operational';                          enable = $false; minMaxBytes = 64MB }
        @{ name = 'PowerShellCore/Operational';                                        enable = $false; minMaxBytes = 64MB }
        @{ name = 'Microsoft-Windows-TaskScheduler/Operational';                       enable = $true;  minMaxBytes = 64MB }
        @{ name = 'Microsoft-Windows-DNS-Client/Operational';                          enable = $true;  minMaxBytes = 64MB }
        @{ name = 'Microsoft-Windows-WMI-Activity/Operational';                        enable = $false; minMaxBytes = 32MB }
        @{ name = 'Microsoft-Windows-Bits-Client/Operational';                         enable = $false; minMaxBytes = 32MB }
        @{ name = 'Microsoft-Windows-TerminalServices-LocalSessionManager/Operational'; enable = $false; minMaxBytes = 32MB }
        @{ name = 'Microsoft-Windows-Windows Firewall With Advanced Security/Firewall'; enable = $false; minMaxBytes = 32MB }
        @{ name = 'Microsoft-Windows-Windows Defender/Operational';                    enable = $false; minMaxBytes = 32MB }
        @{ name = 'Microsoft-Windows-WinRM/Operational';                               enable = $false; minMaxBytes = 32MB }
        # Sysmon's installer creates this channel at 64 MB. With a community config it fills that in days,
        # so raise it when Sysmon is present. If Sysmon is not installed the target is skipped.
        @{ name = 'Microsoft-Windows-Sysmon/Operational';                              enable = $false; minMaxBytes = 256MB }
    )

    # PowerShell 7 policy key verified on Microsoft Learn, about_Logging_Windows (PowerShell 7.6):
    #   HKLM:\Software\Policies\Microsoft\PowerShellCore\ScriptBlockLogging, EnableScriptBlockLogging.
    # Windows PowerShell 5.1 key verified in about_Logging (5.1) and Policy CSP - WindowsPowerShell:
    #   Software\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging, EnableScriptBlockLogging.
    # ProcessCreationIncludeCmdLine_Enabled verified in the Microsoft Learn Custom Script Extension
    # debugging article. SCENoApplyLegacyAuditPolicy is the "Force audit policy subcategory settings"
    # security option (HKLM\SYSTEM\CurrentControlSet\Control\Lsa).
    $reg = @(
        @{ path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit'; name = 'ProcessCreationIncludeCmdLine_Enabled'; value = 1; kind = 'DWord' }
        @{ path = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa';                            name = 'SCENoApplyLegacyAuditPolicy';           value = 1; kind = 'DWord' }
        @{ path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging'; name = 'EnableScriptBlockLogging';          value = 1; kind = 'DWord' }
        @{ path = 'HKLM:\SOFTWARE\Policies\Microsoft\PowerShellCore\ScriptBlockLogging';   name = 'EnableScriptBlockLogging';          value = 1; kind = 'DWord' }
    )

    $fwAllowed = $null
    if ($LogAllowedFirewall) { $fwAllowed = 'True' }

    return @{
        eventLogs = $logs
        audit     = @(Get-TelemetryAuditTarget -IncludeWfp:$IncludeWfp)
        registry  = $reg
        firewall  = @{ logBlocked = 'True'; logMaxSizeKilobytes = 32767; logAllowed = $fwAllowed }
        options   = @{ includeWfp = [bool]$IncludeWfp; logAllowedFirewall = [bool]$LogAllowedFirewall }
    }
}

# ---------------------------------------------------------------------------
# Thin wrappers around external commands (mock these in Pester)
# ---------------------------------------------------------------------------

function Write-TelemetryLine {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingWriteHost', '')]
    param([string]$Text = '')
    Write-Host $Text
}

function Test-WindanalAdmin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($id)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Invoke-TelemetryAuditpol {
    param([string[]]$Arguments)
    $out = & auditpol.exe @Arguments 2>&1 | ForEach-Object { "$_" }
    return @{ ExitCode = $LASTEXITCODE; Output = @($out) }
}

function Invoke-TelemetryWevtutil {
    param([string[]]$Arguments)
    $out = & wevtutil.exe @Arguments 2>&1 | ForEach-Object { "$_" }
    return @{ ExitCode = $LASTEXITCODE; Output = @($out) }
}

function Get-TelemetryRegistryState {
    param([string]$Path, [string]$Name)
    $keyExists = Test-Path -LiteralPath $Path
    $missing = @()
    if (-not $keyExists) {
        $p = $Path
        while ($p -and -not (Test-Path -LiteralPath $p)) {
            $missing = @($p) + $missing
            $p = Split-Path -Path $p -Parent
        }
    }
    $valueExists = $false
    $value = $null
    $kind = $null
    if ($keyExists) {
        $key = Get-Item -LiteralPath $Path
        if (@($key.GetValueNames()) -contains $Name) {
            $valueExists = $true
            $value = $key.GetValue($Name, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
            $kind = $key.GetValueKind($Name).ToString()
        }
    }
    return [ordered]@{
        path = $Path; name = $Name; keyExisted = $keyExists; missingKeys = @($missing)
        valueExisted = $valueExists; value = $value; kind = $kind
    }
}

function Invoke-TelemetryRegistryWrite {
    param([string]$Path, [string]$Name, $Value, [string]$Kind)
    if (-not (Test-Path -LiteralPath $Path)) { New-Item -Path $Path -Force | Out-Null }
    New-ItemProperty -LiteralPath $Path -Name $Name -Value $Value -PropertyType $Kind -Force | Out-Null
}

function Invoke-TelemetryRegistryRemove {
    # Removes the value, then removes (deepest first) only those keys we created, and only if empty.
    param([string]$Path, [string]$Name, [string[]]$CreatedKeys)
    if ((Test-Path -LiteralPath $Path) -and (@((Get-Item -LiteralPath $Path).GetValueNames()) -contains $Name)) {
        Remove-ItemProperty -LiteralPath $Path -Name $Name -ErrorAction Stop
    }
    $keys = @($CreatedKeys)
    [array]::Reverse($keys)
    foreach ($k in $keys) {
        if ($k -and (Test-Path -LiteralPath $k)) {
            $item = Get-Item -LiteralPath $k
            if ($item.SubKeyCount -eq 0 -and $item.ValueCount -eq 0) {
                Remove-Item -LiteralPath $k -ErrorAction Stop
            }
        }
    }
}

function Get-TelemetryFirewallProfile {
    # PersistentStore = the locally configured values, so 'NotConfigured' is visible and restorable.
    $profiles = @(Get-NetFirewallProfile -PolicyStore PersistentStore -ErrorAction Stop)
    foreach ($p in $profiles) {
        @{
            profile             = [string]$p.Name
            logBlocked          = [string]$p.LogBlocked
            logAllowed          = [string]$p.LogAllowed
            logMaxSizeKilobytes = [int64]$p.LogMaxSizeKilobytes
        }
    }
}

function Invoke-TelemetryFirewallWrite {
    param([string]$ProfileName, [string]$Property, $Value)
    $splat = @{ Name = $ProfileName; PolicyStore = 'PersistentStore'; ErrorAction = 'Stop' }
    if ($Property -eq 'LogMaxSizeKilobytes') { $splat[$Property] = [uint64]$Value } else { $splat[$Property] = [string]$Value }
    Set-NetFirewallProfile @splat
}

$script:TelemetryTrustedOwners = @('S-1-5-32-544', 'S-1-5-18')   # BUILTIN\Administrators, LocalSystem

function Test-TelemetryLinkPath {
    # True when $Path is a junction or symbolic link. Cloud-file placeholders (OneDrive) are reparse points
    # too but have no LinkType, so they are not treated as links.
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) { return $false }
    $item = Get-Item -LiteralPath $Path -Force
    return ($item.LinkType -in @('Junction', 'SymbolicLink'))
}

function Protect-TelemetryBackupFile {
    # The backup is later trusted by an elevated -Revert, so ordinary (unelevated) programs must not be able
    # to change it: owner Administrators, no inherited ACEs, full control for Administrators and SYSTEM,
    # read-only for the account that ran the script.
    param([string]$Path)
    $admins = New-Object Security.Principal.SecurityIdentifier('S-1-5-32-544')
    $sec = New-Object Security.AccessControl.FileSecurity
    $sec.SetOwner($admins)
    $sec.SetAccessRuleProtection($true, $false)
    foreach ($sid in $script:TelemetryTrustedOwners) {
        $sec.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule(
                    (New-Object Security.Principal.SecurityIdentifier($sid)), 'FullControl', 'Allow')))
    }
    $me = [Security.Principal.WindowsIdentity]::GetCurrent().User
    $sec.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($me, 'ReadAndExecute', 'Allow')))
    Set-Acl -LiteralPath $Path -AclObject $sec
}

function Write-TelemetryBackupFile {
    param([string]$Directory, [string]$FileName, [string]$Json)
    if (-not (Test-Path -LiteralPath $Directory)) { New-Item -ItemType Directory -Path $Directory -Force | Out-Null }
    foreach ($d in @($Directory, (Split-Path -Parent $Directory))) {
        if ($d -and (Test-TelemetryLinkPath -Path $d)) {
            throw "Refusing to write the backup: '$d' is a junction or symbolic link. Pass -BackupDir with a real folder."
        }
    }
    $full = Join-Path $Directory $FileName
    # CreateNew: never follow or overwrite something already at this name (e.g. a planted link).
    $bytes = (New-Object Text.UTF8Encoding($false)).GetBytes($Json)
    $fs = New-Object IO.FileStream($full, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
    try { $fs.Write($bytes, 0, $bytes.Length) } finally { $fs.Dispose() }
    try { Protect-TelemetryBackupFile -Path $full }
    catch { Write-Warning "Could not restrict the backup's permissions ($($_.Exception.Message)); -Revert will warn about it." }
    return $full
}

function Get-TelemetryBackupTrust {
    # Owner must be Administrators or SYSTEM: an unelevated program cannot create a file with that owner, so a
    # planted backup is refused. 'writableBy' lists other accounts that may modify the file (older backups
    # inherit the folder's permissions).
    param([string]$Path)
    $acl = Get-Acl -LiteralPath $Path
    $owner = $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
    $writeRights = [Security.AccessControl.FileSystemRights]'WriteData, AppendData, WriteExtendedAttributes, WriteAttributes, Delete, ChangePermissions, TakeOwnership'
    $trustedWriters = $script:TelemetryTrustedOwners + @('S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')  # + TrustedInstaller
    $writers = @(foreach ($ace in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
            if ($ace.AccessControlType -ne 'Allow') { continue }
            if (($ace.FileSystemRights -band $writeRights) -eq 0) { continue }
            if ($trustedWriters -contains $ace.IdentityReference.Value) { continue }
            try { $ace.IdentityReference.Translate([Security.Principal.NTAccount]).Value } catch { $ace.IdentityReference.Value }
        })
    return @{ owner = $owner; trusted = ($script:TelemetryTrustedOwners -contains $owner); writableBy = @($writers | Select-Object -Unique) }
}

function Test-TelemetryInteger {
    param($Value, [int64]$Min, [int64]$Max)
    if ($null -eq $Value -or $Value -is [bool] -or $Value -is [double] -or $Value -is [single]) { return $false }
    $n = [int64]0
    if (-not [int64]::TryParse([string]$Value, [Globalization.NumberStyles]::Integer, [Globalization.CultureInfo]::InvariantCulture, [ref]$n)) { return $false }
    return ($n -ge $Min -and $n -le $Max)
}

function Test-TelemetryBackupContent {
    # An elevated -Revert writes whatever the backup says, so the backup may only name settings this script
    # manages, with values of the right type and range. Returns the problems found (none = valid).
    param($Backup)
    $problems = New-Object System.Collections.Generic.List[string]
    $t = Get-TelemetryTarget -IncludeWfp -LogAllowedFirewall
    $logNames = @($t.eventLogs | ForEach-Object { $_.name })
    $guids = @($t.audit | ForEach-Object { $_.guid.ToUpperInvariant() })
    $isBoolOrNull = { param($v) ($null -eq $v) -or ($v -is [bool]) }

    foreach ($l in @($Backup.eventLogs)) {
        if ($logNames -notcontains [string]$l.name) { $problems.Add("event log '$($l.name)' is not managed by this script"); continue }
        if (-not (& $isBoolOrNull $l.exists) -or -not (& $isBoolOrNull $l.enabled)) { $problems.Add("event log '$($l.name)': exists/enabled must be true or false") }
        if ($l.exists -and -not (Test-TelemetryInteger -Value $l.maxSizeBytes -Min 65536 -Max 68719476736)) {
            $problems.Add("event log '$($l.name)': max size '$($l.maxSizeBytes)' is not between 64 KB and 64 GB")
        }
    }
    foreach ($a in @($Backup.audit)) {
        if ($guids -notcontains ([string]$a.guid).ToUpperInvariant()) { $problems.Add("audit subcategory '$($a.guid)' is not managed by this script"); continue }
        if (-not (& $isBoolOrNull $a.found) -or -not (& $isBoolOrNull $a.success) -or -not (& $isBoolOrNull $a.failure)) {
            $problems.Add("audit subcategory '$($a.guid)': found/success/failure must be true, false or null")
        }
    }
    foreach ($r in @($Backup.registry)) {
        $target = @($t.registry | Where-Object { $_.path -eq [string]$r.path -and $_.name -eq [string]$r.name }) | Select-Object -First 1
        if (-not $target) { $problems.Add("registry value '$($r.path)\$($r.name)' is not managed by this script"); continue }
        $id = "$($target.path)\$($target.name)"
        if (-not (& $isBoolOrNull $r.valueExisted) -or -not (& $isBoolOrNull $r.keyExisted)) { $problems.Add("registry value '$id': keyExisted/valueExisted must be true or false") }
        if ($r.valueExisted) {
            $ok = switch ([string]$r.kind) {
                'DWord' { Test-TelemetryInteger -Value $r.value -Min ([int32]::MinValue) -Max ([int32]::MaxValue) }
                'QWord' { Test-TelemetryInteger -Value $r.value -Min ([int64]::MinValue) -Max ([int64]::MaxValue) }
                { $_ -in 'String', 'ExpandString' } { ($r.value -is [string]) -and $r.value.Length -le 4096 }
                default { $false }
            }
            if (-not $ok) { $problems.Add("registry value '$id': kind '$($r.kind)' with value '$($r.value)' is not allowed") }
        }
        foreach ($k in @($r.missingKeys)) {
            if ($null -eq $k) { continue }
            $kp = ([string]$k).TrimEnd('\')
            $isAncestor = ($kp -eq $target.path) -or $target.path.StartsWith($kp + '\', [StringComparison]::OrdinalIgnoreCase)
            if (-not $isAncestor -or @($kp.Split('\')).Count -lt 4) { $problems.Add("registry value '$id': key '$k' to remove is not part of its path") }
        }
    }
    foreach ($f in @($Backup.firewall)) {
        if (@('Domain', 'Private', 'Public') -notcontains [string]$f.profile) { $problems.Add("firewall profile '$($f.profile)' is unknown"); continue }
        foreach ($p in 'logBlocked', 'logAllowed') {
            if ($null -ne $f.$p -and @('True', 'False', 'NotConfigured') -notcontains [string]$f.$p) { $problems.Add("firewall $($f.profile) ${p}: '$($f.$p)' is not True, False or NotConfigured") }
        }
        if ($null -ne $f.logMaxSizeKilobytes -and -not (Test-TelemetryInteger -Value $f.logMaxSizeKilobytes -Min 1 -Max 32767)) {
            $problems.Add("firewall $($f.profile) logMaxSizeKilobytes '$($f.logMaxSizeKilobytes)' is not between 1 and 32767")
        }
    }
    return $problems.ToArray()
}

function Read-TelemetryBackupFile {
    param([string]$Path)
    return (Get-Content -LiteralPath $Path -Raw -Encoding UTF8 | ConvertFrom-Json)
}

function Get-TelemetryBackupList {
    # Backups in $Directory, newest first. The yyyyMMdd-HHmmss name sorts chronologically.
    param([string]$Directory)
    if (-not $Directory -or -not (Test-Path -LiteralPath $Directory -PathType Container)) { return @() }
    return @(Get-ChildItem -LiteralPath $Directory -Filter 'telemetry-backup-*.json' -File |
            Sort-Object -Property Name -Descending)
}

function Resolve-TelemetryBackupFile {
    # 'latest' -> newest backup in $Directory. A path that exists -> that path. A bare file name -> look in
    # $Directory. Returns $null when nothing matches.
    param([string]$Path, [string]$Directory)
    if ($Path -eq 'latest') {
        $list = @(Get-TelemetryBackupList -Directory $Directory)
        if ($list.Count -eq 0) { return $null }
        return $list[0].FullName
    }
    if (Test-Path -LiteralPath $Path -PathType Leaf) { return (Resolve-Path -LiteralPath $Path).ProviderPath }
    if ($Directory -and -not (Split-Path -Parent $Path)) {
        $candidate = Join-Path $Directory $Path
        if (Test-Path -LiteralPath $candidate -PathType Leaf) { return $candidate }
    }
    return $null
}

# ---------------------------------------------------------------------------
# Pure parsing / formatting
# ---------------------------------------------------------------------------

function ConvertFrom-AuditInclusion {
    # English auditpol wording. Anything else is reported as unknown rather than guessed.
    param([string]$Text)
    switch -Regex (("$Text").Trim()) {
        '^(?i)No Auditing$'          { return @{ known = $true; success = $false; failure = $false } }
        '^(?i)Success and Failure$'  { return @{ known = $true; success = $true;  failure = $true } }
        '^(?i)Success$'              { return @{ known = $true; success = $true;  failure = $false } }
        '^(?i)Failure$'              { return @{ known = $true; success = $false; failure = $true } }
        default                      { return @{ known = $false; success = $null; failure = $null } }
    }
}

function ConvertFrom-AuditpolCsv {
    # `auditpol /get /category:* /r` columns: Machine, Target, Subcategory, GUID, Inclusion, Exclusion.
    # Column positions are used (headers are localized); rows without a GUID (header, blanks) are dropped.
    param([string[]]$Lines)
    $rows = @($Lines | Where-Object { $_ -and $_.Trim() } |
            ConvertFrom-Csv -Header 'Machine', 'Target', 'Subcategory', 'Guid', 'Inclusion', 'Exclusion')
    foreach ($r in $rows) {
        if ($r.Guid -match '^\{[0-9A-Fa-f]{8}(-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}\}$') {
            $inc = ConvertFrom-AuditInclusion -Text $r.Inclusion
            @{ guid = $r.Guid.ToUpperInvariant(); subcategory = $r.Subcategory; known = $inc.known; success = $inc.success; failure = $inc.failure }
        }
    }
}

function ConvertFrom-AuditpolBackupCsv {
    # `auditpol /backup /file:x` CSV columns: Machine, Target, Subcategory, GUID, Inclusion, Exclusion,
    # Setting Value. "Setting Value" is numeric (0 none, 1 success, 2 failure, 3 both) and therefore
    # locale-independent, unlike the Inclusion text. Rows without a GUID (header, global options) are dropped.
    param([string[]]$Lines)
    $rows = @($Lines | Where-Object { $_ -and $_.Trim() } |
            ConvertFrom-Csv -Header 'Machine', 'Target', 'Subcategory', 'Guid', 'Inclusion', 'Exclusion', 'Value')
    foreach ($r in $rows) {
        if ($r.Guid -match '^\{[0-9A-Fa-f]{8}(-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}\}$' -and "$($r.Value)" -match '^\s*[0-3]\s*$') {
            $v = [int]("$($r.Value)".Trim())
            @{ guid = $r.Guid.ToUpperInvariant(); subcategory = $r.Subcategory; known = $true
               success = [bool]($v -band 1); failure = [bool]($v -band 2) }
        }
    }
}

function Get-TelemetryAuditRowSet {
    # Prefer the locale-independent `auditpol /backup` CSV; fall back to English `/get /r` text parsing.
    $tmp = Join-Path ([IO.Path]::GetTempPath()) ('windanal-auditpol-{0}.csv' -f [guid]::NewGuid().ToString('N'))
    try {
        $b = Invoke-TelemetryAuditpol -Arguments @('/backup', "/file:$tmp")
        if ($b.ExitCode -eq 0 -and (Test-Path -LiteralPath $tmp)) {
            $rows = @(ConvertFrom-AuditpolBackupCsv -Lines @(Get-Content -LiteralPath $tmp))
            if ($rows.Count -gt 0) { return $rows }
        }
    }
    finally {
        # Our own temp file: always delete it, even under -WhatIf, which would otherwise leave it behind.
        Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue -WhatIf:$false -Confirm:$false
    }
    $ap = Invoke-TelemetryAuditpol -Arguments @('/get', '/category:*', '/r')
    if ($ap.ExitCode -ne 0) { throw ('auditpol /get failed (exit {0}): {1}' -f $ap.ExitCode, ($ap.Output -join ' ')) }
    return @(ConvertFrom-AuditpolCsv -Lines $ap.Output)
}

function ConvertFrom-WevtutilXml {
    # `wevtutil gl <log> /f:xml` -> @{ name; enabled; maxSizeBytes }, or $null when unparsable.
    param([string[]]$Lines)
    try {
        $x = [xml](($Lines -join "`n"))
        $ch = $x.channel
        if (-not $ch) { return $null }
        return @{
            name         = [string]$ch.name
            enabled      = ([string]$ch.enabled -eq 'true')
            maxSizeBytes = [int64]$ch.logging.maxSize
        }
    }
    catch { return $null }
}

function Format-AuditFlag {
    param($Success, $Failure)
    if ($null -eq $Success -or $null -eq $Failure) { return '(unknown)' }
    if ($Success -and $Failure) { return 'S+F' }
    if ($Success) { return 'S' }
    if ($Failure) { return 'F' }
    return 'None'
}

function Format-RegistryState {
    param($State)
    if ($State.valueExisted) { return ('{0}:{1}' -f $State.kind, $State.value) }
    if ($State.keyExisted) { return '(value absent)' }
    return '(key absent)'
}

function Format-MegabyteText {
    param([int64]$Bytes)
    return ('{0} MB' -f [math]::Round($Bytes / 1MB, 2))
}

function New-TelemetryItem {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '')]
    param(
        [string]$Kind, [string]$Id, [string]$Setting, [string]$Property,
        [string]$Before, [string]$After, $BeforeRaw, $AfterRaw, [string]$Skip
    )
    return [pscustomobject]@{
        Kind = $Kind; Id = $Id; Setting = $Setting; Property = $Property
        Before = $Before; After = $After; BeforeRaw = $BeforeRaw; AfterRaw = $AfterRaw
        Skip = $Skip; Result = ''
    }
}

# ---------------------------------------------------------------------------
# State reading
# ---------------------------------------------------------------------------

function Get-TelemetryState {
    # Reads the current state of every setting named in $Targets. The returned shape is also the
    # body of the backup document.
    param($Targets)

    $logs = @()
    foreach ($t in @($Targets.eventLogs)) {
        $r = Invoke-TelemetryWevtutil -Arguments @('gl', $t.name, '/f:xml')
        $parsed = $null
        if ($r.ExitCode -eq 0) { $parsed = ConvertFrom-WevtutilXml -Lines $r.Output }
        if ($parsed) {
            $logs += , [ordered]@{ name = $t.name; exists = $true; enabled = $parsed.enabled; maxSizeBytes = $parsed.maxSizeBytes }
        }
        else {
            $logs += , [ordered]@{ name = $t.name; exists = $false; enabled = $null; maxSizeBytes = $null }
        }
    }

    $audit = @()
    $rows = @()
    if (@($Targets.audit).Count -gt 0) {
        $rows = @(Get-TelemetryAuditRowSet)
    }
    foreach ($t in @($Targets.audit)) {
        $row = $rows | Where-Object { $_.guid -eq $t.guid.ToUpperInvariant() } | Select-Object -First 1
        if ($row -and $row.known) {
            $audit += , [ordered]@{ guid = $t.guid; name = $t.name; found = $true; success = $row.success; failure = $row.failure }
        }
        else {
            $audit += , [ordered]@{ guid = $t.guid; name = $t.name; found = [bool]$row; success = $null; failure = $null }
        }
    }

    $registry = @()
    foreach ($t in @($Targets.registry)) {
        $s = Get-TelemetryRegistryState -Path $t.path -Name $t.name
        $registry += , [ordered]@{
            path = $s.path; name = $s.name; keyExisted = $s.keyExisted; missingKeys = @($s.missingKeys)
            valueExisted = $s.valueExisted; value = $s.value; kind = $s.kind
        }
    }

    $firewall = @()
    $trackAllowed = ($null -ne $Targets.firewall.logAllowed)
    foreach ($p in @(Get-TelemetryFirewallProfile)) {
        $allowed = $null
        if ($trackAllowed) { $allowed = $p.logAllowed }
        $firewall += , [ordered]@{
            profile = $p.profile; logBlocked = $p.logBlocked
            logMaxSizeKilobytes = $p.logMaxSizeKilobytes; logAllowed = $allowed
        }
    }

    return [ordered]@{ eventLogs = $logs; audit = $audit; registry = $registry; firewall = $firewall }
}

# ---------------------------------------------------------------------------
# Diff (apply) and revert plan
# ---------------------------------------------------------------------------

function Get-TelemetryDiff {
    param($Targets, $State)
    $items = New-Object System.Collections.Generic.List[object]

    foreach ($t in @($Targets.eventLogs)) {
        $cur = @($State.eventLogs) | Where-Object { $_.name -eq $t.name } | Select-Object -First 1
        if (-not $cur -or -not $cur.exists) {
            $items.Add((New-TelemetryItem -Kind EventLog -Id $t.name -Setting "EventLog $($t.name)" -Property Exists -Skip 'log not present'))
            continue
        }
        if ($t.enable -and -not $cur.enabled) {
            $items.Add((New-TelemetryItem -Kind EventLog -Id $t.name -Setting "EventLog $($t.name) enabled" -Property Enabled `
                        -Before 'disabled' -After 'enabled' -BeforeRaw $false -AfterRaw $true))
        }
        # Only-raise rule: never shrink.
        if ([int64]$cur.maxSizeBytes -lt [int64]$t.minMaxBytes) {
            $items.Add((New-TelemetryItem -Kind EventLog -Id $t.name -Setting "EventLog $($t.name) max size" -Property MaxSize `
                        -Before (Format-MegabyteText $cur.maxSizeBytes) -After (Format-MegabyteText $t.minMaxBytes) `
                        -BeforeRaw ([int64]$cur.maxSizeBytes) -AfterRaw ([int64]$t.minMaxBytes)))
        }
    }

    foreach ($t in @($Targets.audit)) {
        $cur = @($State.audit) | Where-Object { $_.guid -eq $t.guid } | Select-Object -First 1
        $setting = "Audit $($t.name)"
        if (-not $cur -or -not $cur.found) {
            $items.Add((New-TelemetryItem -Kind Audit -Id $t.guid -Setting $setting -Property Flags -Skip 'subcategory not found'))
            continue
        }
        if ($null -eq $cur.success -or $null -eq $cur.failure) {
            $items.Add((New-TelemetryItem -Kind Audit -Id $t.guid -Setting $setting -Property Flags -Skip 'unrecognised auditpol output (non-English?)'))
            continue
        }
        # Only add flags; never turn an existing one off.
        $newS = [bool]($cur.success -or $t.success)
        $newF = [bool]($cur.failure -or $t.failure)
        if ($newS -ne [bool]$cur.success -or $newF -ne [bool]$cur.failure) {
            $items.Add((New-TelemetryItem -Kind Audit -Id $t.guid -Setting $setting -Property Flags `
                        -Before (Format-AuditFlag $cur.success $cur.failure) -After (Format-AuditFlag $newS $newF) `
                        -BeforeRaw @{ success = [bool]$cur.success; failure = [bool]$cur.failure } `
                        -AfterRaw @{ success = $newS; failure = $newF }))
        }
    }

    foreach ($t in @($Targets.registry)) {
        $cur = @($State.registry) | Where-Object { $_.path -eq $t.path -and $_.name -eq $t.name } | Select-Object -First 1
        $same = $cur -and $cur.valueExisted -and ($cur.kind -eq $t.kind) -and ("$($cur.value)" -eq "$($t.value)")
        if (-not $same) {
            $after = @{ path = $t.path; name = $t.name; valueExisted = $true; value = $t.value; kind = $t.kind; missingKeys = @() }
            $items.Add((New-TelemetryItem -Kind Registry -Id "$($t.path)\$($t.name)" -Setting "Registry $($t.path)\$($t.name)" -Property Value `
                        -Before (Format-RegistryState $cur) -After ('{0}:{1}' -f $t.kind, $t.value) -BeforeRaw $cur -AfterRaw $after))
        }
    }

    foreach ($p in @($State.firewall)) {
        $fw = $Targets.firewall
        $name = $p.profile
        if ($p.logBlocked -ne $fw.logBlocked) {
            $items.Add((New-TelemetryItem -Kind Firewall -Id $name -Setting "Firewall $name LogBlocked" -Property LogBlocked `
                        -Before $p.logBlocked -After $fw.logBlocked -BeforeRaw $p.logBlocked -AfterRaw $fw.logBlocked))
        }
        if ([int64]$p.logMaxSizeKilobytes -lt [int64]$fw.logMaxSizeKilobytes) {
            $items.Add((New-TelemetryItem -Kind Firewall -Id $name -Setting "Firewall $name LogMaxSizeKilobytes" -Property LogMaxSizeKilobytes `
                        -Before "$($p.logMaxSizeKilobytes) KB" -After "$($fw.logMaxSizeKilobytes) KB" `
                        -BeforeRaw $p.logMaxSizeKilobytes -AfterRaw $fw.logMaxSizeKilobytes))
        }
        if ($null -ne $fw.logAllowed -and $p.logAllowed -ne $fw.logAllowed) {
            $items.Add((New-TelemetryItem -Kind Firewall -Id $name -Setting "Firewall $name LogAllowed" -Property LogAllowed `
                        -Before $p.logAllowed -After $fw.logAllowed -BeforeRaw $p.logAllowed -AfterRaw $fw.logAllowed))
        }
    }

    return $items.ToArray()
}

function Get-TelemetryTargetsFromBackup {
    # Just enough of a targets object to let Get-TelemetryState re-read what the backup covers.
    param($Backup)
    $allowed = $null
    foreach ($f in @($Backup.firewall)) { if ($null -ne $f.logAllowed) { $allowed = 'True' } }
    return @{
        eventLogs = @(@($Backup.eventLogs) | ForEach-Object { @{ name = $_.name } })
        audit     = @(@($Backup.audit) | ForEach-Object { @{ guid = $_.guid; name = $_.name } })
        registry  = @(@($Backup.registry) | ForEach-Object { @{ path = $_.path; name = $_.name } })
        firewall  = @{ logAllowed = $allowed }
    }
}

function Get-TelemetryRevertPlan {
    # Items that move the CURRENT state back to what the backup recorded.
    param($Backup, $State)
    $items = New-Object System.Collections.Generic.List[object]

    foreach ($b in @($Backup.eventLogs)) {
        if (-not $b.exists) { continue }
        $cur = @($State.eventLogs) | Where-Object { $_.name -eq $b.name } | Select-Object -First 1
        if (-not $cur -or -not $cur.exists) {
            $items.Add((New-TelemetryItem -Kind EventLog -Id $b.name -Setting "EventLog $($b.name)" -Property Exists -Skip 'log not present'))
            continue
        }
        if ([bool]$cur.enabled -ne [bool]$b.enabled) {
            $items.Add((New-TelemetryItem -Kind EventLog -Id $b.name -Setting "EventLog $($b.name) enabled" -Property Enabled `
                        -Before $(if ($cur.enabled) { 'enabled' } else { 'disabled' }) -After $(if ($b.enabled) { 'enabled' } else { 'disabled' }) `
                        -BeforeRaw ([bool]$cur.enabled) -AfterRaw ([bool]$b.enabled)))
        }
        if ([int64]$cur.maxSizeBytes -ne [int64]$b.maxSizeBytes) {
            $items.Add((New-TelemetryItem -Kind EventLog -Id $b.name -Setting "EventLog $($b.name) max size" -Property MaxSize `
                        -Before (Format-MegabyteText $cur.maxSizeBytes) -After (Format-MegabyteText $b.maxSizeBytes) `
                        -BeforeRaw ([int64]$cur.maxSizeBytes) -AfterRaw ([int64]$b.maxSizeBytes)))
        }
    }

    foreach ($b in @($Backup.audit)) {
        if (-not $b.found -or $null -eq $b.success -or $null -eq $b.failure) { continue }
        $cur = @($State.audit) | Where-Object { $_.guid -eq $b.guid } | Select-Object -First 1
        if (-not $cur -or -not $cur.found -or $null -eq $cur.success -or $null -eq $cur.failure) {
            $items.Add((New-TelemetryItem -Kind Audit -Id $b.guid -Setting "Audit $($b.name)" -Property Flags -Skip 'subcategory not readable'))
            continue
        }
        if ([bool]$cur.success -ne [bool]$b.success -or [bool]$cur.failure -ne [bool]$b.failure) {
            $items.Add((New-TelemetryItem -Kind Audit -Id $b.guid -Setting "Audit $($b.name)" -Property Flags `
                        -Before (Format-AuditFlag $cur.success $cur.failure) -After (Format-AuditFlag $b.success $b.failure) `
                        -BeforeRaw @{ success = [bool]$cur.success; failure = [bool]$cur.failure } `
                        -AfterRaw @{ success = [bool]$b.success; failure = [bool]$b.failure }))
        }
    }

    foreach ($b in @($Backup.registry)) {
        $cur = @($State.registry) | Where-Object { $_.path -eq $b.path -and $_.name -eq $b.name } | Select-Object -First 1
        $same = $cur -and ([bool]$cur.valueExisted -eq [bool]$b.valueExisted) -and
        (-not $b.valueExisted -or (($cur.kind -eq $b.kind) -and ("$($cur.value)" -eq "$($b.value)")))
        if (-not $same) {
            $after = @{ path = $b.path; name = $b.name; valueExisted = [bool]$b.valueExisted; value = $b.value; kind = $b.kind; missingKeys = @($b.missingKeys) }
            $items.Add((New-TelemetryItem -Kind Registry -Id "$($b.path)\$($b.name)" -Setting "Registry $($b.path)\$($b.name)" -Property Value `
                        -Before (Format-RegistryState $cur) -After (Format-RegistryState $b) -BeforeRaw $cur -AfterRaw $after))
        }
    }

    foreach ($b in @($Backup.firewall)) {
        $cur = @($State.firewall) | Where-Object { $_.profile -eq $b.profile } | Select-Object -First 1
        if (-not $cur) {
            $items.Add((New-TelemetryItem -Kind Firewall -Id $b.profile -Setting "Firewall $($b.profile)" -Property Exists -Skip 'profile not present'))
            continue
        }
        foreach ($prop in 'LogBlocked', 'LogMaxSizeKilobytes', 'LogAllowed') {
            $key = $prop.Substring(0, 1).ToLowerInvariant() + $prop.Substring(1)
            if ($null -eq $b.$key) { continue }
            if ("$($cur.$key)" -ne "$($b.$key)") {
                $items.Add((New-TelemetryItem -Kind Firewall -Id $b.profile -Setting "Firewall $($b.profile) $prop" -Property $prop `
                            -Before "$($cur.$key)" -After "$($b.$key)" -BeforeRaw $cur.$key -AfterRaw $b.$key))
            }
        }
    }

    return $items.ToArray()
}

# ---------------------------------------------------------------------------
# Backup document
# ---------------------------------------------------------------------------

function New-TelemetryBackupDocument {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '')]
    param($State, $Options, [string]$HostLabel, [datetime]$CreatedUtc)
    return [ordered]@{
        schemaVersion      = 1
        tool               = 'windanal-telemetry'
        createdUtc         = $CreatedUtc.ToUniversalTime().ToString('o')
        computer           = $HostLabel
        options            = [ordered]@{ includeWfp = [bool]$Options.includeWfp; logAllowedFirewall = [bool]$Options.logAllowedFirewall }
        eventLogs          = @($State.eventLogs)
        audit              = @($State.audit)
        registry           = @($State.registry)
        firewall           = @($State.firewall)
    }
}

function Get-TelemetryBackupFileName {
    param([datetime]$Date = (Get-Date))
    return ('telemetry-backup-{0}.json' -f $Date.ToString('yyyyMMdd-HHmmss'))
}

# ---------------------------------------------------------------------------
# Applying changes
# ---------------------------------------------------------------------------

function Assert-TelemetryExit {
    param($Result, [string]$What)
    if ($Result.ExitCode -ne 0) {
        throw ('{0} failed (exit {1}): {2}' -f $What, $Result.ExitCode, (($Result.Output | Where-Object { $_ }) -join ' ').Trim())
    }
}

function Invoke-TelemetryChange {
    # Performs one item for real. Throws on failure.
    param($Item)
    switch ($Item.Kind) {
        'EventLog' {
            if ($Item.Property -eq 'Enabled') {
                $r = Invoke-TelemetryWevtutil -Arguments @('sl', $Item.Id, ('/e:' + ([string]([bool]$Item.AfterRaw)).ToLowerInvariant()))
            }
            else {
                $r = Invoke-TelemetryWevtutil -Arguments @('sl', $Item.Id, ('/ms:' + [int64]$Item.AfterRaw))
            }
            Assert-TelemetryExit -Result $r -What "wevtutil sl $($Item.Id)"
        }
        'Audit' {
            $s = if ($Item.AfterRaw.success) { 'enable' } else { 'disable' }
            $f = if ($Item.AfterRaw.failure) { 'enable' } else { 'disable' }
            $r = Invoke-TelemetryAuditpol -Arguments @('/set', ('/subcategory:' + $Item.Id), "/success:$s", "/failure:$f")
            Assert-TelemetryExit -Result $r -What "auditpol /set $($Item.Id)"
        }
        'Registry' {
            $a = $Item.AfterRaw
            if ($a.valueExisted) {
                Invoke-TelemetryRegistryWrite -Path $a.path -Name $a.name -Value $a.value -Kind $a.kind
            }
            else {
                Invoke-TelemetryRegistryRemove -Path $a.path -Name $a.name -CreatedKeys @($a.missingKeys)
            }
        }
        'Firewall' {
            Invoke-TelemetryFirewallWrite -ProfileName $Item.Id -Property $Item.Property -Value $Item.AfterRaw
        }
        default { throw "Unknown item kind '$($Item.Kind)'" }
    }
}

function Invoke-TelemetryChangeSet {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSShouldProcess', '')]
    # Runs every actionable item through ShouldProcess; failures warn and continue.
    param($Items, $Cmdlet, [switch]$DryRun)
    foreach ($item in @($Items)) {
        if ($item.Skip) { $item.Result = "Skipped ($($item.Skip))"; continue }
        $action = '{0}: {1} -> {2}' -f $item.Setting, $item.Before, $item.After
        if ($Cmdlet.ShouldProcess($item.Setting, $action)) {
            try {
                Invoke-TelemetryChange -Item $item
                $item.Result = 'Applied'
            }
            catch {
                $item.Result = 'FAILED'
                Write-Warning ("{0}: {1}" -f $item.Setting, $_.Exception.Message)
            }
        }
        elseif ($DryRun) { $item.Result = 'WhatIf' }
        else { $item.Result = 'Declined' }
    }
    return @($Items)
}

# ---------------------------------------------------------------------------
# Presentation
# ---------------------------------------------------------------------------

function Write-TelemetryTable {
    param($Items)
    $text = (@($Items) | Format-Table -Property Setting, Before, After, Result -AutoSize -Wrap | Out-String -Width 220)
    Write-TelemetryLine $text.TrimEnd()
}

function Test-SysmonLogPresent {
    # GetLogNames() only lists channel names, so it works unelevated; Get-WinEvent -ListLog is denied
    # for the Sysmon channel without admin rights.
    try {
        $names = [Diagnostics.Eventing.Reader.EventLogSession]::GlobalSession.GetLogNames()
        return ($names -contains 'Microsoft-Windows-Sysmon/Operational')
    }
    catch { return $false }
}

function Show-SysmonRecommendation {
    Write-TelemetryLine ''
    if (Test-SysmonLogPresent) {
        Write-TelemetryLine 'Sysmon: installed (its Operational log is in the event-log targets above).'
        Write-TelemetryLine '  windanal parses Sysmon events 1-29 and 255 and has rules for driver loads (6), remote threads (8),'
        Write-TelemetryLine '  named pipes (17/18), WMI subscriptions (19-21), config changes (16) and the service stopping (4).'
        return
    }
    Write-TelemetryLine 'Sysmon (not installed by this script - optional, recommended):'
    Write-TelemetryLine '  Download : https://learn.microsoft.com/sysinternals/downloads/sysmon'
    Write-TelemetryLine '  Configs  : https://github.com/SwiftOnSecurity/sysmon-config  (single, well-commented baseline)'
    Write-TelemetryLine '             https://github.com/olafhartong/sysmon-modular     (modular, ATT&CK-tagged)'
    Write-TelemetryLine '  Install  : sysmon64.exe -accepteula -i <config.xml>   (elevated, after reviewing the config)'
    Write-TelemetryLine '  windanal parses Sysmon events 1-29 and 255, with rules for driver loads, remote threads, named pipes,'
    Write-TelemetryLine '  WMI subscriptions and Sysmon tampering. Re-run this script after installing to raise its log size.'
}

function Show-TelemetryPlan {
    param($Targets)
    Write-TelemetryLine 'windanal telemetry plan (target configuration; nothing is read or changed in -ShowPlan mode)'
    Write-TelemetryLine ''
    Write-TelemetryLine 'Event logs (raise max size only, never shrink; "enable" = turn the log on):'
    foreach ($t in $Targets.eventLogs) {
        $en = ''
        if ($t.enable) { $en = '  + enable' }
        Write-TelemetryLine ('  {0,-75} >= {1,4} MB{2}' -f $t.name, ($t.minMaxBytes / 1MB), $en)
    }
    Write-TelemetryLine ''
    Write-TelemetryLine 'Advanced audit policy (flags are only added; set via subcategory GUID):'
    foreach ($t in $Targets.audit) {
        Write-TelemetryLine ('  {0,-34} {1,-4} {2}' -f $t.name, (Format-AuditFlag $t.success $t.failure), $t.guid)
    }
    if (-not $Targets.options.includeWfp) {
        Write-TelemetryLine '  (Filtering Platform Connection S+F 5156/5157 skipped; add -IncludeWfp, very noisy)'
    }
    Write-TelemetryLine ''
    Write-TelemetryLine 'Registry:'
    foreach ($t in $Targets.registry) {
        Write-TelemetryLine ('  {0}\{1} = {2} ({3})' -f $t.path, $t.name, $t.value, $t.kind)
    }
    Write-TelemetryLine ''
    Write-TelemetryLine 'Windows Firewall logging (all profiles):'
    Write-TelemetryLine ('  LogBlocked = {0}; LogMaxSizeKilobytes >= {1}' -f $Targets.firewall.logBlocked, $Targets.firewall.logMaxSizeKilobytes)
    if ($null -ne $Targets.firewall.logAllowed) { Write-TelemetryLine ('  LogAllowed = {0}' -f $Targets.firewall.logAllowed) }
    else { Write-TelemetryLine '  (LogAllowed unchanged; add -LogAllowedFirewall to log allowed connections too)' }
    Write-TelemetryLine ''
    Write-TelemetryLine 'Privacy: script block logging and command-line auditing can record secrets. See docs/telemetry.md.'
    Show-SysmonRecommendation
}

# ---------------------------------------------------------------------------
# Modes
# ---------------------------------------------------------------------------

function Invoke-TelemetryApply {
    param($Targets, $Cmdlet, [string]$BackupDir, [switch]$DryRun)

    $state = Get-TelemetryState -Targets $Targets
    $items = @(Get-TelemetryDiff -Targets $Targets -State $state)
    $actionable = @($items | Where-Object { -not $_.Skip })

    if ($actionable.Count -eq 0) {
        if ($items.Count -gt 0) { $items | ForEach-Object { $_.Result = "Skipped ($($_.Skip))" }; Write-TelemetryTable -Items $items }
        Write-TelemetryLine 'No changes needed; configuration already matches the plan. No backup written.'
        return 0
    }

    if ($DryRun) {
        Write-TelemetryLine 'WhatIf: nothing will be changed and no backup will be written.'
    }
    else {
        $doc = New-TelemetryBackupDocument -State $state -Options $Targets.options -HostLabel $env:COMPUTERNAME -CreatedUtc (Get-Date)
        $json = ConvertTo-Json -InputObject $doc -Depth 8
        $file = Write-TelemetryBackupFile -Directory $BackupDir -FileName (Get-TelemetryBackupFileName) -Json $json
        Write-TelemetryLine "Backup of prior state written: $file"
    }

    $items = @(Invoke-TelemetryChangeSet -Items $items -Cmdlet $Cmdlet -DryRun:$DryRun)
    Write-TelemetryTable -Items $items
    Show-SysmonRecommendation
    if (@($items | Where-Object { $_.Result -eq 'FAILED' }).Count -gt 0) { return 2 }
    return 0
}

function Invoke-TelemetryRevert {
    [CmdletBinding()]
    [OutputType([int])]
    param([string]$BackupFile, $Cmdlet, [string]$BackupDir, [switch]$DryRun)

    $resolved = Resolve-TelemetryBackupFile -Path $BackupFile -Directory $BackupDir
    if (-not $resolved) {
        Write-Error "Backup file not found: $BackupFile"
        $list = @(Get-TelemetryBackupList -Directory $BackupDir)
        if ($list.Count -eq 0) {
            Write-TelemetryLine "No telemetry backups found in $BackupDir."
        }
        else {
            Write-TelemetryLine "Backups in ${BackupDir} (newest first):"
            foreach ($f in ($list | Select-Object -First 10)) { Write-TelemetryLine "  $($f.Name)" }
            Write-TelemetryLine 'Pass one of these names, or -Revert latest for the newest.'
        }
        return 1
    }
    $BackupFile = $resolved
    Write-TelemetryLine "Reverting to the state recorded in: $BackupFile"

    # The backup drives elevated changes, so only accept one written by an elevated run, with known content.
    $trust = Get-TelemetryBackupTrust -Path $BackupFile
    if (-not $trust.trusted) {
        Write-Error (("Refusing to use this backup: its owner is {0}, not Administrators or SYSTEM, so it was not written " +
                "by an elevated run of this script (an ordinary program may have planted it).") -f $trust.owner)
        return 1
    }
    if (@($trust.writableBy).Count -gt 0) {
        Write-Warning (("This backup can be modified by {0}, so programs running as that account could have changed it. " +
                "Its contents are checked below; still review the planned changes (run with -WhatIf first).") -f ($trust.writableBy -join ', '))
    }
    try { $backup = Read-TelemetryBackupFile -Path $BackupFile }
    catch {
        Write-Error "Cannot parse backup file: $($_.Exception.Message)"
        return 1
    }
    if ($backup.tool -ne 'windanal-telemetry' -or $backup.schemaVersion -ne 1) {
        Write-Error 'Not a windanal telemetry backup (tool/schemaVersion mismatch).'
        return 1
    }
    $problems = @(Test-TelemetryBackupContent -Backup $backup)
    if ($problems.Count -gt 0) {
        Write-Error ("Refusing to use this backup: it names settings or values this script never writes. Nothing was changed.`n  " +
            ($problems -join "`n  "))
        return 1
    }

    $state = Get-TelemetryState -Targets (Get-TelemetryTargetsFromBackup -Backup $backup)
    $items = @(Get-TelemetryRevertPlan -Backup $backup -State $state)
    if (@($items | Where-Object { -not $_.Skip }).Count -eq 0) {
        Write-TelemetryLine 'Current state already matches the backup; nothing to revert.'
        return 0
    }
    if ($DryRun) { Write-TelemetryLine 'WhatIf: nothing will be changed.' }
    $items = @(Invoke-TelemetryChangeSet -Items $items -Cmdlet $Cmdlet -DryRun:$DryRun)
    Write-TelemetryTable -Items $items
    if (@($items | Where-Object { $_.Result -eq 'FAILED' }).Count -gt 0) {
        Write-Warning 'Some settings could not be restored (see warnings above). The rest were restored.'
        return 2
    }
    return 0
}

function Invoke-WindanalTelemetry {
    # Returns the process exit code.
    [CmdletBinding()]
    [OutputType([int])]
    param(
        $Cmdlet,
        [switch]$IncludeWfp,
        [switch]$LogAllowedFirewall,
        [string]$BackupDir,
        [string]$RevertFile,
        [switch]$ShowPlan,
        [switch]$DryRun
    )
    $targets = Get-TelemetryTarget -IncludeWfp:$IncludeWfp -LogAllowedFirewall:$LogAllowedFirewall

    if ($ShowPlan) {
        Show-TelemetryPlan -Targets $targets
        return 0
    }

    if (-not (Test-WindanalAdmin)) {
        Write-Error 'Enable-WindanalTelemetry must run in an elevated (Administrator) PowerShell. Re-run from an elevated terminal, or use -ShowPlan to preview without elevation.'
        return 1
    }

    if ($RevertFile) {
        return (Invoke-TelemetryRevert -BackupFile $RevertFile -Cmdlet $Cmdlet -BackupDir $BackupDir -DryRun:$DryRun)
    }
    return (Invoke-TelemetryApply -Targets $targets -Cmdlet $Cmdlet -BackupDir $BackupDir -DryRun:$DryRun)
}

# Skipped when dot-sourced (tests).
if ($MyInvocation.InvocationName -ne '.') {
    if (-not $BackupDir) { $BackupDir = Join-Path (Split-Path -Parent $PSScriptRoot) 'output\telemetry' }
    $code = Invoke-WindanalTelemetry -Cmdlet $PSCmdlet -IncludeWfp:$IncludeWfp -LogAllowedFirewall:$LogAllowedFirewall `
        -BackupDir $BackupDir -RevertFile $Revert -ShowPlan:$ShowPlan -DryRun:$WhatIfPreference
    exit $code
}
