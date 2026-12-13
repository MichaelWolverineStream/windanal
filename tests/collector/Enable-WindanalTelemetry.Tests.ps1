#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0.0' }

BeforeAll {
    $script:ScriptPath = Join-Path $PSScriptRoot '..\..\collector\Enable-WindanalTelemetry.ps1'
    # Dot-sourcing defines the functions; the main block is skipped when dot-sourced.
    . $script:ScriptPath

    $script:AuditCsv = @'
Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting
HOST,System,Security State Change,{0CCE9210-69AE-11D9-BED3-505054503030},Success,
HOST,System,Logon,{0cce9215-69ae-11d9-bed3-505054503030},Success and Failure,

HOST,System,Account Lockout,{0CCE9217-69AE-11D9-BED3-505054503030},Failure,
HOST,System,Logoff,{0CCE9216-69AE-11D9-BED3-505054503030},No Auditing,
HOST,System,Special Logon,{0CCE921B-69AE-11D9-BED3-505054503030},Erfolg,
'@ -split "\r?\n"

    $script:WevtXml = @'
<?xml version="1.0" encoding="UTF-8"?>
<channel name="Microsoft-Windows-DNS-Client/Operational" enabled="false" type="Operational" owningPublisher="Microsoft-Windows-DNS-Client" isolation="Application" xmlns="http://schemas.microsoft.com/win/2004/08/events">
  <logging>
    <logFileName>%SystemRoot%\System32\Winevt\Logs\Microsoft-Windows-DNS-Client%4Operational.evtx</logFileName>
    <retention>false</retention>
    <autoBackup>false</autoBackup>
    <maxSize>1052672</maxSize>
  </logging>
  <publishing>
    <fileMax>1</fileMax>
  </publishing>
</channel>
'@ -split "\r?\n"

    # A state in which every target is already satisfied.
    function New-CompliantState {
        param($Targets)
        $logs = @(foreach ($t in $Targets.eventLogs) {
                [ordered]@{ name = $t.name; exists = $true; enabled = $true; maxSizeBytes = [int64]$t.minMaxBytes + 1MB }
            })
        $audit = @(foreach ($t in $Targets.audit) {
                [ordered]@{ guid = $t.guid; name = $t.name; found = $true; success = $true; failure = $true }
            })
        $reg = @(foreach ($t in $Targets.registry) {
                [ordered]@{ path = $t.path; name = $t.name; keyExisted = $true; missingKeys = @(); valueExisted = $true; value = $t.value; kind = $t.kind }
            })
        $fw = @(foreach ($n in 'Domain', 'Private', 'Public') {
                $allowed = $null
                if ($null -ne $Targets.firewall.logAllowed) { $allowed = 'True' }
                [ordered]@{ profile = $n; logBlocked = 'True'; logMaxSizeKilobytes = 32767; logAllowed = $allowed }
            })
        return [ordered]@{ eventLogs = $logs; audit = $audit; registry = $reg; firewall = $fw }
    }

    function New-FakeCmdlet {
        param([bool]$ShouldProcessResult = $true)
        $o = [pscustomobject]@{ Result = $ShouldProcessResult }
        $o | Add-Member -MemberType ScriptMethod -Name ShouldProcess -Value { param($a, $b) return $this.Result }
        return $o
    }
}

Describe 'ConvertFrom-AuditpolCsv' {
    It 'parses rows by column position, upper-cases GUIDs, ignores header and blank lines' {
        $rows = @(ConvertFrom-AuditpolCsv -Lines $script:AuditCsv)
        $rows.Count | Should -Be 5
        $logon = $rows | Where-Object guid -EQ '{0CCE9215-69AE-11D9-BED3-505054503030}'
        $logon.success | Should -BeTrue
        $logon.failure | Should -BeTrue
    }
    It 'maps Success / Failure / No Auditing' {
        $rows = @(ConvertFrom-AuditpolCsv -Lines $script:AuditCsv)
        $sc = $rows | Where-Object subcategory -EQ 'Security State Change'
        $sc.success | Should -BeTrue; $sc.failure | Should -BeFalse
        $al = $rows | Where-Object subcategory -EQ 'Account Lockout'
        $al.success | Should -BeFalse; $al.failure | Should -BeTrue
        $lo = $rows | Where-Object subcategory -EQ 'Logoff'
        $lo.success | Should -BeFalse; $lo.failure | Should -BeFalse
    }
    It 'flags unrecognised (localized) wording as unknown instead of guessing' {
        $row = @(ConvertFrom-AuditpolCsv -Lines $script:AuditCsv) | Where-Object subcategory -EQ 'Special Logon'
        $row.known | Should -BeFalse
        $row.success | Should -BeNullOrEmpty
    }
}

Describe 'ConvertFrom-AuditpolBackupCsv' {
    It 'uses the numeric Setting Value (locale-independent), skipping header and option rows' {
        $lines = @(
            'Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting,Setting Value',
            'PC,System,Inloggning,{0cce9215-69ae-11d9-bed3-505054503030},Lyckade och misslyckade,,3',
            'PC,System,Utloggning,{0CCE9216-69AE-11D9-BED3-505054503030},Lyckade,,1',
            'PC,System,Kontoutelasning,{0CCE9217-69AE-11D9-BED3-505054503030},Misslyckade,,2',
            'PC,System,Processskapande,{0CCE922B-69AE-11D9-BED3-505054503030},Ingen granskning,,0',
            'PC,,Option:CrashOnAuditFail,,Disabled,,0'
        )
        $rows = @(ConvertFrom-AuditpolBackupCsv -Lines $lines)
        $rows.Count | Should -Be 4
        $l = $rows | Where-Object guid -EQ '{0CCE9215-69AE-11D9-BED3-505054503030}'
        $l.known | Should -BeTrue; $l.success | Should -BeTrue; $l.failure | Should -BeTrue
        $o = $rows | Where-Object guid -EQ '{0CCE9216-69AE-11D9-BED3-505054503030}'
        $o.success | Should -BeTrue; $o.failure | Should -BeFalse
        $a = $rows | Where-Object guid -EQ '{0CCE9217-69AE-11D9-BED3-505054503030}'
        $a.success | Should -BeFalse; $a.failure | Should -BeTrue
        $p = $rows | Where-Object guid -EQ '{0CCE922B-69AE-11D9-BED3-505054503030}'
        $p.success | Should -BeFalse; $p.failure | Should -BeFalse
    }
}

Describe 'Get-TelemetryAuditRowSet' {
    It 'falls back to /get /r parsing when /backup produces no file' {
        Mock Invoke-TelemetryAuditpol { @{ ExitCode = 0; Output = $script:AuditCsv } }
        $rows = @(Get-TelemetryAuditRowSet)
        $rows.Count | Should -Be 5
        Should -Invoke Invoke-TelemetryAuditpol -Times 1 -ParameterFilter { $Arguments[0] -eq '/backup' }
        Should -Invoke Invoke-TelemetryAuditpol -Times 1 -ParameterFilter { $Arguments[0] -eq '/get' }
    }
}

Describe 'ConvertFrom-WevtutilXml' {
    It 'extracts name, enabled and maxSize' {
        $r = ConvertFrom-WevtutilXml -Lines $script:WevtXml
        $r.name | Should -Be 'Microsoft-Windows-DNS-Client/Operational'
        $r.enabled | Should -BeFalse
        $r.maxSizeBytes | Should -Be 1052672
    }
    It 'returns null for garbage' {
        ConvertFrom-WevtutilXml -Lines @('Failed to open channel.') | Should -BeNullOrEmpty
    }
    It 'reads enabled=true' {
        $xml = $script:WevtXml -replace 'enabled="false"', 'enabled="true"'
        (ConvertFrom-WevtutilXml -Lines $xml).enabled | Should -BeTrue
    }
}

Describe 'Get-TelemetryTarget' {
    It 'excludes Filtering Platform Connection unless -IncludeWfp' {
        $guid = '{0CCE9226-69AE-11D9-BED3-505054503030}'
        (Get-TelemetryTarget).audit.guid | Should -Not -Contain $guid
        $t = Get-TelemetryTarget -IncludeWfp
        $t.audit.guid | Should -Contain $guid
        $w = $t.audit | Where-Object guid -EQ $guid
        $w.success | Should -BeTrue; $w.failure | Should -BeTrue
    }
    It 'only targets LogAllowed with -LogAllowedFirewall' {
        (Get-TelemetryTarget).firewall.logAllowed | Should -BeNullOrEmpty
        (Get-TelemetryTarget -LogAllowedFirewall).firewall.logAllowed | Should -Be 'True'
    }
    It 'uses subcategory GUIDs only and has the expected counts' {
        $t = Get-TelemetryTarget
        $t.audit.Count | Should -Be 14
        $t.audit | ForEach-Object { $_.guid | Should -Match '^\{0CCE92[0-9A-F]{2}-69AE-11D9-BED3-505054503030\}$' }
        $t.eventLogs.Count | Should -Be 15
        $t.registry.Count | Should -Be 4
    }
}

Describe 'Get-TelemetryDiff' {
    BeforeEach { $script:T = Get-TelemetryTarget }

    It 'reports no changes for a compliant state' {
        $s = New-CompliantState -Targets $script:T
        @(Get-TelemetryDiff -Targets $script:T -State $s).Count | Should -Be 0
    }
    It 'never shrinks a log (only-raise rule)' {
        $s = New-CompliantState -Targets $script:T
        ($s.eventLogs | Where-Object name -EQ 'Security').maxSizeBytes = 1GB
        @(Get-TelemetryDiff -Targets $script:T -State $s).Count | Should -Be 0
    }
    It 'raises a too-small log to the target' {
        $s = New-CompliantState -Targets $script:T
        ($s.eventLogs | Where-Object name -EQ 'Security').maxSizeBytes = 20MB
        $d = @(Get-TelemetryDiff -Targets $script:T -State $s)
        $d.Count | Should -Be 1
        $d[0].Property | Should -Be 'MaxSize'
        $d[0].AfterRaw | Should -Be 256MB
    }
    It 'enables a disabled DNS-Client log and raises its size' {
        $s = New-CompliantState -Targets $script:T
        $l = $s.eventLogs | Where-Object name -EQ 'Microsoft-Windows-DNS-Client/Operational'
        $l.enabled = $false; $l.maxSizeBytes = 1052672
        $d = @(Get-TelemetryDiff -Targets $script:T -State $s)
        ($d | Where-Object Property -EQ 'Enabled').AfterRaw | Should -BeTrue
        ($d | Where-Object Property -EQ 'MaxSize').AfterRaw | Should -Be 64MB
    }
    It 'does not enable logs that are not meant to be enabled' {
        $s = New-CompliantState -Targets $script:T
        ($s.eventLogs | Where-Object name -EQ 'Security').enabled = $false
        @(Get-TelemetryDiff -Targets $script:T -State $s).Count | Should -Be 0
    }
    It 'skips a missing log cleanly' {
        $s = New-CompliantState -Targets $script:T
        $l = $s.eventLogs | Where-Object name -EQ 'PowerShellCore/Operational'
        $l.exists = $false; $l.enabled = $null; $l.maxSizeBytes = $null
        $d = @(Get-TelemetryDiff -Targets $script:T -State $s)
        $d.Count | Should -Be 1
        $d[0].Skip | Should -Be 'log not present'
    }
    It 'only adds audit flags and never removes existing ones' {
        $s = New-CompliantState -Targets $script:T
        # Logoff target is S; current S+F stays untouched. Account Lockout target F, current S+F stays.
        @(Get-TelemetryDiff -Targets $script:T -State $s).Count | Should -Be 0
        $a = $s.audit | Where-Object name -EQ 'Account Lockout'
        $a.success = $true; $a.failure = $false
        $d = @(Get-TelemetryDiff -Targets $script:T -State $s)
        $d.Count | Should -Be 1
        $d[0].Before | Should -Be 'S'
        $d[0].After | Should -Be 'S+F'
    }
    It 'detects No Auditing' {
        $s = New-CompliantState -Targets $script:T
        $a = $s.audit | Where-Object name -EQ 'Process Creation'
        $a.success = $false; $a.failure = $false
        $d = @(Get-TelemetryDiff -Targets $script:T -State $s)
        $d[0].Before | Should -Be 'None'
        $d[0].After | Should -Be 'S'
        $d[0].AfterRaw.success | Should -BeTrue
        $d[0].AfterRaw.failure | Should -BeFalse
    }
    It 'adds the WFP item only with -IncludeWfp' {
        $guid = '{0CCE9226-69AE-11D9-BED3-505054503030}'
        $withWfp = Get-TelemetryTarget -IncludeWfp
        $s = New-CompliantState -Targets $withWfp
        ($s.audit | Where-Object guid -EQ $guid).success = $false
        ($s.audit | Where-Object guid -EQ $guid).failure = $false
        @(Get-TelemetryDiff -Targets $withWfp -State $s | Where-Object Id -EQ $guid).Count | Should -Be 1
        # Without the flag the same state yields no WFP work.
        @(Get-TelemetryDiff -Targets $script:T -State $s | Where-Object Id -EQ $guid).Count | Should -Be 0
    }
    It 'skips audit subcategories that are not found or unreadable' {
        $s = New-CompliantState -Targets $script:T
        ($s.audit | Where-Object name -EQ 'Logon').found = $false
        $x = $s.audit | Where-Object name -EQ 'Logoff'
        $x.success = $null; $x.failure = $null
        $d = @(Get-TelemetryDiff -Targets $script:T -State $s)
        $d.Count | Should -Be 2
        $d | ForEach-Object { $_.Skip | Should -Not -BeNullOrEmpty }
    }
    It 'plans registry values that are absent, including a missing key' {
        $s = New-CompliantState -Targets $script:T
        $r = $s.registry | Where-Object path -Like '*PowerShellCore*'
        $r.keyExisted = $false; $r.valueExisted = $false; $r.value = $null; $r.kind = $null
        $r.missingKeys = @('HKLM:\SOFTWARE\Policies\Microsoft\PowerShellCore', 'HKLM:\SOFTWARE\Policies\Microsoft\PowerShellCore\ScriptBlockLogging')
        $d = @(Get-TelemetryDiff -Targets $script:T -State $s)
        $d.Count | Should -Be 1
        $d[0].Before | Should -Be '(key absent)'
        $d[0].After | Should -Be 'DWord:1'
    }
    It 'treats a wrong-typed value as a change' {
        $s = New-CompliantState -Targets $script:T
        $r = $s.registry | Select-Object -First 1
        $r.kind = 'String'; $r.value = '1'
        @(Get-TelemetryDiff -Targets $script:T -State $s).Count | Should -Be 1
    }
    It 'plans firewall changes per profile, only raising log size' {
        $s = New-CompliantState -Targets $script:T
        $s.firewall[0].logBlocked = 'NotConfigured'
        $s.firewall[1].logMaxSizeKilobytes = 4096
        $d = @(Get-TelemetryDiff -Targets $script:T -State $s)
        $d.Count | Should -Be 2
        ($d | Where-Object Property -EQ 'LogBlocked').BeforeRaw | Should -Be 'NotConfigured'
        ($d | Where-Object Property -EQ 'LogMaxSizeKilobytes').Id | Should -Be 'Private'
    }
    It 'touches LogAllowed only with -LogAllowedFirewall' {
        $s = New-CompliantState -Targets $script:T
        $s.firewall | ForEach-Object { $_.logAllowed = 'False' }
        @(Get-TelemetryDiff -Targets $script:T -State $s).Count | Should -Be 0
        $t2 = Get-TelemetryTarget -LogAllowedFirewall
        $d = @(Get-TelemetryDiff -Targets $t2 -State $s)
        $d.Count | Should -Be 3
        $d.Property | Select-Object -Unique | Should -Be 'LogAllowed'
    }
}

Describe 'Backup document and revert plan' {
    BeforeEach {
        $script:T = Get-TelemetryTarget -LogAllowedFirewall
        $script:Before = New-CompliantState -Targets $script:T
        # Prior state in which nothing was configured yet:
        ($script:Before.eventLogs | Where-Object name -EQ 'Microsoft-Windows-DNS-Client/Operational').enabled = $false
        ($script:Before.eventLogs | Where-Object name -EQ 'Microsoft-Windows-DNS-Client/Operational').maxSizeBytes = 1052672
        ($script:Before.eventLogs | Where-Object name -EQ 'System').maxSizeBytes = 20MB
        $a = $script:Before.audit | Where-Object name -EQ 'Logon'; $a.success = $false; $a.failure = $false
        $r = $script:Before.registry | Where-Object path -Like '*PowerShellCore*'
        $r.keyExisted = $false; $r.valueExisted = $false; $r.value = $null; $r.kind = $null
        $r.missingKeys = @('HKLM:\SOFTWARE\Policies\Microsoft\PowerShellCore', 'HKLM:\SOFTWARE\Policies\Microsoft\PowerShellCore\ScriptBlockLogging')
        $script:Before.firewall[0].logBlocked = 'NotConfigured'
        $script:Before.firewall[0].logAllowed = 'NotConfigured'
        $doc = New-TelemetryBackupDocument -State $script:Before -Options $script:T.options -HostLabel 'HOST' -CreatedUtc ([datetime]'2026-01-02T03:04:05Z')
        $script:Json = ConvertTo-Json -InputObject $doc -Depth 8
        $script:Backup = $script:Json | ConvertFrom-Json
    }

    It 'has the documented document shape' {
        $b = $script:Backup
        $b.schemaVersion | Should -Be 1
        $b.tool | Should -Be 'windanal-telemetry'
        $b.computer | Should -Be 'HOST'
        $script:Json | Should -Match '"createdUtc": "2026-01-02T03:04:05'
        $b.options.logAllowedFirewall | Should -BeTrue
        $b.options.includeWfp | Should -BeFalse
        @($b.eventLogs).Count | Should -Be 15
        @($b.audit).Count | Should -Be 14
        @($b.registry).Count | Should -Be 4
        @($b.firewall).Count | Should -Be 3
        $b.eventLogs[0].PSObject.Properties.Name | Should -Be @('name', 'exists', 'enabled', 'maxSizeBytes')
        $b.registry[0].PSObject.Properties.Name | Should -Be @('path', 'name', 'keyExisted', 'missingKeys', 'valueExisted', 'value', 'kind')
        $b.firewall[0].PSObject.Properties.Name | Should -Be @('profile', 'logBlocked', 'logMaxSizeKilobytes', 'logAllowed')
    }
    It 'records exact prior values, including absent keys and NotConfigured' {
        $b = $script:Backup
        ($b.registry | Where-Object path -Like '*PowerShellCore*').valueExisted | Should -BeFalse
        @(($b.registry | Where-Object path -Like '*PowerShellCore*').missingKeys).Count | Should -Be 2
        $b.firewall[0].logBlocked | Should -Be 'NotConfigured'
        $b.firewall[0].logAllowed | Should -Be 'NotConfigured'
        ($b.eventLogs | Where-Object name -EQ 'Microsoft-Windows-DNS-Client/Operational').enabled | Should -BeFalse
    }
    It 'writes the file name pattern telemetry-backup-yyyyMMdd-HHmmss.json' {
        Get-TelemetryBackupFileName -Date ([datetime]'2026-01-02T03:04:05') | Should -Be 'telemetry-backup-20260102-030405.json'
    }
    It 'builds a revert plan that restores everything the apply changed' {
        $after = New-CompliantState -Targets $script:T      # what the machine looks like after apply
        $plan = @(Get-TelemetryRevertPlan -Backup $script:Backup -State $after)

        ($plan | Where-Object { $_.Id -eq 'Microsoft-Windows-DNS-Client/Operational' -and $_.Property -eq 'Enabled' }).AfterRaw | Should -BeFalse
        ($plan | Where-Object { $_.Id -eq 'System' -and $_.Property -eq 'MaxSize' }).AfterRaw | Should -Be 20MB
        $logon = $plan | Where-Object Setting -EQ 'Audit Logon'
        $logon.AfterRaw.success | Should -BeFalse
        $logon.AfterRaw.failure | Should -BeFalse
        ($plan | Where-Object { $_.Kind -eq 'Firewall' -and $_.Id -eq 'Domain' -and $_.Property -eq 'LogBlocked' }).AfterRaw | Should -Be 'NotConfigured'
        ($plan | Where-Object { $_.Kind -eq 'Firewall' -and $_.Id -eq 'Domain' -and $_.Property -eq 'LogAllowed' }).AfterRaw | Should -Be 'NotConfigured'

        # A value that did not exist is removed, and the keys we created are listed for removal.
        $reg = $plan | Where-Object { $_.Kind -eq 'Registry' -and $_.Id -like '*PowerShellCore*' }
        $reg.AfterRaw.valueExisted | Should -BeFalse
        @($reg.AfterRaw.missingKeys).Count | Should -Be 2
        $reg.After | Should -Be '(key absent)'
    }
    It 'plans nothing when the current state already equals the backup' {
        $state = $script:Before
        @(Get-TelemetryRevertPlan -Backup $script:Backup -State $state).Count | Should -Be 0
    }
    It 'does not restore LogAllowed when the backup did not track it' {
        $t = Get-TelemetryTarget
        $before = New-CompliantState -Targets $t
        $doc = New-TelemetryBackupDocument -State $before -Options $t.options -HostLabel 'H' -CreatedUtc (Get-Date)
        $backup = (ConvertTo-Json -InputObject $doc -Depth 8) | ConvertFrom-Json
        $cur = New-CompliantState -Targets $t
        $cur.firewall | ForEach-Object { $_.logAllowed = 'True' }
        @(Get-TelemetryRevertPlan -Backup $backup -State $cur).Count | Should -Be 0
    }
    It 'restores a registry value that previously existed with its old value and kind' {
        $b = $script:Backup
        ($b.registry | Where-Object name -EQ 'SCENoApplyLegacyAuditPolicy') | ForEach-Object { $_.value = 0 }
        $cur = New-CompliantState -Targets $script:T
        $plan = @(Get-TelemetryRevertPlan -Backup $b -State $cur | Where-Object Kind -EQ 'Registry' | Where-Object Id -Like '*SCENo*')
        $plan.Count | Should -Be 1
        $plan[0].AfterRaw.valueExisted | Should -BeTrue
        $plan[0].AfterRaw.value | Should -Be 0
        $plan[0].AfterRaw.kind | Should -Be 'DWord'
    }
    It 'rebuilds read targets from a backup' {
        $t = Get-TelemetryTargetsFromBackup -Backup $script:Backup
        @($t.eventLogs).Count | Should -Be 15
        @($t.audit).Count | Should -Be 14
        $t.firewall.logAllowed | Should -Be 'True'
    }
}

Describe 'Get-TelemetryState' {
    It 'reads through the wrappers and treats a failing wevtutil as a missing log' {
        Mock Invoke-TelemetryWevtutil {
            if ($Arguments[1] -eq 'PowerShellCore/Operational') { return @{ ExitCode = 15007; Output = @('Failed to open channel') } }
            return @{ ExitCode = 0; Output = $script:WevtXml }
        }
        Mock Invoke-TelemetryAuditpol { return @{ ExitCode = 0; Output = $script:AuditCsv } }
        Mock Get-TelemetryRegistryState {
            return [ordered]@{ path = $Path; name = $Name; keyExisted = $false; missingKeys = @($Path); valueExisted = $false; value = $null; kind = $null }
        }
        Mock Get-TelemetryFirewallProfile {
            @{ profile = 'Domain'; logBlocked = 'False'; logAllowed = 'NotConfigured'; logMaxSizeKilobytes = 4096 }
        }
        $s = Get-TelemetryState -Targets (Get-TelemetryTarget)
        ($s.eventLogs | Where-Object name -EQ 'PowerShellCore/Operational').exists | Should -BeFalse
        ($s.eventLogs | Where-Object name -EQ 'System').maxSizeBytes | Should -Be 1052672
        ($s.audit | Where-Object name -EQ 'Logon').failure | Should -BeTrue
        ($s.audit | Where-Object name -EQ 'Security Group Management').found | Should -BeFalse
        ($s.audit | Where-Object name -EQ 'Special Logon').success | Should -BeNullOrEmpty
        @($s.registry).Count | Should -Be 4
        $s.firewall[0].logAllowed | Should -BeNullOrEmpty   # not tracked without -LogAllowedFirewall
    }
}

Describe 'Invoke-TelemetryChange' {
    It 'enables a log and sets its size through wevtutil' {
        Mock Invoke-TelemetryWevtutil { return @{ ExitCode = 0; Output = @() } }
        $i1 = New-TelemetryItem -Kind EventLog -Id 'Microsoft-Windows-DNS-Client/Operational' -Property Enabled -AfterRaw $true
        $i2 = New-TelemetryItem -Kind EventLog -Id 'Security' -Property MaxSize -AfterRaw ([int64]256MB)
        Invoke-TelemetryChange -Item $i1
        Invoke-TelemetryChange -Item $i2
        Should -Invoke Invoke-TelemetryWevtutil -Times 1 -ParameterFilter { ($Arguments -join ' ') -eq 'sl Microsoft-Windows-DNS-Client/Operational /e:true' }
        Should -Invoke Invoke-TelemetryWevtutil -Times 1 -ParameterFilter { ($Arguments -join ' ') -eq 'sl Security /ms:268435456' }
    }
    It 'uses explicit enable/disable per flag with the GUID for auditpol' {
        Mock Invoke-TelemetryAuditpol { return @{ ExitCode = 0; Output = @() } }
        $i = New-TelemetryItem -Kind Audit -Id '{0CCE9215-69AE-11D9-BED3-505054503030}' -Property Flags -AfterRaw @{ success = $true; failure = $false }
        Invoke-TelemetryChange -Item $i
        Should -Invoke Invoke-TelemetryAuditpol -Times 1 -ParameterFilter {
            ($Arguments -join ' ') -eq '/set /subcategory:{0CCE9215-69AE-11D9-BED3-505054503030} /success:enable /failure:disable'
        }
    }
    It 'removes registry value and created keys when the prior value did not exist' {
        Mock Invoke-TelemetryRegistryRemove {}
        Mock Invoke-TelemetryRegistryWrite {}
        $after = @{ path = 'HKLM:\X\Y'; name = 'V'; valueExisted = $false; value = $null; kind = $null; missingKeys = @('HKLM:\X', 'HKLM:\X\Y') }
        Invoke-TelemetryChange -Item (New-TelemetryItem -Kind Registry -Id 'x' -Property Value -AfterRaw $after)
        Should -Invoke Invoke-TelemetryRegistryRemove -Times 1 -ParameterFilter { $Name -eq 'V' -and $CreatedKeys.Count -eq 2 }
        Should -Invoke Invoke-TelemetryRegistryWrite -Times 0
    }
    It 'throws when a command fails' {
        Mock Invoke-TelemetryWevtutil { return @{ ExitCode = 5; Output = @('Access is denied') } }
        $i = New-TelemetryItem -Kind EventLog -Id 'Security' -Property MaxSize -AfterRaw ([int64]1MB)
        { Invoke-TelemetryChange -Item $i } | Should -Throw '*Access is denied*'
    }
}

Describe 'Invoke-TelemetryChangeSet' {
    It 'warns and continues when one change fails' {
        $script:applied = @()
        Mock Invoke-TelemetryChange {
            if ($Item.Id -eq 'bad') { throw 'cannot shrink below current file size' }
            $script:applied += $Item.Id
        }
        Mock Write-Warning {}
        $items = @(
            (New-TelemetryItem -Kind EventLog -Id 'a' -Setting 'A' -Property MaxSize)
            (New-TelemetryItem -Kind EventLog -Id 'bad' -Setting 'B' -Property MaxSize)
            (New-TelemetryItem -Kind EventLog -Id 'c' -Setting 'C' -Property MaxSize)
            (New-TelemetryItem -Kind EventLog -Id 'd' -Setting 'D' -Property Exists -Skip 'log not present')
        )
        $r = @(Invoke-TelemetryChangeSet -Items $items -Cmdlet (New-FakeCmdlet $true))
        $script:applied | Should -Be @('a', 'c')
        $r.Result | Should -Be @('Applied', 'FAILED', 'Applied', 'Skipped (log not present)')
        Should -Invoke Write-Warning -Times 1
    }
    It 'makes no change and reports WhatIf when ShouldProcess says no' {
        Mock Invoke-TelemetryChange {}
        $items = @(New-TelemetryItem -Kind EventLog -Id 'a' -Setting 'A' -Property MaxSize)
        $r = @(Invoke-TelemetryChangeSet -Items $items -Cmdlet (New-FakeCmdlet $false) -DryRun)
        $r[0].Result | Should -Be 'WhatIf'
        Should -Invoke Invoke-TelemetryChange -Times 0
    }
}

Describe 'Invoke-TelemetryApply' {
    BeforeEach {
        $script:T = Get-TelemetryTarget
        $script:Order = New-Object System.Collections.Generic.List[string]
        Mock Write-TelemetryLine {}
        Mock Write-TelemetryBackupFile { $script:Order.Add('backup'); return 'C:\fake\telemetry-backup.json' }
        Mock Invoke-TelemetryChange { $script:Order.Add('change') }
    }

    It 'is idempotent: no changes means no backup and no writes' {
        Mock Get-TelemetryState { New-CompliantState -Targets $script:T }
        $code = Invoke-TelemetryApply -Targets $script:T -Cmdlet (New-FakeCmdlet $true) -BackupDir 'C:\fake'
        $code | Should -Be 0
        Should -Invoke Write-TelemetryBackupFile -Times 0
        Should -Invoke Invoke-TelemetryChange -Times 0
    }
    It 'writes the backup BEFORE any change' {
        Mock Get-TelemetryState {
            $s = New-CompliantState -Targets $script:T
            ($s.audit | Where-Object name -EQ 'Process Creation').success = $false
            ($s.eventLogs | Where-Object name -EQ 'Security').maxSizeBytes = 20MB
            $s
        }
        $code = Invoke-TelemetryApply -Targets $script:T -Cmdlet (New-FakeCmdlet $true) -BackupDir 'C:\fake'
        $code | Should -Be 0
        $script:Order[0] | Should -Be 'backup'
        $script:Order.Count | Should -Be 3
        Should -Invoke Write-TelemetryBackupFile -Times 1 -ParameterFilter {
            $FileName -match '^telemetry-backup-\d{8}-\d{6}\.json$' -and ($Json | ConvertFrom-Json).schemaVersion -eq 1
        }
    }
    It '-WhatIf writes no backup and changes nothing' {
        Mock Get-TelemetryState {
            $s = New-CompliantState -Targets $script:T
            ($s.audit | Where-Object name -EQ 'Process Creation').success = $false
            $s
        }
        $code = Invoke-TelemetryApply -Targets $script:T -Cmdlet (New-FakeCmdlet $false) -BackupDir 'C:\fake' -DryRun
        $code | Should -Be 0
        Should -Invoke Write-TelemetryBackupFile -Times 0
        Should -Invoke Invoke-TelemetryChange -Times 0
    }
    It 'returns 2 when a change fails but still completes the rest' {
        Mock Write-Warning {}
        Mock Invoke-TelemetryChange { $script:Order.Add('change'); if ($Item.Setting -like '*Security max*') { throw 'boom' } }
        Mock Get-TelemetryState {
            $s = New-CompliantState -Targets $script:T
            ($s.audit | Where-Object name -EQ 'Process Creation').success = $false
            ($s.eventLogs | Where-Object name -EQ 'Security').maxSizeBytes = 20MB
            $s
        }
        Invoke-TelemetryApply -Targets $script:T -Cmdlet (New-FakeCmdlet $true) -BackupDir 'C:\fake' | Should -Be 2
        ($script:Order | Where-Object { $_ -eq 'change' }).Count | Should -Be 2
    }
}

Describe 'Get-TelemetryAuditRowSet temp file' {
    It 'deletes its auditpol backup file even under -WhatIf' {
        $script:Tmp = $null
        Mock Invoke-TelemetryAuditpol -ParameterFilter { $Arguments[0] -eq '/backup' } {
            $script:Tmp = $Arguments[1].Substring('/file:'.Length)
            Set-Content -LiteralPath $script:Tmp -WhatIf:$false `
                -Value 'HOST,System,Logon,{0CCE9215-69AE-11D9-BED3-505054503030},Success and Failure,,3'
            return @{ ExitCode = 0; Output = @() }
        }
        Mock Invoke-TelemetryAuditpol { throw 'the /get fallback must not run' }
        $WhatIfPreference = $true
        try { $rows = @(Get-TelemetryAuditRowSet) } finally { $WhatIfPreference = $false }
        $rows.Count | Should -Be 1
        $script:Tmp | Should -Match 'windanal-auditpol-[0-9a-f]{32}\.csv$'
        Test-Path -LiteralPath $script:Tmp | Should -BeFalse
    }
}

Describe 'Show-SysmonRecommendation' {
    BeforeEach { Mock Write-TelemetryLine {} }
    It 'describes what windanal parses when Sysmon is installed' {
        Mock Test-SysmonLogPresent { $true }
        Show-SysmonRecommendation
        Should -Invoke Write-TelemetryLine -Times 1 -ParameterFilter { $Text -like 'Sysmon: installed*' }
        Should -Invoke Write-TelemetryLine -Times 0 -ParameterFilter { $Text -like '*Download*' }
    }
    It 'prints install steps when Sysmon is absent' {
        Mock Test-SysmonLogPresent { $false }
        Show-SysmonRecommendation
        Should -Invoke Write-TelemetryLine -Times 1 -ParameterFilter { $Text -like '*Download*' }
    }
}

Describe 'Get-TelemetryBackupList / Resolve-TelemetryBackupFile' {
    BeforeEach {
        $script:Dir = Join-Path $TestDrive ('b' + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $script:Dir | Out-Null
        foreach ($n in 'telemetry-backup-20261213-145902.json', 'telemetry-backup-20261214-090000.json',
            'telemetry-backup-20261201-000000.json', 'unrelated.json') {
            Set-Content -LiteralPath (Join-Path $script:Dir $n) -Value '{}'
        }
    }
    It 'lists only backups, newest first' {
        $names = @(Get-TelemetryBackupList -Directory $script:Dir | ForEach-Object Name)
        $names | Should -Be @('telemetry-backup-20261214-090000.json', 'telemetry-backup-20261213-145902.json',
            'telemetry-backup-20261201-000000.json')
    }
    It 'returns an empty list for a missing or empty directory' {
        @(Get-TelemetryBackupList -Directory (Join-Path $TestDrive 'nope')).Count | Should -Be 0
        @(Get-TelemetryBackupList -Directory '').Count | Should -Be 0
    }
    It "resolves 'latest' to the newest backup" {
        Resolve-TelemetryBackupFile -Path 'latest' -Directory $script:Dir |
            Should -Be (Join-Path $script:Dir 'telemetry-backup-20261214-090000.json')
    }
    It "returns null for 'latest' when there are no backups" {
        Resolve-TelemetryBackupFile -Path 'latest' -Directory (Join-Path $TestDrive 'nope') | Should -BeNullOrEmpty
    }
    It 'accepts a full path and a bare file name in the backup directory' {
        $full = Join-Path $script:Dir 'telemetry-backup-20261213-145902.json'
        Resolve-TelemetryBackupFile -Path $full -Directory 'C:\elsewhere' | Should -Be $full
        Resolve-TelemetryBackupFile -Path 'telemetry-backup-20261213-145902.json' -Directory $script:Dir | Should -Be $full
    }
    It 'returns null for a placeholder or a name that does not exist' {
        Resolve-TelemetryBackupFile -Path '.\output\telemetry\telemetry-backup-<timestamp>.json' -Directory $script:Dir |
            Should -BeNullOrEmpty
        Resolve-TelemetryBackupFile -Path 'telemetry-backup-20261213.json' -Directory $script:Dir | Should -BeNullOrEmpty
    }
}

Describe 'Test-TelemetryBackupContent' {
    BeforeEach {
        $t = Get-TelemetryTarget -IncludeWfp -LogAllowedFirewall
        $s = New-CompliantState -Targets $t
        ($s.registry | Where-Object path -Like '*PowerShellCore*') | ForEach-Object {
            $_.valueExisted = $false; $_.value = $null; $_.kind = $null
            $_.missingKeys = @('HKLM:\SOFTWARE\Policies\Microsoft\PowerShellCore', 'HKLM:\SOFTWARE\Policies\Microsoft\PowerShellCore\ScriptBlockLogging')
        }
        $doc = New-TelemetryBackupDocument -State $s -Options $t.options -HostLabel 'H' -CreatedUtc (Get-Date)
        # Round-trip through JSON, exactly as -Revert reads a backup.
        $script:Good = { (ConvertTo-Json -InputObject $doc -Depth 8) | ConvertFrom-Json }.GetNewClosure()
    }
    It 'accepts a backup this script wrote' {
        @(Test-TelemetryBackupContent -Backup (& $script:Good)).Count | Should -Be 0
    }
    It 'rejects a registry value the script does not manage (e.g. a service ImagePath)' {
        $b = & $script:Good
        $b.registry[0].path = 'HKLM:\SYSTEM\CurrentControlSet\Services\Evil'; $b.registry[0].name = 'ImagePath'
        $b.registry[0].kind = 'ExpandString'; $b.registry[0].value = 'C:\Users\Public\x.exe'
        (Test-TelemetryBackupContent -Backup $b) -join "`n" | Should -Match 'Services\\Evil\\ImagePath.*not managed'
    }
    It 'rejects a managed registry value with an unexpected kind or value' {
        $b = & $script:Good
        $b.registry[0].kind = 'Binary'
        (Test-TelemetryBackupContent -Backup $b) -join "`n" | Should -Match "kind 'Binary'"
        $b = & $script:Good
        $b.registry[0].value = 'not a number'
        (Test-TelemetryBackupContent -Backup $b) -join "`n" | Should -Match "kind 'DWord'"
    }
    It 'rejects keys to remove that are not part of the value''s own path' {
        $b = & $script:Good
        $r = $b.registry | Where-Object path -Like '*PowerShellCore*'
        $r.missingKeys = @('HKLM:\SOFTWARE\Policies\Microsoft\Windows\System')
        (Test-TelemetryBackupContent -Backup $b) -join "`n" | Should -Match 'is not part of its path'
        $r.missingKeys = @('HKLM:\SOFTWARE')
        (Test-TelemetryBackupContent -Backup $b) -join "`n" | Should -Match 'is not part of its path'
    }
    It 'rejects unknown event logs, audit GUIDs and firewall profiles, and out-of-range values' {
        $b = & $script:Good
        $b.eventLogs[0].name = 'Some-Other/Log'
        $b.eventLogs[1].maxSizeBytes = 1024
        $b.audit[0].guid = '{11111111-2222-3333-4444-555555555555}'
        $b.audit[1].success = 'yes'
        $b.firewall[0].profile = 'Evil'
        $b.firewall[1].logBlocked = 'Maybe'
        $b.firewall[2].logMaxSizeKilobytes = 999999
        $p = (Test-TelemetryBackupContent -Backup $b) -join "`n"
        $p | Should -Match "event log 'Some-Other/Log' is not managed"
        $p | Should -Match 'not between 64 KB and 64 GB'
        $p | Should -Match "audit subcategory '\{11111111.*not managed"
        $p | Should -Match 'found/success/failure must be'
        $p | Should -Match "firewall profile 'Evil' is unknown"
        $p | Should -Match "logBlocked: 'Maybe'"
        $p | Should -Match 'not between 1 and 32767'
    }
}

Describe 'Write-TelemetryBackupFile' {
    BeforeEach { Mock Protect-TelemetryBackupFile {} }
    It 'writes the file and restricts its permissions' {
        $d = Join-Path $TestDrive ('w' + [guid]::NewGuid().ToString('N'))
        $f = Write-TelemetryBackupFile -Directory $d -FileName 'telemetry-backup-1.json' -Json '{"a":1}'
        Get-Content -LiteralPath $f -Raw | Should -Be '{"a":1}'
        Should -Invoke Protect-TelemetryBackupFile -Times 1
    }
    It 'never overwrites or follows something already at the name' {
        $d = Join-Path $TestDrive ('w' + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $d | Out-Null
        Set-Content -LiteralPath (Join-Path $d 'telemetry-backup-1.json') -Value 'planted'
        { Write-TelemetryBackupFile -Directory $d -FileName 'telemetry-backup-1.json' -Json '{}' } | Should -Throw
        (Get-Content -LiteralPath (Join-Path $d 'telemetry-backup-1.json') -Raw).Trim() | Should -Be 'planted'
    }
    It 'refuses a backup folder that is a junction' {
        $target = Join-Path $TestDrive ('t' + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $target | Out-Null
        $link = Join-Path $TestDrive ('j' + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Junction -Path $link -Target $target | Out-Null
        { Write-TelemetryBackupFile -Directory $link -FileName 'telemetry-backup-1.json' -Json '{}' } | Should -Throw '*junction or symbolic link*'
        @(Get-ChildItem -LiteralPath $target).Count | Should -Be 0
    }
}

Describe 'Get-TelemetryBackupTrust' {
    It 'reports a file created by an unelevated user as untrusted and writable by that user' -Skip:([Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        $f = Join-Path $TestDrive 'mine.json'
        Set-Content -LiteralPath $f -Value '{}'
        $t = Get-TelemetryBackupTrust -Path $f
        $t.trusted | Should -BeFalse
        $t.owner | Should -Be ([Security.Principal.WindowsIdentity]::GetCurrent().User.Value)
        @($t.writableBy).Count | Should -BeGreaterThan 0
    }
}

Describe 'Invoke-TelemetryRevert' {
    BeforeEach {
        Mock Write-TelemetryLine {}
        Mock Resolve-TelemetryBackupFile { $Path }
        Mock Get-TelemetryBackupTrust { @{ owner = 'S-1-5-32-544'; trusted = $true; writableBy = @() } }
    }
    It 'refuses a backup not owned by Administrators or SYSTEM, without reading it' {
        Mock Get-TelemetryBackupTrust { @{ owner = 'S-1-5-21-1-2-3-1001'; trusted = $false; writableBy = @('H\u') } }
        Mock Read-TelemetryBackupFile { throw 'must not read' }
        Mock Invoke-TelemetryChange { throw 'must not change' }
        Invoke-TelemetryRevert -BackupFile 'x.json' -Cmdlet (New-FakeCmdlet $true) -ErrorVariable ev -ErrorAction SilentlyContinue |
            Should -Be 1
        ($ev | Out-String) | Should -Match 'owner is S-1-5-21-1-2-3-1001, not Administrators or SYSTEM'
    }
    It 'refuses a backup whose content fails validation, and changes nothing' {
        $t = Get-TelemetryTarget
        $doc = New-TelemetryBackupDocument -State (New-CompliantState -Targets $t) -Options $t.options -HostLabel 'H' -CreatedUtc (Get-Date)
        $script:BackupObj = (ConvertTo-Json -InputObject $doc -Depth 8) | ConvertFrom-Json
        $script:BackupObj.registry[0].path = 'HKLM:\SYSTEM\CurrentControlSet\Services\Evil'
        Mock Read-TelemetryBackupFile { $script:BackupObj }
        Mock Get-TelemetryState { throw 'must not read state' }
        Mock Invoke-TelemetryChange { throw 'must not change' }
        Invoke-TelemetryRevert -BackupFile 'x.json' -Cmdlet (New-FakeCmdlet $true) -ErrorVariable ev -ErrorAction SilentlyContinue |
            Should -Be 1
        ($ev | Out-String) | Should -Match 'Services\\Evil'
    }
    It 'warns when other accounts can modify the backup, then continues' {
        Mock Get-TelemetryBackupTrust { @{ owner = 'S-1-5-32-544'; trusted = $true; writableBy = @('H\u') } }
        $t = Get-TelemetryTarget
        $doc = New-TelemetryBackupDocument -State (New-CompliantState -Targets $t) -Options $t.options -HostLabel 'H' -CreatedUtc (Get-Date)
        $script:BackupObj = (ConvertTo-Json -InputObject $doc -Depth 8) | ConvertFrom-Json
        Mock Read-TelemetryBackupFile { $script:BackupObj }
        Mock Get-TelemetryState { New-CompliantState -Targets $t }
        Invoke-TelemetryRevert -BackupFile 'x.json' -Cmdlet (New-FakeCmdlet $true) -WarningVariable wv -WarningAction SilentlyContinue |
            Should -Be 0
        ($wv | Out-String) | Should -Match 'can be modified by H\\u'
    }
    It 'applies the revert plan and supports WhatIf' {
        $t = Get-TelemetryTarget
        $before = New-CompliantState -Targets $t
        ($before.audit | Where-Object name -EQ 'Logon').success = $false
        $doc = New-TelemetryBackupDocument -State $before -Options $t.options -HostLabel 'H' -CreatedUtc (Get-Date)
        $script:BackupObj = (ConvertTo-Json -InputObject $doc -Depth 8) | ConvertFrom-Json
        Mock Read-TelemetryBackupFile { $script:BackupObj }
        Mock Get-TelemetryState { New-CompliantState -Targets $t }
        Mock Invoke-TelemetryChange {}

        Invoke-TelemetryRevert -BackupFile 'x.json' -Cmdlet (New-FakeCmdlet $false) -DryRun | Should -Be 0
        Should -Invoke Invoke-TelemetryChange -Times 0

        Invoke-TelemetryRevert -BackupFile 'x.json' -Cmdlet (New-FakeCmdlet $true) | Should -Be 0
        Should -Invoke Invoke-TelemetryChange -Times 1 -ParameterFilter { $Item.Kind -eq 'Audit' -and -not $Item.AfterRaw.success }
    }
    It 'rejects a file that is not a windanal telemetry backup' {
        Mock Read-TelemetryBackupFile { [pscustomobject]@{ tool = 'other'; schemaVersion = 1 } }
        Invoke-TelemetryRevert -BackupFile 'x.json' -Cmdlet (New-FakeCmdlet $true) -ErrorAction SilentlyContinue | Should -Be 1
    }
    It 'fails clearly when the backup file does not exist, and lists the backups that do' {
        Mock Resolve-TelemetryBackupFile { $null }
        Mock Get-TelemetryBackupList { @([pscustomobject]@{ Name = 'telemetry-backup-20261213-145902.json' }) }
        Mock Read-TelemetryBackupFile { throw 'must not read' }
        Invoke-TelemetryRevert -BackupFile 'nope.json' -Cmdlet (New-FakeCmdlet $true) -BackupDir 'C:\b' -ErrorVariable ev -ErrorAction SilentlyContinue |
            Should -Be 1
        ($ev | Out-String) | Should -Match 'not found: nope\.json'
        Should -Invoke Write-TelemetryLine -Times 1 -ParameterFilter { $Text -like '*telemetry-backup-20261213-145902.json*' }
        Should -Invoke Write-TelemetryLine -Times 1 -ParameterFilter { $Text -like '*-Revert latest*' }
    }
    It 'says so when the backup directory holds no backups' {
        Mock Resolve-TelemetryBackupFile { $null }
        Mock Get-TelemetryBackupList { @() }
        Invoke-TelemetryRevert -BackupFile 'latest' -Cmdlet (New-FakeCmdlet $true) -BackupDir 'C:\b' -ErrorAction SilentlyContinue |
            Should -Be 1
        Should -Invoke Write-TelemetryLine -Times 1 -ParameterFilter { $Text -like 'No telemetry backups found*' }
    }
    It 'reports nothing to do when state already matches' {
        $t = Get-TelemetryTarget
        $doc = New-TelemetryBackupDocument -State (New-CompliantState -Targets $t) -Options $t.options -HostLabel 'H' -CreatedUtc (Get-Date)
        $script:BackupObj = (ConvertTo-Json -InputObject $doc -Depth 8) | ConvertFrom-Json
        Mock Read-TelemetryBackupFile { $script:BackupObj }
        Mock Get-TelemetryState { New-CompliantState -Targets $t }
        Mock Invoke-TelemetryChange {}
        Invoke-TelemetryRevert -BackupFile 'x.json' -Cmdlet (New-FakeCmdlet $true) | Should -Be 0
        Should -Invoke Invoke-TelemetryChange -Times 0
    }
}

Describe 'Invoke-WindanalTelemetry (modes)' {
    BeforeEach {
        Mock Write-TelemetryLine {}
        Mock Get-TelemetryState { throw 'must not read state' }
        Mock Invoke-TelemetryChange { throw 'must not change anything' }
        Mock Write-TelemetryBackupFile { throw 'must not write a backup' }
    }
    It '-ShowPlan exits 0 unelevated without reading or changing anything' {
        Mock Test-WindanalAdmin { $false }
        Invoke-WindanalTelemetry -Cmdlet (New-FakeCmdlet) -ShowPlan | Should -Be 0
        Should -Invoke Get-TelemetryState -Times 0
        Should -Invoke Test-WindanalAdmin -Times 0
        Should -Invoke Write-TelemetryLine -Times 1 -ParameterFilter { $Text -like '*Sysmon*' }
    }
    It 'refuses with a clear error and non-zero exit when not elevated' {
        Mock Test-WindanalAdmin { $false }
        $code = Invoke-WindanalTelemetry -Cmdlet (New-FakeCmdlet) -BackupDir 'C:\fake' -ErrorVariable ev -ErrorAction SilentlyContinue
        $code | Should -Be 1
        ($ev | Out-String) | Should -Match 'elevated'
        Should -Invoke Get-TelemetryState -Times 0
    }
    It 'refuses -Revert when not elevated' {
        Mock Test-WindanalAdmin { $false }
        Invoke-WindanalTelemetry -Cmdlet (New-FakeCmdlet) -RevertFile 'x.json' -ErrorAction SilentlyContinue | Should -Be 1
    }
}

Describe 'Script entry point (child process)' {
    It '-ShowPlan runs unelevated end to end and exits 0' {
        $out = & pwsh -NoProfile -File $script:ScriptPath -ShowPlan 2>&1 | Out-String
        $LASTEXITCODE | Should -Be 0
        $out | Should -Match 'Microsoft-Windows-DNS-Client/Operational'
        $out | Should -Match '0CCE9215-69AE-11D9-BED3-505054503030'
        $out | Should -Match 'Sysmon'
    }
    It '-ShowPlan -IncludeWfp -LogAllowedFirewall lists the optional settings' {
        $out = & pwsh -NoProfile -File $script:ScriptPath -ShowPlan -IncludeWfp -LogAllowedFirewall 2>&1 | Out-String
        $out | Should -Match '0CCE9226'
        $out | Should -Match 'LogAllowed = True'
    }
    It 'refuses to run non-elevated with a non-zero exit code' -Skip:([Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        $out = & pwsh -NoProfile -File $script:ScriptPath -WhatIf 2>&1 | Out-String
        $LASTEXITCODE | Should -Not -Be 0
        $out | Should -Match 'elevated'
    }
}
