# windanal collector - telemetry state and elevated-only extras (SRUM, prefetch, WMI subscriptions, audit policy).
# Everything here is written defensively: every step is logged and failures are recorded, never thrown.

function Get-WaSnapPrefetch {
    $dir = Join-Path $env:SystemRoot 'Prefetch'
    # EnumerateFiles throws UnauthorizedAccessException when the folder is not readable (Get-ChildItem would return nothing silently)
    $files = @([System.IO.Directory]::EnumerateFiles($dir, '*.pf') | ForEach-Object { New-Object System.IO.FileInfo($_) })
    foreach ($f in $files) {
        $exe = $null; $hash = $null
        if ($f.Name -match '^(?<e>.+)-(?<h>[0-9A-Fa-f]{8})\.pf$') { $exe = $Matches['e']; $hash = $Matches['h'].ToUpperInvariant() }
        else { $exe = [System.IO.Path]::GetFileNameWithoutExtension($f.Name) }
        [ordered]@{
            file         = $f.Name
            executable   = $exe
            hash         = $hash
            created_utc  = Format-WaUtc $f.CreationTimeUtc
            modified_utc = Format-WaUtc $f.LastWriteTimeUtc
            size         = [int64]$f.Length
        }
    }
}

function Get-WaSnapWmiSubscription {
    $ns = 'root\subscription'
    foreach ($f in @(Get-CimInstance -Namespace $ns -ClassName '__EventFilter' -ErrorAction Stop)) {
        [ordered]@{
            kind = 'filter'; name = (ConvertTo-WaNullIfEmpty $f.Name); class = '__EventFilter'
            query = (ConvertTo-WaNullIfEmpty $f.Query); command = $null; consumer = $null; filter = $null
        }
    }
    foreach ($c in @(Get-CimInstance -Namespace $ns -ClassName '__EventConsumer' -ErrorAction Stop)) {
        $cls = $null
        try { $cls = $c.CimClass.CimClassName } catch { $cls = $null }
        $cmd = $null
        foreach ($prop in @('CommandLineTemplate', 'ExecutablePath', 'ScriptFileName', 'ScriptText', 'Filename', 'Name')) {
            if ($c.PSObject.Properties[$prop] -and $c.$prop) {
                if ($prop -eq 'Name') { continue }
                $cmd = [string]$c.$prop
                break
            }
        }
        [ordered]@{
            kind = 'consumer'; name = (ConvertTo-WaNullIfEmpty $c.Name); class = $cls
            query = $null; command = (ConvertTo-WaNullIfEmpty $cmd); consumer = $null; filter = $null
        }
    }
    foreach ($b in @(Get-CimInstance -Namespace $ns -ClassName '__FilterToConsumerBinding' -ErrorAction Stop)) {
        $cons = $null; $filt = $null
        try { $cons = [string]$b.Consumer.ToString() } catch { $cons = $null }
        try { $filt = [string]$b.Filter.ToString() } catch { $filt = $null }
        [ordered]@{
            kind = 'binding'; name = $null; class = '__FilterToConsumerBinding'
            query = $null; command = $null; consumer = (ConvertTo-WaNullIfEmpty $cons); filter = (ConvertTo-WaNullIfEmpty $filt)
        }
    }
}

function Get-WaAuditPolicy {
    # elevated only; returns array or $null
    $r = Invoke-WaNative -FilePath 'auditpol.exe' -Arguments @('/get', '/category:*', '/r')
    if ($r.exit_code -ne 0) {
        Add-WaError 'audit_policy' 'auditpol' ('auditpol exit code {0}: {1}' -f $r.exit_code, (($r.output | Select-Object -First 2) -join ' '))
        return $null
    }
    $rows = @($r.output | Where-Object { $_ -and $_.Trim() } | ConvertFrom-Csv -Header 'machine', 'target', 'subcategory', 'guid', 'inclusion', 'exclusion')
    if ($rows.Count -le 1) { return $null }
    # Locale-independent numeric setting (0 none, 1 success, 2 failure, 3 both) from `auditpol /backup`;
    # the inclusion text above is localized. Best effort: setting_value stays null if this fails.
    $values = @{}
    $tmp = Join-Path ([IO.Path]::GetTempPath()) ('windanal-auditpol-{0}.csv' -f [guid]::NewGuid().ToString('N'))
    try {
        $b = Invoke-WaNative -FilePath 'auditpol.exe' -Arguments @('/backup', "/file:$tmp")
        if ($b.exit_code -eq 0 -and (Test-Path -LiteralPath $tmp)) {
            $brows = @(Get-Content -LiteralPath $tmp | Where-Object { $_ -and $_.Trim() } |
                    ConvertFrom-Csv -Header 'machine', 'target', 'subcategory', 'guid', 'inclusion', 'exclusion', 'value')
            foreach ($br in $brows) {
                if ($br.guid -match '^\{[0-9A-Fa-f-]{36}\}$' -and "$($br.value)" -match '^\s*[0-3]\s*$') {
                    $values[$br.guid.ToUpperInvariant()] = [int]("$($br.value)".Trim())
                }
            }
        }
    }
    catch { Add-WaError 'audit_policy' 'auditpol /backup' (Get-WaErrorMessage $_) }
    finally { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue }
    $list = @()
    foreach ($row in ($rows | Select-Object -Skip 1)) {
        if (-not $row.subcategory) { continue }
        $g = ConvertTo-WaNullIfEmpty $row.guid
        $sv = $null
        if ($g -and $values.ContainsKey($g.ToUpperInvariant())) { $sv = $values[$g.ToUpperInvariant()] }
        $list += [ordered]@{
            subcategory       = [string]$row.subcategory
            guid              = $g
            inclusion_setting = [string]$row.inclusion
            setting_value     = $sv
        }
    }
    return , $list
}

function Get-WaEsentutlState {
    param([string]$File)
    $r = Invoke-WaNative -FilePath 'esentutl.exe' -Arguments @('/mh', $File)
    $text = ($r.output -join "`n")
    $state = $null
    if ($text -match '(?im)^\s*State:\s*(.+?)\s*$') { $state = $Matches[1] }
    return @{ exit_code = $r.exit_code; state = $state; dirty = ($null -ne $state -and $state -match '(?i)dirty'); clean = ($null -ne $state -and $state -match '(?i)clean') }
}

function Invoke-WaSrumCopy {
    # Returns the telemetry.srum object. Never touches the original SRUM database; recovery runs on the copy only.
    param([string]$RunDir)
    $res = [ordered]@{ status = 'skipped'; path = $null; recovered = $null; error = $null }
    if (-not $script:WaElevated) {
        $res.status = 'denied'
        $res.error = 'requires an elevated (administrator) session'
        Write-WaLog 'srum: skipped, not elevated' -NoConsole
        return $res
    }
    try {
        $srcDir = Join-Path $env:SystemRoot 'System32\sru'
        $dst = Join-Path $RunDir 'srum'
        if (-not (Test-Path -LiteralPath $dst)) { New-Item -ItemType Directory -Path $dst -Force | Out-Null }
        $srcDb = Join-Path $srcDir 'SRUDB.dat'
        if (-not (Test-Path -LiteralPath $srcDb)) {
            $res.status = 'error'; $res.error = 'SRUDB.dat not found'
            Add-WaError 'srum' $srcDb $res.error
            return $res
        }
        $dstDb = Join-Path $dst 'SRUDB.dat'
        Write-WaLog 'srum: copying SRUDB.dat via esentutl /y /vss'
        $r = Invoke-WaNative -FilePath 'esentutl.exe' -Arguments @('/y', $srcDb, '/vss', '/d', $dstDb)
        Write-WaLog ('srum: esentutl exit {0}: {1}' -f $r.exit_code, (($r.output | Where-Object { $_ } | Select-Object -Last 3) -join ' | ')) -NoConsole
        if ($r.exit_code -ne 0 -or -not (Test-Path -LiteralPath $dstDb)) {
            $msg = 'esentutl /y /vss failed (exit {0}): {1}' -f $r.exit_code, (($r.output | Where-Object { $_ } | Select-Object -Last 3) -join ' | ')
            if ($msg -match '(?i)access|denied|privilege') { $res.status = 'denied' } else { $res.status = 'error' }
            $res.error = $msg
            Add-WaError 'srum' $srcDb $msg
            return $res
        }
        $res.status = 'copied'
        $res.path = 'srum/SRUDB.dat'

        # companion files (transaction logs + checkpoint) so the copy can be recovered
        $companions = @()
        try {
            $companions = @(Get-ChildItem -LiteralPath $srcDir -File -Force -ErrorAction Stop | Where-Object { $_.Name -like 'SRU*.log' -or $_.Name -ieq 'SRU.chk' })
        } catch { Add-WaError 'srum' $srcDir ('cannot list companion files: ' + (Get-WaErrorMessage $_)) }
        $logCount = 0
        foreach ($f in $companions) {
            $cr = Invoke-WaNative -FilePath 'esentutl.exe' -Arguments @('/y', $f.FullName, '/vss', '/d', (Join-Path $dst $f.Name))
            if ($cr.exit_code -eq 0) {
                if ($f.Name -like '*.log') { $logCount++ }
            } else {
                Add-WaError 'srum' $f.FullName ('companion copy failed (exit {0})' -f $cr.exit_code)
            }
        }
        Write-WaLog ('srum: copied {0} companion file(s), {1} log(s)' -f $companions.Count, $logCount) -NoConsole

        $st = Get-WaEsentutlState -File $dstDb
        Write-WaLog ('srum: database state: {0}' -f $st.state) -NoConsole
        if ($st.dirty) {
            if ($logCount -gt 0) {
                Write-WaLog 'srum: database is dirty, attempting recovery on the copy'
                $rr = Invoke-WaNative -FilePath 'esentutl.exe' -Arguments @('/r', 'sru', "/l$dst", "/s$dst", '/i', "/d$dst") -WorkingDirectory $dst
                Write-WaLog ('srum: recovery exit {0}: {1}' -f $rr.exit_code, (($rr.output | Where-Object { $_ } | Select-Object -Last 3) -join ' | ')) -NoConsole
                $st2 = Get-WaEsentutlState -File $dstDb
                $res.recovered = [bool]($rr.exit_code -eq 0 -and $st2.clean)
                if (-not $res.recovered) { Add-WaError 'srum' $dstDb ('recovery did not produce a clean database (state: {0}); tables may be partially readable' -f $st2.state) }
            } else {
                $res.recovered = $false
                Add-WaError 'srum' $dstDb 'database is dirty but no transaction logs could be copied; recovery not possible'
            }
        } elseif ($st.clean) {
            $res.recovered = $null
        } else {
            Write-WaLog 'srum: could not determine database state (localized esentutl output?), recovery not attempted' -Level WARN -NoConsole
        }
    } catch {
        $res.status = 'error'
        $res.error = Get-WaErrorMessage $_
        if (Test-WaDenied $_) { $res.status = 'denied' }
        Add-WaError 'srum' $null $res.error
    }
    return $res
}

function Get-WaSysmonInfo {
    param($ChannelEntries)
    $svc = $null
    try { $svc = @(Get-Service -Name 'Sysmon*' -ErrorAction SilentlyContinue) | Select-Object -First 1 } catch { $svc = $null }
    $readable = $null
    $sys = $null
    foreach ($e in $ChannelEntries) { if ($e.name -eq 'Microsoft-Windows-Sysmon/Operational') { $sys = $e } }
    if ($sys) { $readable = ($sys.status -in @('collected', 'empty', 'disabled')) }
    elseif ($svc) { $readable = $false }
    return [ordered]@{
        installed        = [bool]($null -ne $svc)
        service          = $(if ($svc) { [string]$svc.Name } else { $null })
        channel_readable = $readable
    }
}

function Get-WaTelemetry {
    param($ChannelEntries, [bool]$LiveMode, $SrumResult)
    $t = [ordered]@{
        audit_policy             = $null
        process_cmdline_auditing = $null
        script_block_logging     = $null
        firewall_logging         = $null
        sysmon                   = [ordered]@{ installed = $false; service = $null; channel_readable = $null }
        srum                     = $SrumResult
        prefetch                 = [ordered]@{ status = 'skipped'; enabled = $null; error = $null }
    }
    if (-not $LiveMode) { return $t }

    if ($script:WaElevated) {
        try { $t.audit_policy = Get-WaAuditPolicy } catch { Add-WaError 'audit_policy' 'auditpol' (Get-WaErrorMessage $_) }
    }
    $cmd = Get-WaRegValue 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit' 'ProcessCreationIncludeCmdLine_Enabled'
    $t.process_cmdline_auditing = [bool]($null -ne $cmd -and [int]$cmd -eq 1)
    $sbl = Get-WaRegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' 'EnableScriptBlockLogging'
    $t.script_block_logging = [bool]($null -ne $sbl -and [int]$sbl -eq 1)

    try {
        $profiles = Get-WaSnapFirewallProfile
        $t.firewall_logging = [object[]]@(foreach ($p in $profiles) {
                [ordered]@{ profile = $p.name; enabled = $p.enabled; log_allowed = $p.log_allowed; log_blocked = $p.log_blocked; log_file = $p.log_file; log_max_kb = $p.log_max_kb }
            })
    } catch { Add-WaError 'telemetry' 'firewall_logging' (Get-WaErrorMessage $_) }

    try { $t.sysmon = Get-WaSysmonInfo -ChannelEntries $ChannelEntries } catch { Add-WaError 'telemetry' 'sysmon' (Get-WaErrorMessage $_) }

    $pfEnabled = $null
    $pfv = Get-WaRegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PrefetchParameters' 'EnablePrefetcher'
    if ($null -ne $pfv) { $pfEnabled = ([int]$pfv -gt 0) }
    $pr = $script:WaSnapResults['prefetch']
    $pfStatus = 'skipped'; $pfErr = $null
    if ($pr) { $pfStatus = $pr.status; $pfErr = $pr.error }
    $t.prefetch = [ordered]@{ status = $pfStatus; enabled = $pfEnabled; error = $pfErr }
    return $t
}

function Reset-WaAcl {
    # Elevated runs: let the unelevated analyzer read everything (reset to inherited permissions).
    [CmdletBinding(SupportsShouldProcess = $true)]
    param([string]$RunDir)
    if (-not $script:WaElevated) { return }
    if (-not $PSCmdlet.ShouldProcess($RunDir, 'icacls /reset')) { return }
    # The folder was created admin-only, so nothing else should have put links in it. If something did, do not
    # let an elevated recursive ACL reset follow them out of the run folder.
    $links = @(Get-ChildItem -LiteralPath $RunDir -Recurse -Force -Attributes ReparsePoint -ErrorAction SilentlyContinue)
    if ($links.Count -gt 0 -or (Test-WaLinkPath $RunDir)) {
        $msg = ('{0} junction(s)/link(s) inside the run folder (first: {1}); permissions NOT reset. Inspect the folder from an elevated shell.' -f
            $links.Count, $(if ($links.Count) { $links[0].FullName } else { $RunDir }))
        Add-WaError 'acl' $RunDir $msg
        Write-WaLog $msg -Level WARN
        return
    }
    # /L: act on a link itself, never on its target (defence in depth; the scan above should find none).
    $r = Invoke-WaNative -FilePath 'icacls.exe' -Arguments @($RunDir, '/reset', '/T', '/C', '/L', '/Q')
    Write-WaLog ('icacls /reset exit {0}' -f $r.exit_code) -NoConsole
    if ($r.exit_code -ne 0) { Add-WaError 'acl' $RunDir ('icacls /reset failed (exit {0}): {1}' -f $r.exit_code, (($r.output | Select-Object -Last 2) -join ' | ')) }
}
