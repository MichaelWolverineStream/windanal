<#
.SYNOPSIS
    windanal collector: gathers Windows event logs, point-in-time snapshots and (elevated) SRUM/prefetch into a collection folder.

.DESCRIPTION
    Writes output\<HOST>_<yyyyMMdd-HHmmss>\ with manifest.json, collector.log, events\*.jsonl, snapshot\*.json and srum\.
    The format is specified in docs\data-schema.md section 1 and schema\collection.schema.json.
    Runs on PowerShell 7 and Windows PowerShell 5.1. Run elevated for the Security log, SRUM, prefetch,
    WMI subscriptions, audit policy and scheduled-task XML; unelevated runs collect everything readable.

.PARAMETER Days
    Look-back window in days (default 30). Ignored when -Start is given.

.PARAMETER Start
    Window start (local time unless the DateTime has Kind Utc).

.PARAMETER End
    Window end (default: now).

.PARAMETER OutDir
    Parent folder for collection folders (default: <repo>\output next to this script's folder).

.PARAMETER EvtxPath
    .evtx files or folders of .evtx files (e.g. from other hosts). Snapshots and elevated extras are skipped.
    Without -Days/-Start/-End the window is derived from the files.

.PARAMETER Channels
    Channel names/wildcards that replace the default channel set (all Administrative + Operational channels).

.PARAMETER NoMessage
    Do not render event messages (faster, smaller).

.PARAMETER MaxEventsPerChannel
    Cap per channel (oldest events in the window are kept); 0 = unlimited.

.PARAMETER SkipSnapshots
    Skip all point-in-time snapshots.

.PARAMETER IncludePsHistory
    Also collect PSReadLine history (opt-in; may contain secrets).

.EXAMPLE
    pwsh -NoProfile -File .\collector\Invoke-WindanalCollect.ps1 -Days 30
#>
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingWriteHost', '', Justification = 'Interactive end-of-run summary')]
[CmdletBinding()]
param(
    [double]$Days = 30,
    [datetime]$Start,
    [datetime]$End,
    [string]$OutDir,
    [string[]]$EvtxPath,
    [string[]]$Channels,
    [switch]$NoMessage,
    [int]$MaxEventsPerChannel = 0,
    [switch]$SkipSnapshots,
    [switch]$IncludePsHistory
)

$ErrorActionPreference = 'Continue'
$scriptStart = Get-Date
$collectorVersion = '0.1.0'
$libDir = Join-Path $PSScriptRoot 'lib'
foreach ($lib in @('Common.ps1', 'Events.ps1', 'Snapshots.ps1', 'Elevated.ps1')) { . (Join-Path $libDir $lib) }

$exitCode = 0
$runDir = $null
try {
    Initialize-WaHelper

    # ------------------------------------------------------------ parameters / window
    # `pwsh -File x.ps1 -Channels a,b` delivers one string "a,b": split it (channel names never contain commas).
    if ($Channels) { $Channels = @($Channels | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim().Trim("'").Trim('"') } | Where-Object { $_ }) }
    if ($EvtxPath) {
        $EvtxPath = @($EvtxPath | ForEach-Object {
                if ((Test-Path -LiteralPath $_) -or $_ -notmatch ',') { $_ } else { $_ -split ',' | ForEach-Object { $_.Trim().Trim("'").Trim('"') } }
            } | Where-Object { $_ })
    }
    $evtxMode = [bool]($EvtxPath -and $EvtxPath.Count -gt 0)
    $nowUtc = [datetime]::UtcNow
    $window = @{ StartUtc = $null; EndUtc = $null; Days = $null; Auto = $false }
    $explicitWindow = ($PSBoundParameters.ContainsKey('Days') -or $PSBoundParameters.ContainsKey('Start') -or $PSBoundParameters.ContainsKey('End'))
    if ($PSBoundParameters.ContainsKey('End')) { $window.EndUtc = $End.ToUniversalTime() } else { $window.EndUtc = $nowUtc }
    if ($PSBoundParameters.ContainsKey('Start')) { $window.StartUtc = $Start.ToUniversalTime() }
    else { $window.StartUtc = $window.EndUtc.AddDays(-$Days) }
    if ($window.StartUtc -ge $window.EndUtc) { throw 'The window start must be earlier than the window end.' }
    $window.Days = [math]::Round(($window.EndUtc - $window.StartUtc).TotalDays, 6)
    if ($evtxMode -and -not $explicitWindow) { $window.Auto = $true }
    if ($Days -le 0) { throw '-Days must be greater than 0.' }

    $repoRoot = Split-Path -Parent $PSScriptRoot
    if ([string]::IsNullOrWhiteSpace($OutDir)) { $OutDir = Join-Path $repoRoot 'output' }
    elseif (-not [System.IO.Path]::IsPathRooted($OutDir)) { $OutDir = Join-Path (Get-Location).ProviderPath $OutDir }
    $OutDir = [System.IO.Path]::GetFullPath($OutDir)

    $script:WaElevated = Test-WaElevated
    $hostName = $env:COMPUTERNAME
    $script:WaHostName = $hostName
    $runName = '{0}_{1}' -f $hostName, $scriptStart.ToString('yyyyMMdd-HHmmss', $script:WaInv)
    $runDir = New-WaRunDirectory -OutDir $OutDir -RunName $runName -Elevated ([bool]$script:WaElevated)
    $script:WaLogPath = Join-Path $runDir 'collector.log'
    $includeMessage = -not $NoMessage.IsPresent

    Write-WaLog ("windanal collector {0} on PowerShell {1} ({2}), elevated={3}" -f $collectorVersion, $PSVersionTable.PSVersion, $PSVersionTable.PSEdition, $script:WaElevated)
    Write-WaLog ("output: {0}" -f $runDir)
    if (-not $evtxMode) {
        Write-WaLog ("window: {0} .. {1} ({2} days)" -f (Format-WaUtc $window.StartUtc), (Format-WaUtc $window.EndUtc), $window.Days)
    }
    if (-not $script:WaElevated -and -not $evtxMode) {
        Write-WaLog 'not elevated: Security log, SRUM, audit policy and scheduled-task XML will be unavailable (status denied).' -Level WARN
    }

    # ------------------------------------------------------------ host info
    $os = $null; $cs = $null
    try { $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop } catch { Add-WaError 'host' 'Win32_OperatingSystem' (Get-WaErrorMessage $_) }
    try { $cs = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop } catch { Add-WaError 'host' 'Win32_ComputerSystem' (Get-WaErrorMessage $_) }
    $ubr = Get-WaRegValue 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' 'UBR'
    $osBuild = $null
    if ($os) { $osBuild = [string]$os.BuildNumber; if ($null -ne $ubr) { $osBuild = '{0}.{1}' -f $os.BuildNumber, $ubr } }
    $fqdn = $null; $domain = $null; $joined = $null
    if ($cs) {
        $joined = [bool]$cs.PartOfDomain
        if ($joined) { $domain = [string]$cs.Domain }
        $dnsHost = [string]$cs.DNSHostName
        if ($dnsHost) { if ($joined -and $cs.Domain) { $fqdn = ('{0}.{1}' -f $dnsHost, $cs.Domain).ToLowerInvariant() } else { $fqdn = $dnsHost } }
    }
    $tz = [System.TimeZoneInfo]::Local
    $hostInfo = [ordered]@{
        name          = $hostName
        fqdn          = $fqdn
        os_caption    = $(if ($os) { ConvertTo-WaNullIfEmpty $os.Caption } else { $null })
        os_version    = $(if ($os) { ConvertTo-WaNullIfEmpty $os.Version } else { $null })
        os_build      = $osBuild
        domain        = $domain
        domain_joined = $joined
    }
    $tzInfo = [ordered]@{
        id                         = $tz.Id
        display                    = ConvertTo-WaNullIfEmpty $tz.DisplayName
        base_utc_offset_minutes    = [int]$tz.BaseUtcOffset.TotalMinutes
        current_utc_offset_minutes = [int]$tz.GetUtcOffset([datetime]::UtcNow).TotalMinutes
        supports_dst               = [bool]$tz.SupportsDaylightSavingTime
    }
    if ($evtxMode) { Write-WaLog 'evtx mode: ts_local and manifest host/timezone describe the COLLECTING machine, not the machine the logs came from.' }

    # ------------------------------------------------------------ events
    Write-WaLog 'collecting events'
    $eventsSw = [System.Diagnostics.Stopwatch]::StartNew()
    $channelEntries = Invoke-WaEventCollection -RunDir $runDir -Channels $Channels -EvtxPath $EvtxPath `
        -IncludeMessage $includeMessage -MaxEvents $MaxEventsPerChannel -Window $window
    Write-WaLog ("events done in {0:N1}s" -f $eventsSw.Elapsed.TotalSeconds)

    # ------------------------------------------------------------ snapshots
    $skipReason = $null
    if ($evtxMode) { $skipReason = 'skipped in -EvtxPath mode' }
    elseif ($SkipSnapshots) { $skipReason = 'skipped by -SkipSnapshots' }
    if ($skipReason) { Write-WaLog ("snapshots: {0}" -f $skipReason) } else { Write-WaLog 'collecting snapshots' }
    $snapSw = [System.Diagnostics.Stopwatch]::StartNew()
    Invoke-WaSnapshotSet -RunDir $runDir -SkipReason $skipReason -IncludePsHistory $IncludePsHistory.IsPresent
    Write-WaLog ("snapshots done in {0:N1}s" -f $snapSw.Elapsed.TotalSeconds)

    # ------------------------------------------------------------ SRUM + telemetry
    if ($evtxMode) {
        $srum = [ordered]@{ status = 'skipped'; path = $null; recovered = $null; error = 'skipped in -EvtxPath mode' }
    } else {
        Write-WaLog 'collecting SRUM'
        $srum = Invoke-WaSrumCopy -RunDir $runDir
    }
    $telemetry = Get-WaTelemetry -ChannelEntries $channelEntries -LiveMode (-not $evtxMode) -SrumResult $srum

    # ------------------------------------------------------------ windanal's own earlier runs (live logs only)
    $history = [ordered]@{ collections = @(); telemetry = @() }
    if (-not $evtxMode) {
        $history = Get-WaWindanalHistory -OutDir $OutDir -TelemetryDir (Join-Path $repoRoot 'output\telemetry') -ExcludeRunDir $runDir
    }

    # ------------------------------------------------------------ manifest
    $duration = [math]::Round(((Get-Date) - $scriptStart).TotalSeconds, 2)
    $snapEntries = @()
    foreach ($nm in $script:WaSnapshotNames) {
        foreach ($e in $script:WaSnapshotEntries) { if ($e.name -eq $nm) { $snapEntries += $e } }
    }
    $manifest = [ordered]@{
        schema_version   = 1
        collector        = [ordered]@{ name = 'windanal-collector'; version = $collectorVersion; ps_version = $PSVersionTable.PSVersion.ToString(); ps_edition = [string]$PSVersionTable.PSEdition; pid = $PID; repo_root = $repoRoot }
        host             = $hostInfo
        timezone         = $tzInfo
        collected_utc    = (Format-WaUtc $scriptStart)
        window           = [ordered]@{ start_utc = (Format-WaUtc $window.StartUtc); end_utc = (Format-WaUtc $window.EndUtc); days = [double]$window.Days }
        mode             = [ordered]@{ elevated = [bool]$script:WaElevated; source = $(if ($evtxMode) { 'evtx' } else { 'live' }); evtx_paths = [object[]]@(if ($evtxMode) { $EvtxPath | ForEach-Object { [string]$_ } }) }
        options          = [ordered]@{
            include_message        = $includeMessage
            max_events_per_channel = $(if ($MaxEventsPerChannel -gt 0) { $MaxEventsPerChannel } else { $null })
            skip_snapshots         = [bool]$SkipSnapshots
            include_ps_history     = [bool]$IncludePsHistory
        }
        channels         = $channelEntries.ToArray()
        telemetry        = $telemetry
        snapshots        = [object[]]$snapEntries
        errors           = $script:WaErrors.ToArray()
        duration_seconds = $duration
        history          = $history
    }
    Write-WaJsonFile -Path (Join-Path $runDir 'manifest.json') -Object $manifest

    # ------------------------------------------------------------ summary
    $counts = @{}
    $totalEvents = 0
    foreach ($c in $channelEntries) {
        if (-not $counts.ContainsKey($c.status)) { $counts[$c.status] = 0 }
        $counts[$c.status]++
        $totalEvents += [int]$c.events_in_window
    }
    $statusText = (($counts.Keys | Sort-Object | ForEach-Object { '{0}={1}' -f $_, $counts[$_] }) -join ', ')
    Write-WaLog ("done: {0} events in {1} channels ({2}); {3} non-fatal error(s); {4:N1}s" -f $totalEvents, $channelEntries.Count, $statusText, $script:WaErrors.Count, $duration)

    # last step: make everything readable for the unelevated analyzer
    Reset-WaAcl -RunDir $runDir

    Write-Host ''
    Write-Host ("windanal collection complete: {0}" -f $runDir)
    Write-Host ("  events    : {0} in {1} channels ({2})" -f $totalEvents, $channelEntries.Count, $statusText)
    $snapOk = @($snapEntries | Where-Object { $_.status -eq 'ok' }).Count
    Write-Host ("  snapshots : {0} ok of {1}" -f $snapOk, $snapEntries.Count)
    Write-Host ("  elevated  : {0}; non-fatal errors: {1}; duration: {2:N1}s" -f $script:WaElevated, $script:WaErrors.Count, $duration)
} catch {
    $exitCode = 1
    $msg = Get-WaErrorMessage $_
    Write-WaLog ("FATAL: {0}" -f $msg) -Level ERROR
    if ($_.ScriptStackTrace) { Write-WaLog $_.ScriptStackTrace -Level ERROR -NoConsole }
    # An elevated run folder starts admin-only; open it up even after a failure so collector.log can be read.
    if ($runDir -and (Test-Path -LiteralPath $runDir)) { try { Reset-WaAcl -RunDir $runDir } catch { Write-WaLog ("acl reset failed: {0}" -f $_) -Level WARN } }
}
exit $exitCode
