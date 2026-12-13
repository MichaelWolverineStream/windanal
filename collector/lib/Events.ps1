# windanal collector - event log collection (live channels and .evtx files).

$script:WaEvtxNs = 'System.Diagnostics.Eventing.Reader'

function Get-WaIsoForQuery {
    param([datetime]$Utc)
    return $Utc.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'", $script:WaInv)
}

function Get-WaEmptyChannelEntry {
    param([string]$Name)
    return [ordered]@{
        name               = $Name
        file               = $null
        status             = 'error'
        enabled            = $null
        log_type           = $null
        max_size_bytes     = $null
        record_count_total = $null
        events_in_window   = 0
        truncated          = $false
        oldest_utc         = $null
        newest_utc         = $null
        error              = $null
    }
}

function Get-WaLogBoundary {
    # Reads one record forward (oldest) or reverse (newest). Returns @{ time = [datetime] utc; logname = string } or $null.
    param([string]$Path, $PathType, [bool]$Reverse)
    $q = New-Object "$($script:WaEvtxNs).EventLogQuery" -ArgumentList $Path, $PathType
    if ($Reverse) { $q.ReverseDirection = $true }
    $r = New-Object "$($script:WaEvtxNs).EventLogReader" -ArgumentList $q
    try {
        $rec = $r.ReadEvent()
        if ($null -eq $rec) { return $null }
        try {
            $t = $rec.TimeCreated
            $ln = $rec.LogName
            if ($null -eq $t) { return $null }
            return @{ time = $t.ToUniversalTime(); logname = $ln }
        } finally { $rec.Dispose() }
    } finally { $r.Dispose() }
}

function Get-WaTarget {
    # Phase A: enumerate channels (live) or files (evtx) and probe retention. Returns list of target objects.
    param([string[]]$Channels, [string[]]$EvtxPath)
    $targets = New-Object System.Collections.Generic.List[object]
    $entries = New-Object 'System.Collections.Generic.Dictionary[string,object]' ([System.StringComparer]::OrdinalIgnoreCase)
    $ptLog = [System.Diagnostics.Eventing.Reader.PathType]::LogName
    $ptFile = [System.Diagnostics.Eventing.Reader.PathType]::FilePath
    $session = [System.Diagnostics.Eventing.Reader.EventLogSession]::GlobalSession

    if ($EvtxPath -and $EvtxPath.Count -gt 0) {
        $files = New-Object System.Collections.Generic.List[string]
        foreach ($p in $EvtxPath) {
            if (Test-Path -LiteralPath $p -PathType Container) {
                foreach ($f in (Get-ChildItem -LiteralPath $p -Filter '*.evtx' -File -Recurse)) { $files.Add($f.FullName) }
            } elseif (Test-Path -LiteralPath $p -PathType Leaf) {
                $files.Add((Resolve-Path -LiteralPath $p).ProviderPath)
            } else {
                Add-WaError 'evtx' $p 'path not found'
            }
        }
        Write-WaLog ("evtx mode: {0} file(s)" -f $files.Count)
        foreach ($file in $files) {
            $guess = ([System.IO.Path]::GetFileNameWithoutExtension($file)) -replace '%4', '/'
            $err = $null
            $first = $null; $last = $null; $count = $null
            try {
                $first = Get-WaLogBoundary -Path $file -PathType $ptFile -Reverse $false
                $last = Get-WaLogBoundary -Path $file -PathType $ptFile -Reverse $true
            } catch { $err = $_ }
            try { $count = $session.GetLogInformation($file, $ptFile).RecordCount } catch { Write-Verbose "no log info for $file" }
            $name = $guess
            if ($first -and $first.logname) { $name = $first.logname }
            $entry = $null
            if ($entries.ContainsKey($name)) { $entry = $entries[$name] }
            else { $entry = Get-WaEmptyChannelEntry $name; $entries[$name] = $entry }
            if ($null -ne $count) { $entry.record_count_total = [long]$(if ($null -ne $entry.record_count_total) { $entry.record_count_total } else { 0 }) + [long]$count }
            if ($first) {
                $o = Format-WaUtc $first.time
                if ($null -eq $entry.oldest_utc -or $o -lt $entry.oldest_utc) { $entry.oldest_utc = $o }
            }
            if ($last) {
                $n = Format-WaUtc $last.time
                if ($null -eq $entry.newest_utc -or $n -gt $entry.newest_utc) { $entry.newest_utc = $n }
            }
            $targets.Add([pscustomobject]@{ Entry = $entry; Path = $file; PathType = $ptFile; ProbeError = $err; Selected = $true; First = $first; Last = $last })
        }
        return , $targets
    }

    # Live mode
    $names = @($session.GetLogNames() | Sort-Object)
    Write-WaLog ("live mode: {0} channels registered" -f $names.Count)
    $patterns = @()
    if ($Channels) { $patterns = @($Channels) }
    $matchedPatterns = @{}
    foreach ($name in $names) {
        $cfg = $null; $cfgErr = $null
        try { $cfg = New-Object "$($script:WaEvtxNs).EventLogConfiguration" -ArgumentList $name } catch { $cfgErr = $_ }
        $logType = $null
        if ($cfg) { $logType = $cfg.LogType.ToString() }
        $selected = $false
        if ($patterns.Count -gt 0) {
            foreach ($pat in $patterns) {
                if ($name -like $pat) { $selected = $true; $matchedPatterns[$pat] = $true }
            }
            # not selected channels are still listed (as skipped) when they would normally be considered
            if (-not $selected -and $logType -and $logType -ne 'Administrative' -and $logType -ne 'Operational') { if ($cfg) { $cfg.Dispose() }; continue }
        } else {
            if ($logType -and $logType -ne 'Administrative' -and $logType -ne 'Operational') { if ($cfg) { $cfg.Dispose() }; continue }
            $selected = $true
        }
        $entry = Get-WaEmptyChannelEntry $name
        $entries[$name] = $entry
        $entry.log_type = $logType
        if ($cfg) {
            try { $entry.enabled = [bool]$cfg.IsEnabled } catch { Write-Verbose "IsEnabled: $_" }
            try { $entry.max_size_bytes = [long]$cfg.MaximumSizeInBytes } catch { Write-Verbose "MaximumSizeInBytes: $_" }
            $cfg.Dispose()
        }
        $target = [pscustomobject]@{ Entry = $entry; Path = $name; PathType = $ptLog; ProbeError = $cfgErr; Selected = $selected; First = $null; Last = $null }
        if (-not $selected) {
            $entry.status = 'skipped'
            $targets.Add($target)
            continue
        }
        try {
            $info = $session.GetLogInformation($name, $ptLog)
            if ($null -ne $info.RecordCount) { $entry.record_count_total = [long]$info.RecordCount }
        } catch { if (-not $target.ProbeError) { $target.ProbeError = $_ } }
        try {
            $target.First = Get-WaLogBoundary -Path $name -PathType $ptLog -Reverse $false
            $target.Last = Get-WaLogBoundary -Path $name -PathType $ptLog -Reverse $true
            if ($target.First) { $entry.oldest_utc = Format-WaUtc $target.First.time }
            if ($target.Last) { $entry.newest_utc = Format-WaUtc $target.Last.time }
            $target.ProbeError = $null
        } catch { $target.ProbeError = $_ }
        $targets.Add($target)
    }
    foreach ($pat in $patterns) {
        if (-not $matchedPatterns.ContainsKey($pat)) {
            $e = Get-WaEmptyChannelEntry $pat
            $e.status = 'error'
            $e.error = 'channel not found'
            if (-not $entries.ContainsKey($pat)) {
                $entries[$pat] = $e
                $targets.Add([pscustomobject]@{ Entry = $e; Path = $pat; PathType = $ptLog; ProbeError = $null; Selected = $false; First = $null; Last = $null })
            }
            Add-WaError 'channels' $pat 'channel pattern matched no registered channel'
        }
    }
    return , $targets
}

function Read-WaTargetEvent {
    # Phase B: read the events of one target inside the window and append them to events/<channel>.jsonl.
    param($Target, [datetime]$StartUtc, [datetime]$EndUtc, [bool]$IncludeMessage, [int]$MaxEvents, [string]$EventsDir, $UsedNames)
    $entry = $Target.Entry
    $name = $entry.name
    $sw = [System.Diagnostics.Stopwatch]::StartNew()

    if (-not $Target.Selected) { return }

    if ($Target.ProbeError) {
        if (Test-WaDenied $Target.ProbeError) {
            $entry.status = 'denied'
            $entry.error = Get-WaErrorMessage $Target.ProbeError
        } elseif ($entry.enabled -eq $false) {
            # disabled (typically Analytic/Debug) logs cannot be queried at all
            $entry.status = 'disabled'
            $entry.error = $null
        } else {
            $entry.status = 'error'
            $entry.error = Get-WaErrorMessage $Target.ProbeError
            Add-WaError 'channel' $name $entry.error
        }
        Write-WaLog ("{0}: {1} ({2})" -f $name, $entry.status, $entry.error) -NoConsole
        return
    }

    # Skip the query when the retention boundaries prove there is nothing in the window.
    $skipQuery = $false
    if ($Target.Last -and $Target.Last.time -lt $StartUtc) { $skipQuery = $true }
    if ($Target.First -and $Target.First.time -gt $EndUtc) { $skipQuery = $true }
    if ($null -eq $Target.First -and $null -eq $Target.Last) { $skipQuery = $true }

    $count = 0
    $truncated = $false
    $readError = $null
    $writer = $null
    if (-not $skipQuery) {
        $xpath = "*[System[TimeCreated[@SystemTime>='{0}' and @SystemTime<='{1}']]]" -f (Get-WaIsoForQuery $StartUtc), (Get-WaIsoForQuery $EndUtc)
        $reader = $null
        try {
            $q = New-Object "$($script:WaEvtxNs).EventLogQuery" -ArgumentList $Target.Path, $Target.PathType, $xpath
            $reader = New-Object "$($script:WaEvtxNs).EventLogReader" -ArgumentList $q
            $reader.BatchSize = 128
            while ($true) {
                $rec = $reader.ReadEvent()
                if ($null -eq $rec) { break }
                try {
                    if ($MaxEvents -gt 0 -and $count -ge $MaxEvents) { $truncated = $true; break }
                    $msg = $null
                    if ($IncludeMessage) {
                        try { $msg = $rec.FormatDescription() } catch { $msg = $null }
                    }
                    $json = [WindanalFmt]::EventToJson($rec.ToXml(), $name, $msg)
                    if ($null -eq $writer) {
                        if ($entry.file) { $rel = $entry.file }
                        else {
                            $safe = Get-WaSafeName $name
                            $cand = $safe
                            $i = 2
                            while ($UsedNames.ContainsKey($cand)) { $cand = '{0}_{1}' -f $safe, $i; $i++ }
                            $UsedNames[$cand] = $name
                            $rel = 'events/' + $cand + '.jsonl'
                        }
                        $full = Join-Path $EventsDir (Split-Path -Leaf $rel)
                        if (-not (Test-Path -LiteralPath $EventsDir)) { New-Item -ItemType Directory -Path $EventsDir -Force | Out-Null }
                        $append = Test-Path -LiteralPath $full
                        $writer = New-Object System.IO.StreamWriter -ArgumentList $full, $append, $script:WaUtf8
                        $entry.file = $rel
                    }
                    $writer.Write($json)
                    $writer.Write([char]10)
                    $count++
                } catch {
                    # one bad record must not lose the channel
                    $readError = 'record error: ' + (Get-WaErrorMessage $_)
                    if ($null -eq $writer -and $count -eq 0) { Add-WaError 'channel' $name $readError }
                } finally {
                    $rec.Dispose()
                }
            }
        } catch {
            $readError = Get-WaErrorMessage $_
            if (Test-WaDenied $_) { $entry.status = 'denied' }
            else { Add-WaError 'channel' $name $readError }
        } finally {
            if ($writer) { $writer.Flush(); $writer.Dispose() }
            if ($reader) { $reader.Dispose() }
        }
    }

    $entry.events_in_window = [int]$entry.events_in_window + $count
    if ($truncated) { $entry.truncated = $true }
    if ($entry.status -eq 'denied' -and $count -eq 0) {
        $entry.error = $readError
    } elseif ($entry.events_in_window -gt 0) {
        $entry.status = 'collected'
        if ($readError) { $entry.error = $readError }
    } elseif ($readError -and $count -eq 0) {
        $entry.status = 'error'
        $entry.error = $readError
    } elseif ($entry.enabled -eq $false) {
        $entry.status = 'disabled'
    } else {
        $entry.status = 'empty'
    }
    $lvl = 'INFO'
    Write-WaLog ("{0}: {1}, {2} event(s) in window{3} [{4} ms]" -f $name, $entry.status, $count, $(if ($truncated) { ' (capped)' } else { '' }), $sw.ElapsedMilliseconds) -Level $lvl -NoConsole
}

function Invoke-WaEventCollection {
    param(
        [string]$RunDir, [string[]]$Channels, [string[]]$EvtxPath, [bool]$IncludeMessage, [int]$MaxEvents,
        $Window
    )
    $targets = Get-WaTarget -Channels $Channels -EvtxPath $EvtxPath
    if ($Window.Auto) {
        $min = $null; $max = $null
        foreach ($t in $targets) {
            if ($t.First -and ($null -eq $min -or $t.First.time -lt $min)) { $min = $t.First.time }
            if ($t.Last -and ($null -eq $max -or $t.Last.time -gt $max)) { $max = $t.Last.time }
        }
        if ($min -and $max) {
            $Window.StartUtc = $min.AddSeconds(-1)
            $Window.EndUtc = $max.AddSeconds(1)
        } else {
            $Window.EndUtc = [datetime]::UtcNow
            $Window.StartUtc = $Window.EndUtc.AddDays(-30)
        }
        $Window.Days = [math]::Round(($Window.EndUtc - $Window.StartUtc).TotalDays, 4)
        if ($Window.Days -le 0) { $Window.Days = 0.0001 }
        Write-WaLog ("evtx window derived from the files: {0} .. {1}" -f (Format-WaUtc $Window.StartUtc), (Format-WaUtc $Window.EndUtc))
    }
    $eventsDir = Join-Path $RunDir 'events'
    $used = New-Object 'System.Collections.Generic.Dictionary[string,object]' ([System.StringComparer]::OrdinalIgnoreCase)
    $total = $targets.Count
    $i = 0
    foreach ($t in $targets) {
        $i++
        if (($i % 25) -eq 0) { Write-WaLog ("channels processed: {0}/{1}" -f $i, $total) }
        Read-WaTargetEvent -Target $t -StartUtc $Window.StartUtc -EndUtc $Window.EndUtc -IncludeMessage $IncludeMessage `
            -MaxEvents $MaxEvents -EventsDir $eventsDir -UsedNames $used
    }
    $result = New-Object System.Collections.Generic.List[object]
    $seen = @{}
    foreach ($t in $targets) {
        if (-not $seen.ContainsKey($t.Entry.name)) { $seen[$t.Entry.name] = $true; $result.Add($t.Entry) }
    }
    # entries for unmatched -Channels patterns are not in $targets; they are reported through manifest.errors only
    return , $result
}
