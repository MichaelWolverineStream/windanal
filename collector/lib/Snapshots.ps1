# windanal collector - point-in-time snapshots (docs/data-schema.md 1.3).
# Every Get-WaSnap* function returns the item objects of one snapshot; Invoke-WaSnapshot wraps them in the envelope.

$script:WaSnapshotEntries = New-Object System.Collections.Generic.List[object]
$script:WaSnapResults = @{}
$script:WaExePaths = @{}
$script:WaProcessMap = $null
$script:WaFirewallProfilesCache = $null

$script:WaSnapshotNames = @(
    'processes', 'services', 'drivers', 'scheduled_tasks', 'tcp_connections', 'udp_endpoints', 'dns_cache',
    'network_adapters', 'firewall_profiles', 'firewall_rules', 'installed_software', 'autoruns', 'local_users',
    'local_admins', 'hotfixes', 'defender_status', 'defender_threats', 'smb_shares', 'hosts_file', 'proxy',
    'signatures', 'prefetch', 'wmi_subscriptions', 'ps_history'
)

# ---------------------------------------------------------------- executable path resolution

function Resolve-WaExecutablePath {
    param([string]$Command)
    if ([string]::IsNullOrWhiteSpace($Command)) { return $null }
    $c = $Command.Trim()
    try { $c = [System.Environment]::ExpandEnvironmentVariables($c) } catch { Write-Verbose 'env expansion failed' }
    if ($c.StartsWith('\??\')) { $c = $c.Substring(4) }
    if ($c -match '^(?i)\\SystemRoot\\(.*)$') { $c = $env:SystemRoot + '\' + $Matches[1] }
    $cand = $null
    if ($c.StartsWith('"')) {
        $end = $c.IndexOf('"', 1)
        if ($end -gt 1) { $cand = $c.Substring(1, $end - 1) } else { $cand = $c.Substring(1) }
    } elseif ($c -match '^(?i)(?<p>(?:[A-Za-z]:\\|\\\\)[^"<>|]*?\.(?:exe|dll|sys|com|bat|cmd|scr|cpl|msc|vbs|vbe|js|jse|wsf|ps1|msi|lnk))(?=$|[\s"])') {
        $cand = $Matches['p']
    } elseif ($c -match '^(?i)[A-Za-z]:\\' -and (Test-Path -LiteralPath $c -PathType Leaf -ErrorAction SilentlyContinue)) {
        $cand = $c
    } elseif ($c -match '^(?<p>[^\s"]+)') {
        $cand = $Matches['p']
    }
    if ([string]::IsNullOrWhiteSpace($cand)) { return $null }
    $cand = $cand.Trim().TrimEnd(',')
    if ($cand -match '^(?i)[A-Za-z]:\\' -or $cand.StartsWith('\\')) { return $cand }
    # relative forms: System32\drivers\x.sys, system32\x.exe, bare names such as svchost.exe
    $sysRoot = $env:SystemRoot
    if ($cand -match '^(?i)(system32|syswow64|sysnative)\\') { return ($sysRoot + '\' + $cand) }
    if ($cand -match '^(?i)drivers\\') { return ($sysRoot + '\System32\' + $cand) }
    if ($cand -notmatch '[\\/]') {
        $names = @($cand)
        if ($cand -notmatch '\.[A-Za-z0-9]{1,4}$') { $names += ($cand + '.exe') }
        foreach ($n in $names) {
            foreach ($dir in @(($sysRoot + '\System32'), $sysRoot, ($sysRoot + '\System32\drivers'))) {
                $p = $dir + '\' + $n
                if (Test-Path -LiteralPath $p -PathType Leaf) { return $p }
            }
            foreach ($dir in ($env:PATH -split ';')) {
                if ([string]::IsNullOrWhiteSpace($dir)) { continue }
                $p = $dir.TrimEnd('\') + '\' + $n
                if (Test-Path -LiteralPath $p -PathType Leaf) { return $p }
            }
        }
    }
    return $null
}

function Add-WaExePath {
    param([string]$Command)
    $p = Resolve-WaExecutablePath $Command
    Register-WaExePath $p
}

function Register-WaExePath {
    param([string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) { return }
    if ($Path.Contains('~') -and -not $Path.StartsWith('\\')) { $Path = [WindanalFmt]::LongPath($Path) }
    $script:WaExePaths[$Path.ToLowerInvariant()] = $Path
}

function Get-WaProcessMap {
    if ($null -eq $script:WaProcessMap) {
        $map = @{}
        try {
            foreach ($p in (Get-CimInstance -ClassName Win32_Process -ErrorAction Stop)) {
                $map[[int]$p.ProcessId] = @{ name = $p.Name; path = (ConvertTo-WaNullIfEmpty $p.ExecutablePath) }
            }
        } catch { Write-Verbose "process map failed: $_" }
        $script:WaProcessMap = $map
    }
    return $script:WaProcessMap
}

# ---------------------------------------------------------------- envelope + manifest entry

function Add-WaSnapshotEntry {
    param([string]$Name, $File, [string]$Status, [int]$Count, $ErrorText)
    $script:WaSnapshotEntries.Add([ordered]@{ name = $Name; file = $File; status = $Status; count = $Count; error = $ErrorText })
    $script:WaSnapResults[$Name] = @{ status = $Status; error = $ErrorText; count = $Count }
}

function Invoke-WaSnapshot {
    param([string]$Name, [scriptblock]$Script, [string]$RunDir, [string]$SkipReason)
    $ErrorActionPreference = 'Stop'
    if ($SkipReason) {
        Add-WaSnapshotEntry -Name $Name -File $null -Status 'skipped' -Count 0 -ErrorText $SkipReason
        Write-WaLog ("snapshot {0}: skipped ({1})" -f $Name, $SkipReason) -NoConsole
        return
    }
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $status = 'ok'; $errText = $null
    $items = @()
    $collected = Format-WaUtc ([datetime]::UtcNow)
    try {
        $items = @(& $Script)
    } catch {
        $errText = Get-WaErrorMessage $_
        if (Test-WaDenied $_) { $status = 'denied' } else { $status = 'error' }
        $items = @()
        Add-WaError 'snapshot' $Name $errText
    }
    $envelope = [ordered]@{
        schema_version = 1
        snapshot       = $Name
        host           = $script:WaHostName
        collected_utc  = $collected
        elevated       = [bool]$script:WaElevated
        status         = $status
        error          = $errText
        items          = [object[]]$items
    }
    $rel = 'snapshot/' + $Name + '.json'
    try {
        Write-WaJsonFile -Path (Join-Path $RunDir ('snapshot\' + $Name + '.json')) -Object $envelope
    } catch {
        $status = 'error'; $errText = 'write failed: ' + (Get-WaErrorMessage $_)
        $rel = $null
        Add-WaError 'snapshot' $Name $errText
    }
    Add-WaSnapshotEntry -Name $Name -File $rel -Status $status -Count $items.Count -ErrorText $errText
    Write-WaLog ("snapshot {0}: {1}, {2} item(s) [{3} ms]" -f $Name, $status, $items.Count, $sw.ElapsedMilliseconds) -NoConsole
}

# ---------------------------------------------------------------- individual snapshots

function Get-WaSnapProcess {
    foreach ($p in (Get-CimInstance -ClassName Win32_Process)) {
        $owner = $null
        try {
            $o = Invoke-CimMethod -InputObject $p -MethodName GetOwner -ErrorAction Stop
            if ($o -and $o.ReturnValue -eq 0 -and $o.User) {
                if ($o.Domain) { $owner = '{0}\{1}' -f $o.Domain, $o.User } else { $owner = [string]$o.User }
            }
        } catch { $owner = $null }
        $path = ConvertTo-WaNullIfEmpty $p.ExecutablePath
        Register-WaExePath $path
        [ordered]@{
            pid         = [int]$p.ProcessId
            ppid        = [int]$p.ParentProcessId
            name        = ConvertTo-WaNullIfEmpty $p.Name
            path        = $path
            cmdline     = ConvertTo-WaNullIfEmpty $p.CommandLine
            created_utc = Format-WaUtc $p.CreationDate
            owner       = $owner
            session_id  = $(if ($null -ne $p.SessionId) { [int]$p.SessionId } else { $null })
        }
    }
}

function Get-WaSnapService {
    foreach ($s in (Get-CimInstance -ClassName Win32_Service)) {
        Add-WaExePath $s.PathName
        $svcPid = $null
        if ($s.ProcessId -and [int]$s.ProcessId -gt 0) { $svcPid = [int]$s.ProcessId }
        [ordered]@{
            name         = ConvertTo-WaNullIfEmpty $s.Name
            display_name = ConvertTo-WaNullIfEmpty $s.DisplayName
            state        = ConvertTo-WaNullIfEmpty $s.State
            start_mode   = ConvertTo-WaNullIfEmpty $s.StartMode
            path         = ConvertTo-WaNullIfEmpty $s.PathName
            account      = ConvertTo-WaNullIfEmpty $s.StartName
            pid          = $svcPid
            service_type = ConvertTo-WaNullIfEmpty $s.ServiceType
            description  = ConvertTo-WaNullIfEmpty $s.Description
        }
    }
}

function Get-WaSnapDriver {
    foreach ($s in (Get-CimInstance -ClassName Win32_SystemDriver)) {
        Add-WaExePath $s.PathName
        [ordered]@{
            name         = ConvertTo-WaNullIfEmpty $s.Name
            display_name = ConvertTo-WaNullIfEmpty $s.DisplayName
            state        = ConvertTo-WaNullIfEmpty $s.State
            start_mode   = ConvertTo-WaNullIfEmpty $s.StartMode
            path         = ConvertTo-WaNullIfEmpty $s.PathName
            service_type = ConvertTo-WaNullIfEmpty $s.ServiceType
        }
    }
}

function Get-WaTaskFolderItem {
    param($Folder)
    $triggerTypes = @{ 0 = 'Event'; 1 = 'Time'; 2 = 'Daily'; 3 = 'Weekly'; 4 = 'Monthly'; 5 = 'MonthlyDOW'; 6 = 'Idle'; 7 = 'Registration'; 8 = 'Boot'; 9 = 'Logon'; 11 = 'SessionStateChange'; 12 = 'Custom' }
    $stateNames = @{ 0 = 'Unknown'; 1 = 'Disabled'; 2 = 'Queued'; 3 = 'Ready'; 4 = 'Running' }
    $tasks = @()
    try { $tasks = @($Folder.GetTasks(1)) } catch { Add-WaError 'scheduled_tasks' $Folder.Path (Get-WaErrorMessage $_) }
    foreach ($t in $tasks) {
        $def = $null
        try { $def = $t.Definition } catch { $def = $null }
        $actions = @()
        $triggers = @()
        $author = $null; $principal = $null; $runLevel = $null; $hidden = $null
        if ($def) {
            try {
                foreach ($a in $def.Actions) {
                    $exe = $null; $args1 = $null; $wd = $null; $clsid = $null
                    if ([int]$a.Type -eq 0) {
                        $exe = ConvertTo-WaNullIfEmpty $a.Path
                        $args1 = ConvertTo-WaNullIfEmpty $a.Arguments
                        $wd = ConvertTo-WaNullIfEmpty $a.WorkingDirectory
                        Add-WaExePath $a.Path
                    } elseif ([int]$a.Type -eq 5) {
                        $clsid = ConvertTo-WaNullIfEmpty $a.ClassId
                    }
                    $actions += [ordered]@{ execute = $exe; arguments = $args1; working_dir = $wd; class_id = $clsid }
                }
            } catch { Write-Verbose "actions: $_" }
            try {
                foreach ($tr in $def.Triggers) {
                    $tt = [int]$tr.Type
                    $tname = $triggerTypes[$tt]
                    if (-not $tname) { $tname = 'Type' + $tt }
                    $rep = $null
                    try { $rep = ConvertTo-WaNullIfEmpty $tr.Repetition.Interval } catch { $rep = $null }
                    $triggers += [ordered]@{
                        type                = $tname
                        enabled             = [bool]$tr.Enabled
                        start               = ConvertTo-WaNullIfEmpty $tr.StartBoundary
                        repetition_interval = $rep
                    }
                }
            } catch { Write-Verbose "triggers: $_" }
            try { $author = ConvertTo-WaNullIfEmpty $def.RegistrationInfo.Author } catch { $author = $null }
            try {
                $principal = ConvertTo-WaNullIfEmpty $def.Principal.UserId
                if (-not $principal) { $principal = ConvertTo-WaNullIfEmpty $def.Principal.GroupId }
                $rl = [int]$def.Principal.RunLevel
                $runLevel = $(if ($rl -eq 1) { 'Highest' } else { 'Limited' })
            } catch { Write-Verbose "principal: $_" }
            try { $hidden = [bool]$def.Settings.Hidden } catch { $hidden = $null }
        }
        $xml = $null
        if ($script:WaElevated) { try { $xml = ConvertTo-WaNullIfEmpty $t.Xml } catch { $xml = $null } }
        $st = $null
        try { $st = $stateNames[[int]$t.State] } catch { $st = $null }
        $lastResult = $null
        try { $lastResult = [int64]$t.LastTaskResult } catch { $lastResult = $null }
        [ordered]@{
            path           = [string]$t.Path
            name           = [string]$t.Name
            state          = $st
            enabled        = [bool]$t.Enabled
            hidden         = $hidden
            author         = $author
            principal_user = $principal
            run_level      = $runLevel
            actions        = [object[]]$actions
            triggers       = [object[]]$triggers
            last_run_utc   = Format-WaUtc $t.LastRunTime
            next_run_utc   = Format-WaUtc $t.NextRunTime
            last_result    = $lastResult
            xml            = $xml
        }
    }
    $subs = @()
    try { $subs = @($Folder.GetFolders(0)) } catch { Write-Verbose "subfolders: $_" }
    foreach ($f in $subs) { Get-WaTaskFolderItem -Folder $f }
}

function Get-WaSnapScheduledTask {
    $svc = New-Object -ComObject 'Schedule.Service'
    $svc.Connect()
    Get-WaTaskFolderItem -Folder $svc.GetFolder('\')
}

function Get-WaSnapTcp {
    $map = Get-WaProcessMap
    foreach ($c in (Get-NetTCPConnection)) {
        $pr = $map[[int]$c.OwningProcess]
        [ordered]@{
            local_address  = ConvertTo-WaNullIfEmpty $c.LocalAddress
            local_port     = [int]$c.LocalPort
            remote_address = ConvertTo-WaNullIfEmpty $c.RemoteAddress
            remote_port    = [int]$c.RemotePort
            state          = ConvertTo-WaNullIfEmpty $c.State
            pid            = [int]$c.OwningProcess
            process_name   = $(if ($pr) { $pr.name } else { $null })
            process_path   = $(if ($pr) { $pr.path } else { $null })
            created_utc    = Format-WaUtc $c.CreationTime
        }
    }
}

function Get-WaSnapUdp {
    $map = Get-WaProcessMap
    foreach ($c in (Get-NetUDPEndpoint)) {
        $pr = $map[[int]$c.OwningProcess]
        [ordered]@{
            local_address = ConvertTo-WaNullIfEmpty $c.LocalAddress
            local_port    = [int]$c.LocalPort
            pid           = [int]$c.OwningProcess
            process_name  = $(if ($pr) { $pr.name } else { $null })
            process_path  = $(if ($pr) { $pr.path } else { $null })
            created_utc   = Format-WaUtc $c.CreationTime
        }
    }
}

function ConvertTo-WaIntOrNull {
    param($Value)
    if ($null -eq $Value) { return $null }
    try { return [int64]$Value } catch { return $null }
}

function Get-WaSnapDnsCache {
    foreach ($d in (Get-DnsClientCache)) {
        [ordered]@{
            entry   = ConvertTo-WaNullIfEmpty $d.Entry
            name    = ConvertTo-WaNullIfEmpty $d.Name
            type    = ConvertTo-WaIntOrNull $d.Type
            data    = ConvertTo-WaNullIfEmpty $d.Data
            ttl     = ConvertTo-WaIntOrNull $d.TimeToLive
            status  = ConvertTo-WaIntOrNull $d.Status
            section = ConvertTo-WaIntOrNull $d.Section
        }
    }
}

function Get-WaSnapAdapter {
    $cfgs = @{}
    foreach ($c in (Get-NetIPConfiguration -All)) { $cfgs[[int]$c.InterfaceIndex] = $c }
    foreach ($a in (Get-NetAdapter)) {
        $c = $cfgs[[int]$a.InterfaceIndex]
        $v4 = @(); $v6 = @(); $gw = @(); $dns = @()
        $dhcp = $null; $netProfile = $null; $cat = $null
        if ($c) {
            $v4 = @(foreach ($x in @($c.IPv4Address)) { if ($x) { [string]$x.IPAddress } })
            $v6 = @(foreach ($x in @($c.IPv6Address)) { if ($x) { [string]$x.IPAddress } })
            $gw = @(foreach ($x in (@($c.IPv4DefaultGateway) + @($c.IPv6DefaultGateway))) { if ($x) { [string]$x.NextHop } })
            $dns = @(foreach ($x in @($c.DNSServer)) { if ($x) { foreach ($sa in @($x.ServerAddresses)) { [string]$sa } } })
            if ($c.NetIPv4Interface -and $c.NetIPv4Interface.Dhcp) { $dhcp = ([string]$c.NetIPv4Interface.Dhcp -eq 'Enabled') }
            if ($c.NetProfile) {
                $netProfile = ConvertTo-WaNullIfEmpty $c.NetProfile.Name
                $cat = ConvertTo-WaNullIfEmpty $c.NetProfile.NetworkCategory
            }
        }
        [ordered]@{
            name             = ConvertTo-WaNullIfEmpty $a.Name
            description      = ConvertTo-WaNullIfEmpty $a.InterfaceDescription
            mac              = ConvertTo-WaNullIfEmpty $a.MacAddress
            status           = ConvertTo-WaNullIfEmpty $a.Status
            interface_index  = [int]$a.InterfaceIndex
            ipv4             = [object[]]$v4
            ipv6             = [object[]]$v6
            gateways         = [object[]]$gw
            dns_servers      = [object[]]$dns
            dhcp             = $dhcp
            profile_name     = $netProfile
            network_category = $cat
        }
    }
}

function ConvertFrom-WaGpoBool {
    param($Value)
    if ($null -eq $Value) { return $null }
    $s = [string]$Value
    if ($s -eq 'True') { return $true }
    if ($s -eq 'False') { return $false }
    return $null
}

function Get-WaSnapFirewallProfile {
    if ($null -eq $script:WaFirewallProfilesCache) {
        $list = @()
        foreach ($p in (Get-NetFirewallProfile -PolicyStore ActiveStore)) {
            $maxKb = $null
            if ($null -ne $p.LogMaxSizeKilobytes) { try { $maxKb = [int]$p.LogMaxSizeKilobytes } catch { $maxKb = $null } }
            $list += [ordered]@{
                name             = ConvertTo-WaNullIfEmpty $p.Name
                enabled          = ConvertFrom-WaGpoBool $p.Enabled
                default_inbound  = ConvertTo-WaNullIfEmpty $p.DefaultInboundAction
                default_outbound = ConvertTo-WaNullIfEmpty $p.DefaultOutboundAction
                log_allowed      = ConvertFrom-WaGpoBool $p.LogAllowed
                log_blocked      = ConvertFrom-WaGpoBool $p.LogBlocked
                log_file         = ConvertTo-WaNullIfEmpty $p.LogFileName
                log_max_kb       = $maxKb
            }
        }
        $script:WaFirewallProfilesCache = $list
    }
    return $script:WaFirewallProfilesCache
}

function Join-WaList {
    param($Value)
    if ($null -eq $Value) { return $null }
    $parts = @(foreach ($v in @($Value)) { if ($null -ne $v -and [string]$v -ne '') { [string]$v } })
    if ($parts.Count -eq 0) { return $null }
    return ($parts -join ',')
}

function Get-WaSnapFirewallRule {
    $store = 'ActiveStore'
    $rules = @(Get-NetFirewallRule -PolicyStore $store -Enabled True -Direction Inbound -Action Allow)
    $port = @{}; $app = @{}; $svc = @{}; $addr = @{}
    # Piping the rules fetches all filters in one bulk call each (-All is access-denied unelevated; per-rule calls are very slow).
    # Filter InstanceID equals the rule's InstanceID.
    foreach ($f in ($rules | Get-NetFirewallPortFilter)) { $port[[string]$f.InstanceID] = $f }
    foreach ($f in ($rules | Get-NetFirewallApplicationFilter)) { $app[[string]$f.InstanceID] = $f }
    foreach ($f in ($rules | Get-NetFirewallServiceFilter)) { $svc[[string]$f.InstanceID] = $f }
    foreach ($f in ($rules | Get-NetFirewallAddressFilter)) { $addr[[string]$f.InstanceID] = $f }
    foreach ($r in $rules) {
        $id = [string]$r.InstanceID
        if (-not $id) { $id = [string]$r.Name }
        $pf = $port[$id]; $af = $app[$id]; $sf = $svc[$id]; $df = $addr[$id]
        $proto = $null
        if ($pf) { $proto = ConvertTo-WaNullIfEmpty $pf.Protocol }
        [ordered]@{
            name           = ConvertTo-WaNullIfEmpty $r.Name
            display_name   = ConvertTo-WaNullIfEmpty $r.DisplayName
            group          = ConvertTo-WaNullIfEmpty $r.DisplayGroup
            profile        = ConvertTo-WaNullIfEmpty $r.Profile
            program        = $(if ($af) { ConvertTo-WaNullIfEmpty $af.Program } else { $null })
            service        = $(if ($sf) { ConvertTo-WaNullIfEmpty $sf.Service } else { $null })
            protocol       = $proto
            local_port     = $(if ($pf) { Join-WaList $pf.LocalPort } else { $null })
            remote_port    = $(if ($pf) { Join-WaList $pf.RemotePort } else { $null })
            remote_address = $(if ($df) { Join-WaList $df.RemoteAddress } else { $null })
            edge_traversal = ConvertTo-WaNullIfEmpty $r.EdgeTraversalPolicy
            policy_source  = ConvertTo-WaNullIfEmpty $r.PolicyStoreSource
        }
    }
}

function Get-WaSnapInstalledSoftware {
    $sources = @(
        @{ path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall'; scope = 'HKLM' },
        @{ path = 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall'; scope = 'HKLM_WOW64' },
        @{ path = 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall'; scope = 'HKCU' }
    )
    foreach ($src in $sources) {
        if (-not (Test-Path -LiteralPath $src.path)) { continue }
        foreach ($k in (Get-ChildItem -LiteralPath $src.path -ErrorAction SilentlyContinue)) {
            $dn = $k.GetValue('DisplayName')
            if (-not $dn) { continue }
            $date = ConvertTo-WaNullIfEmpty $k.GetValue('InstallDate')
            if ($date -and $date -match '^(\d{4})(\d{2})(\d{2})$') { $date = '{0}-{1}-{2}' -f $Matches[1], $Matches[2], $Matches[3] }
            [ordered]@{
                name             = [string]$dn
                version          = ConvertTo-WaNullIfEmpty $k.GetValue('DisplayVersion')
                publisher        = ConvertTo-WaNullIfEmpty $k.GetValue('Publisher')
                install_date     = $date
                install_location = ConvertTo-WaNullIfEmpty $k.GetValue('InstallLocation')
                uninstall_string = ConvertTo-WaNullIfEmpty $k.GetValue('UninstallString')
                scope            = $src.scope
                key              = $k.PSChildName
            }
        }
    }
}

function Get-WaSnapAutorun {
    $runKeys = @(
        @{ p = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'; scope = 'HKLM' },
        @{ p = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce'; scope = 'HKLM' },
        @{ p = 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run'; scope = 'HKLM' },
        @{ p = 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce'; scope = 'HKLM' },
        @{ p = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run'; scope = 'HKLM' },
        @{ p = 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'; scope = 'HKCU' },
        @{ p = 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce'; scope = 'HKCU' },
        @{ p = 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run'; scope = 'HKCU' }
    )
    foreach ($rk in $runKeys) {
        if (-not (Test-Path -LiteralPath $rk.p)) { continue }
        $key = Get-Item -LiteralPath $rk.p
        $loc = ($rk.p -replace '^HKLM:', 'HKLM' -replace '^HKCU:', 'HKCU')
        foreach ($vn in $key.GetValueNames()) {
            if (-not $vn) { continue }
            $cmd = [string]$key.GetValue($vn)
            Add-WaExePath $cmd
            [ordered]@{ location = $loc; name = $vn; command = (ConvertTo-WaNullIfEmpty $cmd); scope = $rk.scope; type = 'registry' }
        }
    }
    $wl = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
    foreach ($vn in @('Shell', 'Userinit', 'Taskman')) {
        $v = Get-WaRegValue $wl $vn
        if ($v) {
            Add-WaExePath ([string]$v)
            [ordered]@{ location = 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'; name = $vn; command = [string]$v; scope = 'HKLM'; type = 'registry' }
        }
    }
    $folders = @(
        @{ p = [System.Environment]::GetFolderPath('CommonStartup'); scope = 'AllUsers' },
        @{ p = [System.Environment]::GetFolderPath('Startup'); scope = 'CurrentUser' }
    )
    $shell = $null
    foreach ($fd in $folders) {
        if (-not $fd.p -or -not (Test-Path -LiteralPath $fd.p)) { continue }
        foreach ($f in (Get-ChildItem -LiteralPath $fd.p -File -Force -ErrorAction SilentlyContinue)) {
            if ($f.Name -ieq 'desktop.ini') { continue }
            $cmd = $f.FullName
            if ($f.Extension -ieq '.lnk') {
                try {
                    if ($null -eq $shell) { $shell = New-Object -ComObject WScript.Shell }
                    $lnk = $shell.CreateShortcut($f.FullName)
                    if ($lnk.TargetPath) { $cmd = ('"{0}" {1}' -f $lnk.TargetPath, $lnk.Arguments).Trim() }
                } catch { $cmd = $f.FullName }
            }
            Add-WaExePath $cmd
            [ordered]@{ location = $fd.p; name = $f.Name; command = $cmd; scope = $fd.scope; type = 'startup_folder' }
        }
    }
}

function Get-WaSnapLocalUser {
    $users = $null
    try { $users = @(Get-LocalUser -ErrorAction Stop) } catch { $users = $null }
    if ($null -ne $users) {
        foreach ($u in $users) {
            [ordered]@{
                name                  = ConvertTo-WaNullIfEmpty $u.Name
                sid                   = $(if ($u.SID) { [string]$u.SID.Value } else { $null })
                enabled               = [bool]$u.Enabled
                last_logon_utc        = Format-WaUtc $u.LastLogon
                password_last_set_utc = Format-WaUtc $u.PasswordLastSet
                description           = ConvertTo-WaNullIfEmpty $u.Description
            }
        }
        return
    }
    foreach ($u in (Get-CimInstance -ClassName Win32_UserAccount -Filter 'LocalAccount=True')) {
        [ordered]@{
            name                  = ConvertTo-WaNullIfEmpty $u.Name
            sid                   = ConvertTo-WaNullIfEmpty $u.SID
            enabled               = $(if ($null -ne $u.Disabled) { -not [bool]$u.Disabled } else { $null })
            last_logon_utc        = $null
            password_last_set_utc = $null
            description           = ConvertTo-WaNullIfEmpty $u.Description
        }
    }
}

function Get-WaSnapLocalAdmin {
    $members = $null
    try { $members = @(Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction Stop) } catch { $members = $null }
    if ($null -ne $members) {
        foreach ($m in $members) {
            [ordered]@{
                name             = ConvertTo-WaNullIfEmpty $m.Name
                sid              = $(if ($m.SID) { [string]$m.SID.Value } else { $null })
                object_class     = ConvertTo-WaNullIfEmpty $m.ObjectClass
                principal_source = ConvertTo-WaNullIfEmpty $m.PrincipalSource
            }
        }
        return
    }
    # Fallback (Get-LocalGroupMember throws on Entra ID / orphaned members): ADSI WinNT provider.
    Write-WaLog 'local_admins: Get-LocalGroupMember failed, using ADSI fallback' -NoConsole
    $groupName = 'Administrators'
    try {
        $sidObj = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544')
        $groupName = ($sidObj.Translate([System.Security.Principal.NTAccount]).Value -split '\\')[-1]
    } catch { Write-Verbose 'group name translate failed' }
    $group = [ADSI]"WinNT://./$groupName,group"
    foreach ($m in @($group.psbase.Invoke('Members'))) {
        $mi = [ADSI]$m
        $sid = $null
        try {
            $bytes = $mi.Properties['objectSid'].Value
            if ($bytes) { $sid = (New-Object System.Security.Principal.SecurityIdentifier([byte[]]$bytes, 0)).Value }
        } catch { $sid = $null }
        $path = [string]$mi.Path
        $name = [string]$mi.Name
        $parts = @(($path -replace '^WinNT://', '') -split '/')
        if ($parts.Count -ge 2) { $name = '{0}\{1}' -f $parts[0], $parts[1] }
        $source = $null
        if ($sid -like 'S-1-12-1-*') { $source = 'AzureAD' }
        elseif ($path -like "WinNT://$($env:COMPUTERNAME)/*") { $source = 'Local' }
        elseif ($name -like 'MicrosoftAccount\*') { $source = 'MicrosoftAccount' }
        elseif ($name -like 'AzureAD\*') { $source = 'AzureAD' }
        $cls = [string]$mi.SchemaClassName
        [ordered]@{
            name             = ConvertTo-WaNullIfEmpty $name
            sid              = $sid
            object_class     = $(if ($cls) { (Get-Culture).TextInfo.ToTitleCase($cls.ToLowerInvariant()) } else { $null })
            principal_source = $source
        }
    }
}

function Get-WaSnapHotfix {
    foreach ($h in (Get-HotFix)) {
        $d = $null
        if ($h.InstalledOn) { try { $d = ([datetime]$h.InstalledOn).ToString('yyyy-MM-dd', $script:WaInv) } catch { $d = $null } }
        [ordered]@{
            id           = ConvertTo-WaNullIfEmpty $h.HotFixID
            description  = ConvertTo-WaNullIfEmpty $h.Description
            installed_on = $d
            installed_by = ConvertTo-WaNullIfEmpty $h.InstalledBy
        }
    }
}

function ConvertTo-WaExclusionList {
    param($Value)
    if (-not $script:WaElevated) { return $null }
    $arr = @(foreach ($v in @($Value)) { if ($null -ne $v) { [string]$v } })
    if ($arr.Count -gt 0 -and $arr[0] -match '^N/A: Must be an administrator') { return $null }
    return , ([object[]]$arr)
}

function Get-WaSnapDefenderStatus {
    $s = Get-MpComputerStatus
    $pref = $null
    try { $pref = Get-MpPreference } catch { Write-Verbose "Get-MpPreference: $_" }
    $exP = $null; $exPr = $null; $exE = $null
    if ($pref) {
        $exP = ConvertTo-WaExclusionList $pref.ExclusionPath
        $exPr = ConvertTo-WaExclusionList $pref.ExclusionProcess
        $exE = ConvertTo-WaExclusionList $pref.ExclusionExtension
    }
    [ordered]@{
        am_running_mode          = ConvertTo-WaNullIfEmpty $s.AMRunningMode
        antivirus_enabled        = $(if ($null -ne $s.AntivirusEnabled) { [bool]$s.AntivirusEnabled } else { $null })
        realtime_enabled         = $(if ($null -ne $s.RealTimeProtectionEnabled) { [bool]$s.RealTimeProtectionEnabled } else { $null })
        behavior_monitor_enabled = $(if ($null -ne $s.BehaviorMonitorEnabled) { [bool]$s.BehaviorMonitorEnabled } else { $null })
        ioav_enabled             = $(if ($null -ne $s.IoavProtectionEnabled) { [bool]$s.IoavProtectionEnabled } else { $null })
        tamper_protected         = $(if ($null -ne $s.IsTamperProtected) { [bool]$s.IsTamperProtected } else { $null })
        signature_updated_utc    = Format-WaUtc $s.AntivirusSignatureLastUpdated
        quick_scan_end_utc       = Format-WaUtc $s.QuickScanEndTime
        full_scan_end_utc        = Format-WaUtc $s.FullScanEndTime
        exclusion_path           = $exP
        exclusion_process        = $exPr
        exclusion_extension      = $exE
    }
}

function Get-WaSnapDefenderThreat {
    $names = @{}
    try { foreach ($t in (Get-MpThreat)) { $names[[string]$t.ThreatID] = $t } } catch { Write-Verbose "Get-MpThreat: $_" }
    foreach ($d in (Get-MpThreatDetection)) {
        $t = $names[[string]$d.ThreatID]
        [ordered]@{
            threat_id              = ConvertTo-WaIntOrNull $d.ThreatID
            threat_name            = $(if ($t) { ConvertTo-WaNullIfEmpty $t.ThreatName } else { $null })
            severity_id            = $(if ($t) { ConvertTo-WaIntOrNull $t.SeverityID } else { $null })
            initial_detection_utc  = Format-WaUtc $d.InitialDetectionTime
            last_status_change_utc = Format-WaUtc $d.LastThreatStatusChangeTime
            process_name           = ConvertTo-WaNullIfEmpty $d.ProcessName
            resources              = [object[]]@(foreach ($r in @($d.Resources)) { if ($null -ne $r) { [string]$r } })
            action_success         = $(if ($null -ne $d.ActionSuccess) { [bool]$d.ActionSuccess } else { $null })
            user                   = ConvertTo-WaNullIfEmpty $d.DomainUser
            status_id              = ConvertTo-WaIntOrNull $d.ThreatStatusID
        }
    }
}

function Get-WaSnapSmbShare {
    $shares = $null
    try { $shares = @(Get-SmbShare -ErrorAction Stop) } catch { $shares = $null }
    if ($null -ne $shares) {
        foreach ($s in $shares) {
            [ordered]@{
                name        = ConvertTo-WaNullIfEmpty $s.Name
                path        = ConvertTo-WaNullIfEmpty $s.Path
                description = ConvertTo-WaNullIfEmpty $s.Description
                special     = $(if ($null -ne $s.Special) { [bool]$s.Special } else { $null })
                share_type  = ConvertTo-WaNullIfEmpty $s.ShareType
            }
        }
        return
    }
    Write-WaLog 'smb_shares: Get-SmbShare failed, using Win32_Share fallback' -NoConsole
    $typeNames = @{ 0 = 'FileSystemDirectory'; 1 = 'PrintQueue'; 2 = 'Device'; 3 = 'IPC' }
    foreach ($s in (Get-CimInstance -ClassName Win32_Share)) {
        $t = [int64]$s.Type
        $special = (($t -band 2147483648) -ne 0)
        $base = [int]($t -band 255)
        [ordered]@{
            name        = ConvertTo-WaNullIfEmpty $s.Name
            path        = ConvertTo-WaNullIfEmpty $s.Path
            description = ConvertTo-WaNullIfEmpty $s.Description
            special     = $special
            share_type  = $typeNames[$base]
        }
    }
}

function Get-WaSnapHostsFile {
    $path = Join-Path $env:SystemRoot 'System32\drivers\etc\hosts'
    if (-not (Test-Path -LiteralPath $path)) { return }
    foreach ($line in [System.IO.File]::ReadAllLines($path)) {
        $body = $line
        $hash = $body.IndexOf('#')
        if ($hash -ge 0) { $body = $body.Substring(0, $hash) }
        $body = $body.Trim()
        if (-not $body) { continue }
        $parts = @($body -split '\s+')
        if ($parts.Count -lt 2) { continue }
        for ($i = 1; $i -lt $parts.Count; $i++) {
            [ordered]@{ address = $parts[0]; hostname = $parts[$i]; line = $line.Trim() }
        }
    }
}

function Get-WaSnapProxy {
    $winhttp = $null
    $blob = Get-WaRegValue 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\Connections' 'WinHttpSettings'
    if ($blob -is [byte[]] -and $blob.Length -ge 20) {
        try {
            $flags = [int]$blob[8]
            if (($flags -band 2) -ne 0) {
                $len = [System.BitConverter]::ToInt32($blob, 12)
                if ($len -gt 0 -and (16 + $len) -le $blob.Length) { $winhttp = [System.Text.Encoding]::ASCII.GetString($blob, 16, $len) }
            }
        } catch { $winhttp = $null }
    }
    $is = 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings'
    $en = Get-WaRegValue $is 'ProxyEnable'
    [ordered]@{
        winhttp_proxy        = ConvertTo-WaNullIfEmpty $winhttp
        user_proxy_enable    = $(if ($null -ne $en) { ([int]$en -eq 1) } else { $null })
        user_proxy_server    = ConvertTo-WaNullIfEmpty (Get-WaRegValue $is 'ProxyServer')
        user_auto_config_url = ConvertTo-WaNullIfEmpty (Get-WaRegValue $is 'AutoConfigURL')
    }
}

function Get-WaSnapSignature {
    $paths = @($script:WaExePaths.Values | Sort-Object)
    Write-WaLog ("signatures: checking {0} unique executable path(s)" -f $paths.Count)
    foreach ($p in $paths) {
        $exists = $null
        $status = $null; $subject = $null; $issuer = $null; $thumb = $null; $isOs = $null
        $link = $null
        if (-not $p.StartsWith('\\')) {
            # Get-Item describes a symbolic link without following it; Test-Path would follow it.
            try { $link = Get-Item -LiteralPath $p -Force -ErrorAction Stop } catch { $link = $null }
        }
        $toNetwork = $link -and $link.LinkType -eq 'SymbolicLink' -and ("$(@($link.Target)[0])" -match '^(\\\\|UNC\\)')
        if ($p.StartsWith('\\') -or $toNetwork) {
            # UNC paths, and links that point to one, are not probed: the elevated collector would contact
            # that server with the user's credentials.
            $exists = $null
            if ($toNetwork) { Write-WaLog ("signatures: not following link to a network path: {0}" -f $p) -Level WARN -NoConsole }
        } else {
            $exists = [bool](Test-Path -LiteralPath $p -PathType Leaf)
            if ($exists) {
                try {
                    $sig = Get-AuthenticodeSignature -LiteralPath $p -ErrorAction Stop
                    $status = [string]$sig.Status
                    if ($sig.SignerCertificate) {
                        $subject = ConvertTo-WaNullIfEmpty $sig.SignerCertificate.Subject
                        $issuer = ConvertTo-WaNullIfEmpty $sig.SignerCertificate.Issuer
                        $thumb = ConvertTo-WaNullIfEmpty $sig.SignerCertificate.Thumbprint
                    }
                    $isOs = [bool](($status -eq 'Valid') -and $subject -and ($subject -match '(?i)CN=Microsoft Windows(?: Publisher)?(,|$)'))
                } catch {
                    $status = 'Error'
                }
            }
        }
        [ordered]@{ path = $p; exists = $exists; status = $status; signer_subject = $subject; issuer = $issuer; thumbprint = $thumb; is_os_binary = $isOs }
    }
}

function Get-WaSnapPsHistory {
    $dirs = @()
    if ($script:WaElevated) {
        foreach ($u in (Get-ChildItem -LiteralPath 'C:\Users' -Directory -Force -ErrorAction SilentlyContinue)) {
            $dirs += [pscustomobject]@{ user = $u.Name; dir = (Join-Path $u.FullName 'AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine') }
        }
    } else {
        $dirs += [pscustomobject]@{ user = $env:USERNAME; dir = (Join-Path $env:APPDATA 'Microsoft\Windows\PowerShell\PSReadLine') }
    }
    foreach ($d in $dirs) {
        if (-not (Test-Path -LiteralPath $d.dir)) { continue }
        foreach ($f in (Get-ChildItem -LiteralPath $d.dir -Filter '*_history.txt' -File -ErrorAction SilentlyContinue)) {
            try {
                $lines = [System.IO.File]::ReadAllLines($f.FullName)
            } catch { Add-WaError 'ps_history' $f.FullName (Get-WaErrorMessage $_); continue }
            $start = [math]::Max(0, $lines.Count - 5000)
            for ($i = $start; $i -lt $lines.Count; $i++) {
                if ([string]::IsNullOrWhiteSpace($lines[$i])) { continue }
                [ordered]@{ user = $d.user; line_no = ($i + 1); command = $lines[$i] }
            }
        }
    }
}

# ---------------------------------------------------------------- driver

function Invoke-WaSnapshotSet {
    param([string]$RunDir, [string]$SkipReason, [bool]$IncludePsHistory)
    $plan = @(
        @{ n = 'processes'; s = { Get-WaSnapProcess } },
        @{ n = 'services'; s = { Get-WaSnapService } },
        @{ n = 'drivers'; s = { Get-WaSnapDriver } },
        @{ n = 'scheduled_tasks'; s = { Get-WaSnapScheduledTask } },
        @{ n = 'tcp_connections'; s = { Get-WaSnapTcp } },
        @{ n = 'udp_endpoints'; s = { Get-WaSnapUdp } },
        @{ n = 'dns_cache'; s = { Get-WaSnapDnsCache } },
        @{ n = 'network_adapters'; s = { Get-WaSnapAdapter } },
        @{ n = 'firewall_profiles'; s = { Get-WaSnapFirewallProfile } },
        @{ n = 'firewall_rules'; s = { Get-WaSnapFirewallRule } },
        @{ n = 'installed_software'; s = { Get-WaSnapInstalledSoftware } },
        @{ n = 'autoruns'; s = { Get-WaSnapAutorun } },
        @{ n = 'local_users'; s = { Get-WaSnapLocalUser } },
        @{ n = 'local_admins'; s = { Get-WaSnapLocalAdmin } },
        @{ n = 'hotfixes'; s = { Get-WaSnapHotfix } },
        @{ n = 'defender_status'; s = { Get-WaSnapDefenderStatus } },
        @{ n = 'defender_threats'; s = { Get-WaSnapDefenderThreat } },
        @{ n = 'smb_shares'; s = { Get-WaSnapSmbShare } },
        @{ n = 'hosts_file'; s = { Get-WaSnapHostsFile } },
        @{ n = 'proxy'; s = { Get-WaSnapProxy } },
        @{ n = 'signatures'; s = { Get-WaSnapSignature } },
        @{ n = 'prefetch'; s = { Get-WaSnapPrefetch } },
        @{ n = 'wmi_subscriptions'; s = { Get-WaSnapWmiSubscription } },
        @{ n = 'ps_history'; s = { Get-WaSnapPsHistory } }
    )
    foreach ($p in $plan) {
        $skip = $SkipReason
        if (-not $skip -and $p.n -eq 'ps_history' -and -not $IncludePsHistory) { $skip = 'not requested (-IncludePsHistory)' }
        if (-not $skip) { Write-WaLog ("snapshot: {0}" -f $p.n) -NoConsole }
        Invoke-WaSnapshot -Name $p.n -Script $p.s -RunDir $RunDir -SkipReason $skip
    }
}
