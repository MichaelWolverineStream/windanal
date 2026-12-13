# windanal collector - common helpers (PowerShell 5.1 and 7 compatible).
# Dot-sourced by Invoke-WindanalCollect.ps1; shares state through $script: variables.

$script:WaInv = [System.Globalization.CultureInfo]::InvariantCulture
$script:WaUtf8 = New-Object System.Text.UTF8Encoding($false)
$script:WaLogPath = $null
$script:WaErrors = New-Object System.Collections.Generic.List[object]
$script:WaElevated = $false
$script:WaHostName = $env:COMPUTERNAME

# C# helper: event XML -> JSON line (flattening rules of docs/data-schema.md 1.2) and JSON string escaping.
# Written in C# 5 so that it compiles on Windows PowerShell 5.1 too.
$script:WaCSharp = @'
using System;
using System.Collections.Generic;
using System.Globalization;
using System.Text;
using System.Xml;

public static class WindanalFmt
{
    const int MaxValue = 16384;
    const int MaxBinary = 1024;
    const int MaxMessage = 2048;

    public static void AppendString(StringBuilder sb, string s)
    {
        if (s == null) { sb.Append("null"); return; }
        sb.Append('"');
        for (int i = 0; i < s.Length; i++)
        {
            char c = s[i];
            switch (c)
            {
                case '"': sb.Append("\\\""); break;
                case '\\': sb.Append("\\\\"); break;
                case '\n': sb.Append("\\n"); break;
                case '\r': sb.Append("\\r"); break;
                case '\t': sb.Append("\\t"); break;
                case '\b': sb.Append("\\b"); break;
                case '\f': sb.Append("\\f"); break;
                default:
                    if (c < 0x20) { sb.Append("\\u").Append(((int)c).ToString("x4", CultureInfo.InvariantCulture)); }
                    else if (char.IsHighSurrogate(c))
                    {
                        if (i + 1 < s.Length && char.IsLowSurrogate(s[i + 1])) { sb.Append(c).Append(s[i + 1]); i++; }
                        else { sb.Append((char)0xFFFD); }
                    }
                    else if (char.IsLowSurrogate(c)) { sb.Append((char)0xFFFD); }
                    else { sb.Append(c); }
                    break;
            }
        }
        sb.Append('"');
    }

    [System.Runtime.InteropServices.DllImport("kernel32.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode, SetLastError = true)]
    static extern uint GetLongPathName(string shortPath, StringBuilder longPath, uint bufferLength);

    // Expands 8.3 short names (C:\PROGRA~2\...); returns the input when it cannot be expanded.
    public static string LongPath(string path)
    {
        try
        {
            StringBuilder sb = new StringBuilder(1024);
            uint n = GetLongPathName(path, sb, (uint)sb.Capacity);
            if (n > 0 && n < sb.Capacity) return sb.ToString();
        }
        catch (Exception) { }
        return path;
    }

    static string Trunc(string s, int max, out bool truncated)
    {
        truncated = false;
        if (s.Length <= max) return s;
        truncated = true;
        int cut = max;
        if (cut > 0 && char.IsHighSurrogate(s[cut - 1])) cut--;
        return s.Substring(0, cut);
    }

    static string Attr(XmlElement e, string name)
    {
        if (!e.HasAttribute(name)) return null;
        return e.GetAttribute(name);
    }

    static void AppendIntOrNull(StringBuilder sb, string text)
    {
        long v;
        if (text != null && long.TryParse(text.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out v))
            sb.Append(v.ToString(CultureInfo.InvariantCulture));
        else
            sb.Append("null");
    }

    static void AppendStrOrNull(StringBuilder sb, string text)
    {
        if (string.IsNullOrEmpty(text)) sb.Append("null"); else AppendString(sb, text);
    }

    sealed class Flat
    {
        public List<string> Keys = new List<string>();
        public List<string> Vals = new List<string>();
        public Dictionary<string, int> Seen = new Dictionary<string, int>(StringComparer.Ordinal);
        public List<string> Truncated = new List<string>();
        public int Unnamed = 0;

        public void Add(string key, string raw, int max)
        {
            string val = raw;
            if (val == null || val.Length == 0 || val == "-" || val == "(NULL)" || val == "NULL") val = null;
            string finalKey = key;
            int n;
            if (Seen.TryGetValue(key, out n)) { n++; Seen[key] = n; finalKey = key + "_" + n.ToString(CultureInfo.InvariantCulture); }
            else { Seen[key] = 1; }
            if (val != null)
            {
                bool t;
                val = Trunc(val, max, out t);
                if (t) Truncated.Add(finalKey);
            }
            Keys.Add(finalKey);
            Vals.Add(val);
        }
    }

    static bool HasElementChildren(XmlElement e)
    {
        foreach (XmlNode n in e.ChildNodes) { if (n.NodeType == XmlNodeType.Element) return true; }
        return false;
    }

    static void FlattenElement(XmlElement e, string prefix, Flat f)
    {
        string key = prefix + e.LocalName;
        if (HasElementChildren(e))
        {
            foreach (XmlNode n in e.ChildNodes)
            {
                XmlElement c = n as XmlElement;
                if (c != null) FlattenElement(c, key + ".", f);
            }
        }
        else
        {
            f.Add(key, e.InnerText, MaxValue);
        }
    }

    public static string EventToJson(string xml, string channelFallback, string message)
    {
        string provider = null, eventId = null, version = null, level = null, task = null, opcode = null,
               keywords = null, systemTime = null, recordId = null, activity = null, pid = null, tid = null,
               channel = null, computer = null, sid = null;
        Flat f = new Flat();

        XmlDocument d = new XmlDocument();
        d.XmlResolver = null;
        d.LoadXml(xml);
        XmlElement root = d.DocumentElement;
        foreach (XmlNode rn in root.ChildNodes)
        {
            XmlElement re = rn as XmlElement;
            if (re == null) continue;
            string ln = re.LocalName;
            if (ln == "System")
            {
                foreach (XmlNode sn in re.ChildNodes)
                {
                    XmlElement se = sn as XmlElement;
                    if (se == null) continue;
                    switch (se.LocalName)
                    {
                        case "Provider": provider = Attr(se, "Name"); break;
                        case "EventID": eventId = se.InnerText; break;
                        case "Version": version = se.InnerText; break;
                        case "Level": level = se.InnerText; break;
                        case "Task": task = se.InnerText; break;
                        case "Opcode": opcode = se.InnerText; break;
                        case "Keywords": keywords = se.InnerText; break;
                        case "TimeCreated": systemTime = Attr(se, "SystemTime"); break;
                        case "EventRecordID": recordId = se.InnerText; break;
                        case "Correlation": activity = Attr(se, "ActivityID"); break;
                        case "Execution": pid = Attr(se, "ProcessID"); tid = Attr(se, "ThreadID"); break;
                        case "Channel": channel = se.InnerText; break;
                        case "Computer": computer = se.InnerText; break;
                        case "Security": sid = Attr(se, "UserID"); break;
                    }
                }
            }
            else if (ln == "EventData")
            {
                foreach (XmlNode dn in re.ChildNodes)
                {
                    XmlElement de = dn as XmlElement;
                    if (de == null) continue;
                    if (de.LocalName == "Data")
                    {
                        string name = Attr(de, "Name");
                        if (string.IsNullOrEmpty(name))
                        {
                            f.Unnamed++;
                            name = "_" + f.Unnamed.ToString(CultureInfo.InvariantCulture);
                        }
                        f.Add(name, de.InnerText, MaxValue);
                    }
                    else if (de.LocalName == "Binary")
                    {
                        f.Add("_binary", de.InnerText, MaxBinary);
                    }
                    else
                    {
                        FlattenElement(de, "", f);
                    }
                }
            }
            else if (ln == "UserData")
            {
                List<XmlElement> kids = new List<XmlElement>();
                foreach (XmlNode un in re.ChildNodes)
                {
                    XmlElement ue = un as XmlElement;
                    if (ue != null) kids.Add(ue);
                }
                if (kids.Count == 1)
                {
                    foreach (XmlNode wn in kids[0].ChildNodes)
                    {
                        XmlElement we = wn as XmlElement;
                        if (we != null) FlattenElement(we, "", f);
                    }
                }
                else
                {
                    foreach (XmlElement k in kids) FlattenElement(k, "", f);
                }
            }
        }

        StringBuilder sb = new StringBuilder(1024);

        DateTime dt;
        if (!DateTime.TryParse(systemTime, CultureInfo.InvariantCulture,
                DateTimeStyles.AdjustToUniversal | DateTimeStyles.AssumeUniversal, out dt))
            dt = new DateTime(1601, 1, 1, 0, 0, 0, DateTimeKind.Utc);
        dt = DateTime.SpecifyKind(dt, DateTimeKind.Utc);
        string tsUtc = dt.ToString("yyyy-MM-dd'T'HH:mm:ss.fffffff'Z'", CultureInfo.InvariantCulture);
        string tsLocal;
        try
        {
            TimeSpan off = TimeZoneInfo.Local.GetUtcOffset(dt);
            DateTime loc = dt + off;
            string sign = off < TimeSpan.Zero ? "-" : "+";
            TimeSpan a = off < TimeSpan.Zero ? off.Negate() : off;
            tsLocal = loc.ToString("yyyy-MM-dd'T'HH:mm:ss.fffffff", CultureInfo.InvariantCulture) + sign +
                      a.Hours.ToString("00", CultureInfo.InvariantCulture) + ":" + a.Minutes.ToString("00", CultureInfo.InvariantCulture);
        }
        catch (Exception)
        {
            tsLocal = dt.ToString("yyyy-MM-dd'T'HH:mm:ss.fffffff", CultureInfo.InvariantCulture) + "+00:00";
        }

        long eid = 0;
        if (eventId != null) long.TryParse(eventId.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out eid);
        eid = eid & 0xFFFF;

        string kw = null;
        if (keywords != null)
        {
            string k = keywords.Trim();
            ulong kv;
            if (k.StartsWith("0x", StringComparison.OrdinalIgnoreCase) &&
                ulong.TryParse(k.Substring(2), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out kv))
                kw = "0x" + kv.ToString("X", CultureInfo.InvariantCulture);
        }

        long rid = 0;
        if (recordId != null) long.TryParse(recordId.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out rid);

        string act = null;
        if (!string.IsNullOrEmpty(activity))
        {
            Guid g;
            if (Guid.TryParse(activity, out g)) act = g.ToString("D"); else act = activity;
        }

        string chan = string.IsNullOrEmpty(channel) ? channelFallback : channel;
        if (string.IsNullOrEmpty(computer)) computer = "unknown";

        sb.Append("{\"ts_utc\":"); AppendString(sb, tsUtc);
        sb.Append(",\"ts_local\":"); AppendString(sb, tsLocal);
        sb.Append(",\"host\":"); AppendString(sb, computer);
        sb.Append(",\"channel\":"); AppendString(sb, chan == null ? "" : chan);
        sb.Append(",\"provider\":"); AppendString(sb, provider == null ? "" : provider);
        sb.Append(",\"event_id\":").Append(eid.ToString(CultureInfo.InvariantCulture));
        sb.Append(",\"version\":"); AppendIntOrNull(sb, version);
        sb.Append(",\"level\":"); AppendIntOrNull(sb, level);
        sb.Append(",\"task\":"); AppendIntOrNull(sb, task);
        sb.Append(",\"opcode\":"); AppendIntOrNull(sb, opcode);
        sb.Append(",\"keywords\":"); AppendStrOrNull(sb, kw);
        sb.Append(",\"record_id\":").Append(rid.ToString(CultureInfo.InvariantCulture));
        sb.Append(",\"pid\":"); AppendIntOrNull(sb, pid);
        sb.Append(",\"tid\":"); AppendIntOrNull(sb, tid);
        sb.Append(",\"user_sid\":"); AppendStrOrNull(sb, sid);
        sb.Append(",\"activity_id\":"); AppendStrOrNull(sb, act);
        sb.Append(",\"data\":{");
        for (int i = 0; i < f.Keys.Count; i++)
        {
            if (i > 0) sb.Append(',');
            AppendString(sb, f.Keys[i]);
            sb.Append(':');
            AppendStrOrNull(sb, f.Vals[i]);
        }
        sb.Append('}');
        sb.Append(",\"message\":");
        if (message == null || message.Trim().Length == 0) sb.Append("null");
        else { bool mt; AppendString(sb, Trunc(message, MaxMessage, out mt)); }
        if (f.Truncated.Count > 0)
        {
            sb.Append(",\"truncated_fields\":[");
            for (int i = 0; i < f.Truncated.Count; i++)
            {
                if (i > 0) sb.Append(',');
                AppendString(sb, f.Truncated[i]);
            }
            sb.Append(']');
        }
        sb.Append('}');
        return sb.ToString();
    }
}
'@

function Initialize-WaHelper {
    if ('WindanalFmt' -as [type]) { return }
    $refs = @()
    if ($PSVersionTable.PSEdition -eq 'Desktop') { $refs = @('System.Xml') }
    if ($refs.Count -gt 0) {
        Add-Type -TypeDefinition $script:WaCSharp -Language CSharp -ReferencedAssemblies $refs
    } else {
        Add-Type -TypeDefinition $script:WaCSharp -Language CSharp
    }
}

function Write-WaLog {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true, Position = 0)][string]$Message,
        [ValidateSet('INFO', 'WARN', 'ERROR')][string]$Level = 'INFO',
        [switch]$NoConsole
    )
    $stamp = (Get-Date).ToString("yyyy-MM-dd'T'HH:mm:ss.fffzzz", $script:WaInv)
    $line = '{0} [{1}] {2}' -f $stamp, $Level, $Message
    if ($script:WaLogPath) {
        try { [System.IO.File]::AppendAllText($script:WaLogPath, $line + "`n", $script:WaUtf8) } catch { Write-Verbose "log write failed: $_" }
    }
    if (-not $NoConsole) {
        if ($Level -eq 'INFO') { Write-Information -MessageData $Message -InformationAction Continue }
        else { Write-Warning $Message }
    }
}

function Get-WaErrorMessage {
    param($ErrorObject)
    if ($null -eq $ErrorObject) { return '' }
    $ex = $ErrorObject
    if ($ErrorObject -is [System.Management.Automation.ErrorRecord]) { $ex = $ErrorObject.Exception }
    $msg = $ex.Message
    $inner = $ex.InnerException
    $depth = 0
    while ($null -ne $inner -and $depth -lt 4) {
        if ($inner.Message -and $msg -notlike "*$($inner.Message)*") { $msg = $msg + ' | ' + $inner.Message }
        $inner = $inner.InnerException
        $depth++
    }
    $msg = $msg -replace '^Exception calling "[^"]*" with "\d+" argument\(s\): "?', '' -replace '"$', ''
    return (($msg -replace '\s+', ' ').Trim())
}

function Test-WaDenied {
    param($ErrorObject)
    if ($null -eq $ErrorObject) { return $false }
    $ex = $ErrorObject
    if ($ErrorObject -is [System.Management.Automation.ErrorRecord]) { $ex = $ErrorObject.Exception }
    $depth = 0
    while ($null -ne $ex -and $depth -lt 6) {
        if ($ex -is [System.UnauthorizedAccessException]) { return $true }
        if ($ex.Message -match '(?i)access (is )?denied|unauthorized|elevat|administrator|0x80070005|privilege') { return $true }
        $ex = $ex.InnerException
        $depth++
    }
    return $false
}

function Add-WaError {
    param([string]$Stage, [string]$Target, [string]$Message)
    $script:WaErrors.Add([ordered]@{ stage = $Stage; target = $(if ($Target) { $Target } else { $null }); message = $Message })
    Write-WaLog ("[{0}] {1}: {2}" -f $Stage, $Target, $Message) -Level WARN -NoConsole
}

function Test-WaElevated {
    try {
        $id = [System.Security.Principal.WindowsIdentity]::GetCurrent()
        $p = New-Object System.Security.Principal.WindowsPrincipal($id)
        return $p.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
    } catch { return $false }
}

function Format-WaUtc {
    # Any DateTime/DateTimeOffset -> ISO-8601 UTC string with 7 fractional digits; null for null/epoch-ish values.
    param($Value)
    if ($null -eq $Value) { return $null }
    try {
        if ($Value -is [System.DateTimeOffset]) { $dt = $Value.UtcDateTime }
        elseif ($Value -is [datetime]) { $dt = $Value.ToUniversalTime() }
        else { $dt = ([datetime]$Value).ToUniversalTime() }
    } catch { return $null }
    if ($dt.Year -lt 1970) { return $null }
    return $dt.ToString("yyyy-MM-dd'T'HH:mm:ss.fffffff'Z'", $script:WaInv)
}

function Format-WaLocal {
    param([datetime]$Utc)
    $dto = [System.DateTimeOffset]::new([datetime]::SpecifyKind($Utc, [System.DateTimeKind]::Utc)).ToLocalTime()
    return $dto.ToString("yyyy-MM-dd'T'HH:mm:ss.fffffffzzz", $script:WaInv)
}

function Get-WaSafeName {
    param([string]$Name)
    $safe = $Name -replace '[^A-Za-z0-9._-]', '_'
    # CON, NUL, COM1 ... are device names on Windows, even with an extension (CON.jsonl).
    if ($safe -match '^(?i)(CON|PRN|AUX|NUL|COM[0-9]|LPT[0-9])(\.|$)') { $safe = '_' + $safe }
    return $safe
}

$script:WaAdminSids = @('S-1-5-32-544', 'S-1-5-18')   # BUILTIN\Administrators, LocalSystem

function Test-WaLinkPath {
    # True for a junction or symbolic link. Cloud-file placeholders (OneDrive) have no LinkType.
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) { return $false }
    return ((Get-Item -LiteralPath $Path -Force).LinkType -in @('Junction', 'SymbolicLink'))
}

function New-WaAdminDirectorySecurity {
    # Owner Administrators; no inherited ACEs; Administrators + SYSTEM full control; the running account read-only.
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Builds an object; changes nothing.')]
    param()
    $sec = New-Object System.Security.AccessControl.DirectorySecurity
    $sec.SetOwner((New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544')))
    $sec.SetAccessRuleProtection($true, $false)
    $inh = [System.Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'
    $none = [System.Security.AccessControl.PropagationFlags]::None
    foreach ($sid in $script:WaAdminSids) {
        $sec.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
                    (New-Object System.Security.Principal.SecurityIdentifier($sid)), 'FullControl', $inh, $none, 'Allow')))
    }
    $me = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
    $sec.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($me, 'ReadAndExecute', $inh, $none, 'Allow')))
    return $sec
}

function New-WaRunDirectory {
    # Creates a new, empty run folder and returns its path. In an elevated run the folder is created with an
    # admin-only ACL in one step and then checked (owner Administrators/SYSTEM, not a link, empty): an
    # unelevated program can neither pre-create it nor plant junctions in it while the elevated collector
    # writes there. Reset-WaAcl opens it up for the unelevated analyzer at the end.
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Creates only the collector''s own output folder.')]
    param([string]$OutDir, [string]$RunName, [bool]$Elevated)
    if ($Elevated -and (Test-WaLinkPath $OutDir)) {
        throw "Refusing to collect into '$OutDir': it is a junction or symbolic link. Pass -OutDir with a real folder."
    }
    if (-not (Test-Path -LiteralPath $OutDir)) { New-Item -ItemType Directory -Path $OutDir -Force | Out-Null }
    for ($n = 1; $n -le 100; $n++) {
        $dir = Join-Path $OutDir $(if ($n -eq 1) { $RunName } else { '{0}-{1}' -f $RunName, $n })
        if (Test-Path -LiteralPath $dir) { continue }
        if (-not $Elevated) {
            try { New-Item -ItemType Directory -Path $dir -ErrorAction Stop | Out-Null; return $dir }
            catch { if (Test-Path -LiteralPath $dir) { continue } throw }
        }
        $sec = New-WaAdminDirectorySecurity
        # Both APIs do nothing if the folder appeared in the meantime, hence the ownership check below.
        if ($PSVersionTable.PSEdition -eq 'Core') {
            [System.IO.FileSystemAclExtensions]::Create((New-Object System.IO.DirectoryInfo($dir)), $sec)
        } else {
            [void][System.IO.Directory]::CreateDirectory($dir, $sec)
        }
        $owner = (Get-Acl -LiteralPath $dir).GetOwner([System.Security.Principal.SecurityIdentifier]).Value
        $isLink = Test-WaLinkPath $dir
        $entries = @(Get-ChildItem -LiteralPath $dir -Force -ErrorAction SilentlyContinue).Count
        if ($isLink -or ($script:WaAdminSids -notcontains $owner) -or $entries -gt 0) {
            throw (("Run folder '{0}' was created or changed by another program (owner {1}, link {2}, {3} entries). " +
                    "Collection stopped; inspect the folder from an elevated shell.") -f $dir, $owner, $isLink, $entries)
        }
        return $dir
    }
    throw "No free run folder name under '$OutDir'."
}

function Add-WaJsonValue {
    param([System.Text.StringBuilder]$Sb, $Value, [int]$Depth)
    if ($null -eq $Value -or $Value -is [System.DBNull]) { [void]$Sb.Append('null'); return }
    if ($Value -is [string]) { [WindanalFmt]::AppendString($Sb, $Value); return }
    if ($Value -is [bool]) { [void]$Sb.Append($(if ($Value) { 'true' } else { 'false' })); return }
    if ($Value -is [System.Enum]) { [WindanalFmt]::AppendString($Sb, $Value.ToString()); return }
    if ($Value -is [datetime] -or $Value -is [System.DateTimeOffset]) {
        $s = Format-WaUtc $Value
        [WindanalFmt]::AppendString($Sb, $s); return
    }
    if ($Value -is [byte] -or $Value -is [sbyte] -or $Value -is [int16] -or $Value -is [uint16] -or
        $Value -is [int32] -or $Value -is [uint32] -or $Value -is [int64] -or $Value -is [uint64]) {
        [void]$Sb.Append(([System.IConvertible]$Value).ToString($script:WaInv)); return
    }
    if ($Value -is [double] -or $Value -is [single]) {
        if ([double]::IsNaN([double]$Value) -or [double]::IsInfinity([double]$Value)) { [void]$Sb.Append('null') }
        else { [void]$Sb.Append(([double]$Value).ToString('R', $script:WaInv)) }
        return
    }
    if ($Value -is [decimal]) { [void]$Sb.Append($Value.ToString($script:WaInv)); return }
    if ($Value -is [char] -or $Value -is [guid] -or $Value -is [version] -or $Value -is [timespan] -or $Value -is [uri]) {
        [WindanalFmt]::AppendString($Sb, $Value.ToString()); return
    }
    if ($Depth -gt 14) { [WindanalFmt]::AppendString($Sb, $Value.ToString()); return }
    if ($Value -is [System.Collections.IDictionary]) {
        [void]$Sb.Append('{')
        $first = $true
        foreach ($k in $Value.Keys) {
            if (-not $first) { [void]$Sb.Append(',') }
            $first = $false
            [WindanalFmt]::AppendString($Sb, [string]$k)
            [void]$Sb.Append(':')
            Add-WaJsonValue -Sb $Sb -Value $Value[$k] -Depth ($Depth + 1)
        }
        [void]$Sb.Append('}')
        return
    }
    if ($Value -is [System.Collections.IEnumerable]) {
        [void]$Sb.Append('[')
        $first = $true
        foreach ($e in $Value) {
            if (-not $first) { [void]$Sb.Append(',') }
            $first = $false
            Add-WaJsonValue -Sb $Sb -Value $e -Depth ($Depth + 1)
        }
        [void]$Sb.Append(']')
        return
    }
    if ($Value -is [System.Management.Automation.PSCustomObject]) {
        [void]$Sb.Append('{')
        $first = $true
        foreach ($p in $Value.PSObject.Properties) {
            if (-not $first) { [void]$Sb.Append(',') }
            $first = $false
            [WindanalFmt]::AppendString($Sb, $p.Name)
            [void]$Sb.Append(':')
            Add-WaJsonValue -Sb $Sb -Value $p.Value -Depth ($Depth + 1)
        }
        [void]$Sb.Append('}')
        return
    }
    [WindanalFmt]::AppendString($Sb, $Value.ToString())
}

function ConvertTo-WaJson {
    # Own serializer: identical output on 5.1 and 7, arrays never collapse, no \/Date()\/ surprises.
    param($InputObject)
    $sb = New-Object System.Text.StringBuilder 4096
    Add-WaJsonValue -Sb $sb -Value $InputObject -Depth 0
    return $sb.ToString()
}

function Write-WaJsonFile {
    param([string]$Path, $Object)
    $dir = Split-Path -Parent $Path
    if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    [System.IO.File]::WriteAllText($Path, (ConvertTo-WaJson $Object), $script:WaUtf8)
}

function Get-WaWindanalHistory {
    # Earlier windanal activity on this machine, so the analyzer can tell it apart from the user's own:
    # collector runs (run folders in OutDir: start, duration, process id) and Enable-WindanalTelemetry
    # applies (its backups). Only reads these files; unreadable or foreign ones are skipped.
    param([string]$OutDir, [string]$TelemetryDir, [string]$ExcludeRunDir)
    $collections = New-Object System.Collections.Generic.List[object]
    $telemetry = New-Object System.Collections.Generic.List[object]
    if ($OutDir -and (Test-Path -LiteralPath $OutDir -PathType Container)) {
        foreach ($d in @(Get-ChildItem -LiteralPath $OutDir -Directory -ErrorAction SilentlyContinue)) {
            if ($ExcludeRunDir -and ($d.FullName.TrimEnd('\') -eq $ExcludeRunDir.TrimEnd('\'))) { continue }
            $mf = Join-Path $d.FullName 'manifest.json'
            $logFile = Join-Path $d.FullName 'collector.log'
            if (Test-Path -LiteralPath $mf -PathType Leaf) {
                try {
                    $m = Get-Content -LiteralPath $mf -Raw -Encoding UTF8 | ConvertFrom-Json
                    if ($m.collector.name -ne 'windanal-collector') { continue }
                    $collections.Add([ordered]@{
                            start_utc        = Format-WaUtc $m.collected_utc
                            duration_seconds = $m.duration_seconds
                            pid              = $m.collector.pid
                        })
                } catch { continue }
            } elseif (Test-Path -LiteralPath $logFile -PathType Leaf) {
                # a run that stopped before writing its manifest: folder creation .. last log line
                $last = (Get-Item -LiteralPath $logFile).LastWriteTimeUtc
                $collections.Add([ordered]@{
                        start_utc        = Format-WaUtc $d.CreationTimeUtc
                        duration_seconds = [math]::Round(($last - $d.CreationTimeUtc).TotalSeconds, 2)
                        pid              = $null
                    })
            }
        }
    }
    if ($TelemetryDir -and (Test-Path -LiteralPath $TelemetryDir -PathType Container)) {
        foreach ($f in @(Get-ChildItem -LiteralPath $TelemetryDir -Filter 'telemetry-backup-*.json' -File -ErrorAction SilentlyContinue)) {
            try {
                $b = Get-Content -LiteralPath $f.FullName -Raw -Encoding UTF8 | ConvertFrom-Json
                if ($b.tool -ne 'windanal-telemetry') { continue }
                $telemetry.Add([ordered]@{ created_utc = Format-WaUtc $b.createdUtc; file = $f.Name })
            } catch { continue }
        }
    }
    return [ordered]@{ collections = $collections.ToArray(); telemetry = $telemetry.ToArray() }
}

function Get-WaRegValue {
    param([string]$Path, [string]$Name)
    try {
        $item = Get-ItemProperty -LiteralPath $Path -Name $Name -ErrorAction Stop
        return $item.$Name
    } catch { return $null }
}

function ConvertTo-WaNullIfEmpty {
    param($Value)
    if ($null -eq $Value) { return $null }
    $s = [string]$Value
    if ($s.Length -eq 0) { return $null }
    return $s
}

function Invoke-WaNative {
    # Runs a native command, capturing merged output as strings; never throws.
    param([string]$FilePath, [string[]]$Arguments, [string]$WorkingDirectory)
    $ErrorActionPreference = 'Continue'
    $result = [ordered]@{ exit_code = $null; output = @() }
    $pushed = $false
    try {
        if ($WorkingDirectory) { Push-Location -LiteralPath $WorkingDirectory; $pushed = $true }
        $lines = @(& $FilePath @Arguments 2>&1 | ForEach-Object { [string]$_ })
        $result.exit_code = $LASTEXITCODE
        $result.output = $lines
    } catch {
        $result.exit_code = -1
        $result.output = @(Get-WaErrorMessage $_)
    } finally {
        if ($pushed) { Pop-Location }
    }
    return $result
}
