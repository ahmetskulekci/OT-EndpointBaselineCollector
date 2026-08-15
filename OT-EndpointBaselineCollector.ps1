<#
    OT Endpoint Baseline Collector
    ================================================================
    PURPOSE
        Collects a raw security-configuration and inventory baseline
        from a single Windows endpoint (Windows 7 through Windows 10)
        operating in an OT / industrial-control environment, and
        writes it to one JSON file.

    THIS SCRIPT IS READ-ONLY / COLLECTION-ONLY
        - It writes NO registry keys, starts/stops NO services,
          modifies NO files, and performs NO remediation.
        - Its ONLY write operation is the final JSON report file.
        - It performs NO active network probes (no Test-Connection,
          no Test-WSMan, no outbound HTTP). Remote-access state
          (RDP/WinRM) is read from local service state and registry
          only. Assume the target host is air-gapped.
        - It does NOT render a verdict. It does not decide whether a
          value is "good" or "bad", does not map service names to
          "this is SCADA", does not resolve SIDs to make a judgment,
          and does not compare against localized strings to infer
          pass/fail. All of that belongs to a separate analyzer that
          consumes this script's JSON output. This script only dumps
          raw values into a fixed schema.

    COMPATIBILITY
        Written to run unmodified on PowerShell 2.0 through the
        PowerShell version shipped with the newest Windows 10 image.
        - No ConvertTo-Json (PS 3.0+) — a manual recursive JSON
          serializer is implemented in Layer 5.
        - No hard dependency on any modern cmdlet. Every modern
          cmdlet (Get-NetFirewallProfile, Get-BitLockerVolume,
          Get-MpComputerStatus, Confirm-SecureBootUEFI, etc.) is
          used ONLY if a Layer-1 capability probe finds it present;
          otherwise the script falls back to WMI / registry / a
          built-in console tool (netsh, auditpol, manage-bde, etc).
        - Zero external module dependency. Single file.
        - Windows XP / Server 2003 are OUT OF SCOPE. The script will
          not crash on XP (every check is wrapped in try/catch) but
          no XP-specific code path is written; XP is handled by hand
          elsewhere.

    OUTPUT
        A single JSON file named "<MACHINENAME>.json", written to
        the path in $OutputPath (configurable below / via -OutputPath).

    FLAGS
        -OutputPath <path>   Override the output JSON file location.
        -ScanFiles           Opt-in, disk-I/O-heavy cleartext-password
                              string scan (section N). Off by default.
                              Even when enabled, the scan NEVER writes
                              the matched line content to the report —
                              only file path + line number — so the
                              report itself can never carry a leaked
                              secret.

    No sample invocation is included at the bottom of this file by
    design — run it explicitly in your own environment.
    ================================================================
#>

param(
    [string]$OutputPath = $null,
    [switch]$ScanFiles
)

#region ===================== GLOBAL CONFIGURATION =====================

$ScriptVersion = '1.0.0'

if (-not $OutputPath) {
    $scriptDir = $null
    try { $scriptDir = Split-Path -Path $MyInvocation.MyCommand.Path -Parent -ErrorAction SilentlyContinue } catch { $scriptDir = $null }
    if (-not $scriptDir) { $scriptDir = (Get-Location).Path }
    $OutputPath = Join-Path -Path $scriptDir -ChildPath ("{0}.json" -f $env:COMPUTERNAME)
}

# Section N (cleartext scan) configuration — only used when -ScanFiles is passed.
$CleartextScanRoots = @("$env:SystemDrive\", $env:ProgramData)
$CleartextScanExcludeDirs = @(
    (Join-Path $env:SystemDrive 'Windows'),
    (Join-Path $env:SystemDrive 'Program Files'),
    (Join-Path $env:SystemDrive 'Program Files (x86)'),
    (Join-Path $env:SystemDrive '$Recycle.Bin')
)
$CleartextScanExtensions = @('.txt', '.ini', '.cfg', '.xml', '.config')
$CleartextScanMaxFileSizeBytes = 5MB
$CleartextScanPatterns = @('password\s*[:=]', 'pwd\s*[:=]', 'passwd\s*[:=]', 'pass\s*[:=]')

#endregion

#region ===================== LOW-IZ / PROGRESS HELPERS =====================

try {
    (Get-Process -Id $PID).PriorityClass = [System.Diagnostics.ProcessPriorityClass]::Idle
} catch { }

function Write-Progress-Line {
    param([string]$Message)
    Write-Host ("[+] {0}" -f $Message)
}

#endregion

#region ===================== LAYER 1 — PLATFORM PROBE =====================
# Runs once at start. Produces a capability table. Every later decision in
# this script is made by asking "do I have capability X?" — never by asking
# "what OS version am I on?".

function Get-PlatformCapabilities {
    $caps = New-Object System.Collections.Specialized.OrderedDictionary
    $caps['PSMajor'] = $PSVersionTable.PSVersion.Major
    $caps['PSMinor'] = $PSVersionTable.PSVersion.Minor
    $caps['HasNetFirewallCmdlet']            = [bool](Get-Command Get-NetFirewallProfile -ErrorAction SilentlyContinue)
    $caps['HasNetFirewallRuleCmdlet']        = [bool](Get-Command Get-NetFirewallRule -ErrorAction SilentlyContinue)
    $caps['HasBitLockerCmdlet']              = [bool](Get-Command Get-BitLockerVolume -ErrorAction SilentlyContinue)
    $caps['HasDefenderStatusCmdlet']         = [bool](Get-Command Get-MpComputerStatus -ErrorAction SilentlyContinue)
    $caps['HasDefenderPreferenceCmdlet']     = [bool](Get-Command Get-MpPreference -ErrorAction SilentlyContinue)
    $caps['HasSecureBootCmdlet']             = [bool](Get-Command Confirm-SecureBootUEFI -ErrorAction SilentlyContinue)
    $caps['HasNetRouteCmdlet']               = [bool](Get-Command Get-NetRoute -ErrorAction SilentlyContinue)
    $caps['HasNetTcpConnectionCmdlet']       = [bool](Get-Command Get-NetTCPConnection -ErrorAction SilentlyContinue)
    $caps['HasNetUdpEndpointCmdlet']         = [bool](Get-Command Get-NetUDPEndpoint -ErrorAction SilentlyContinue)
    $caps['HasAppLockerCmdlet']              = [bool](Get-Command Get-AppLockerPolicy -ErrorAction SilentlyContinue)
    $caps['HasScheduledTaskCmdlet']          = [bool](Get-Command Get-ScheduledTask -ErrorAction SilentlyContinue)
    $caps['HasWindowsOptionalFeatureCmdlet'] = [bool](Get-Command Get-WindowsOptionalFeature -ErrorAction SilentlyContinue)
    $caps['HasWinEventCmdlet']               = [bool](Get-Command Get-WinEvent -ErrorAction SilentlyContinue)
    $caps['HasLocalUserCmdlet']              = [bool](Get-Command Get-LocalUser -ErrorAction SilentlyContinue)
    $caps['HasLocalGroupMemberCmdlet']       = [bool](Get-Command Get-LocalGroupMember -ErrorAction SilentlyContinue)
    $caps['HasAuditPolExe']                  = [bool](Get-Command auditpol.exe -ErrorAction SilentlyContinue)
    $caps['HasNetshExe']                     = [bool](Get-Command netsh.exe -ErrorAction SilentlyContinue)
    $caps['HasManageBdeExe']                 = [bool](Get-Command manage-bde.exe -ErrorAction SilentlyContinue)
    $caps['HasNetstatExe']                   = [bool](Get-Command netstat.exe -ErrorAction SilentlyContinue)
    return $caps
}

#endregion

#region ===================== LAYER 4 — FIXED SCHEMA CONTRACT =====================
# Every single check, regardless of platform or method, returns exactly this
# shape. status distinguishes:
#   ok              value was read successfully
#   absent          the key/value/feature does not exist on this host
#   error           the query itself failed (exception, access denied, etc.)
#   not_applicable  the concept does not exist on this platform (e.g. Secure
#                   Boot on legacy BIOS / Windows 7)
#   manual          cannot be measured by software (e.g. BIOS password)

function New-CheckResult {
    param(
        [string]$Id,
        [string]$Category,
        $Value,
        [string]$Status,
        $Raw
    )
    $h = New-Object System.Collections.Specialized.OrderedDictionary
    $h['id'] = $Id
    $h['category'] = $Category
    $h['value'] = $Value
    $h['status'] = $Status
    if ($PSBoundParameters.ContainsKey('Raw')) { $h['raw'] = $Raw }
    return $h
}

# Safety-net wrapper: every check function already carries its own
# try/catch and always returns a New-CheckResult shape. This wrapper is a
# second line of defense — if a check function has a bug and throws
# anyway, the overall collection loop still does not stop; that one check
# becomes status='error' and everything else keeps running.
function Invoke-CheckSafely {
    param(
        [string]$Id,
        [string]$Category,
        [scriptblock]$ScriptBlock
    )
    try {
        $result = & $ScriptBlock
        if ($result -eq $null) {
            return New-CheckResult -Id $Id -Category $Category -Value $null -Status 'error' -Raw 'Check function returned no result'
        }
        return $result
    } catch {
        return New-CheckResult -Id $Id -Category $Category -Value $null -Status 'error' -Raw $_.Exception.Message
    }
}

#endregion

#region ===================== LAYER 5 — MANUAL JSON SERIALIZER =====================
# PS 2.0 has no ConvertTo-Json. This recursive serializer supports:
# hashtables / ordered dictionaries, arrays / any IEnumerable, scalars,
# $null, and — as a fallback — arbitrary objects (e.g. a WMI object handed
# in directly) by flattening their properties. Unprintable/binary strings
# are base64-encoded rather than written raw.

function Test-StringIsBinaryLike {
    param([string]$Value)
    if ($Value -eq $null) { return $false }
    $chars = $Value.ToCharArray()
    foreach ($ch in $chars) {
        $code = [int]$ch
        if ($code -eq 0) { return $true }
        if ($code -lt 32 -and $code -ne 9 -and $code -ne 10 -and $code -ne 13) { return $true }
    }
    return $false
}

function ConvertTo-JsonEscapedString {
    param([string]$Value)
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append('"')
    $chars = $Value.ToCharArray()
    foreach ($ch in $chars) {
        $code = [int]$ch
        if ($ch -eq '"') { [void]$sb.Append('\"') }
        elseif ($ch -eq '\') { [void]$sb.Append('\\') }
        elseif ($code -eq 8) { [void]$sb.Append('\b') }
        elseif ($code -eq 9) { [void]$sb.Append('\t') }
        elseif ($code -eq 10) { [void]$sb.Append('\n') }
        elseif ($code -eq 12) { [void]$sb.Append('\f') }
        elseif ($code -eq 13) { [void]$sb.Append('\r') }
        elseif ($code -lt 32) { [void]$sb.Append([string]::Format('\u{0:x4}', $code)) }
        else { [void]$sb.Append($ch) }
    }
    [void]$sb.Append('"')
    return $sb.ToString()
}

function ConvertTo-JsonManual {
    param(
        $InputObject,
        [int]$Depth = 0
    )
    $maxDepth = 20

    if ($InputObject -eq $null) { return 'null' }
    if ($Depth -gt $maxDepth) { return (ConvertTo-JsonEscapedString -Value '<max-depth-exceeded>') }

    if ($InputObject -is [bool]) {
        if ($InputObject) { return 'true' } else { return 'false' }
    }

    if (($InputObject -is [byte]) -or ($InputObject -is [sbyte]) -or ($InputObject -is [int16]) -or
        ($InputObject -is [uint16]) -or ($InputObject -is [int32]) -or ($InputObject -is [uint32]) -or
        ($InputObject -is [int64]) -or ($InputObject -is [uint64]) -or ($InputObject -is [double]) -or
        ($InputObject -is [single]) -or ($InputObject -is [decimal])) {
        return $InputObject.ToString([System.Globalization.CultureInfo]::InvariantCulture)
    }

    if ($InputObject -is [string]) {
        if (Test-StringIsBinaryLike -Value $InputObject) {
            $b64 = [System.Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($InputObject))
            $wrapper = New-Object System.Collections.Specialized.OrderedDictionary
            $wrapper['__encoding'] = 'base64'
            $wrapper['__value'] = $b64
            return (ConvertTo-JsonManual -InputObject $wrapper -Depth ($Depth + 1))
        }
        return (ConvertTo-JsonEscapedString -Value $InputObject)
    }

    if ($InputObject -is [System.Collections.IDictionary]) {
        $sb = New-Object System.Text.StringBuilder
        [void]$sb.Append('{')
        $first = $true
        foreach ($key in $InputObject.Keys) {
            if (-not $first) { [void]$sb.Append(',') }
            $first = $false
            [void]$sb.Append((ConvertTo-JsonEscapedString -Value ([string]$key)))
            [void]$sb.Append(':')
            [void]$sb.Append((ConvertTo-JsonManual -InputObject $InputObject[$key] -Depth ($Depth + 1)))
        }
        [void]$sb.Append('}')
        return $sb.ToString()
    }

    if ($InputObject -is [System.Collections.IEnumerable]) {
        $sb = New-Object System.Text.StringBuilder
        [void]$sb.Append('[')
        $first = $true
        foreach ($item in $InputObject) {
            if (-not $first) { [void]$sb.Append(',') }
            $first = $false
            [void]$sb.Append((ConvertTo-JsonManual -InputObject $item -Depth ($Depth + 1)))
        }
        [void]$sb.Append(']')
        return $sb.ToString()
    }

    # Fallback: flatten an arbitrary object (e.g. a raw WMI object) by walking its properties.
    try {
        $propsDict = New-Object System.Collections.Specialized.OrderedDictionary
        foreach ($prop in $InputObject.PSObject.Properties) {
            if ($prop.Name.StartsWith('__')) { continue }
            if (($prop.Name -eq 'PSComputerName') -or ($prop.Name -eq 'PSShowComputerName')) { continue }
            $propValue = $null
            try { $propValue = $prop.Value } catch { $propValue = $null }
            $propsDict[$prop.Name] = $propValue
        }
        return (ConvertTo-JsonManual -InputObject $propsDict -Depth ($Depth + 1))
    } catch {
        return (ConvertTo-JsonEscapedString -Value ($InputObject.ToString()))
    }
}

function Write-JsonReport {
    param($ReportObject, [string]$Path)
    $json = ConvertTo-JsonManual -InputObject $ReportObject -Depth 0
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($Path, $json, $utf8NoBom)
}

#endregion

#region ===================== LAYER 2 — DECLARATIVE REGISTRY CHECKS =====================
# Adding a check here means adding a data row, not writing code. The single
# engine function below reads it and always returns the Layer-4 schema.

function Read-RegistryValueCheck {
    param($CheckDef)
    try {
        if (-not (Test-Path -LiteralPath $CheckDef.path)) {
            return New-CheckResult -Id $CheckDef.id -Category $CheckDef.category -Value $null -Status 'absent'
        }
        $item = Get-ItemProperty -LiteralPath $CheckDef.path -ErrorAction Stop
        $propNames = New-Object System.Collections.ArrayList
        foreach ($p in $item.PSObject.Properties) { [void]$propNames.Add($p.Name) }
        if ($propNames -contains $CheckDef.name) {
            $val = $item.($CheckDef.name)
            return New-CheckResult -Id $CheckDef.id -Category $CheckDef.category -Value $val -Status 'ok'
        } else {
            return New-CheckResult -Id $CheckDef.id -Category $CheckDef.category -Value $null -Status 'absent'
        }
    } catch {
        return New-CheckResult -Id $CheckDef.id -Category $CheckDef.category -Value $null -Status 'error' -Raw $_.Exception.Message
    }
}

$registryChecks = @(
    # --- Section A: hardening ---
    @{ id = 'smbv1';                          category = 'hardening'; path = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'; name = 'SMB1' }
    @{ id = 'wdigest_uselogoncred';           category = 'hardening'; path = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest'; name = 'UseLogonCredential' }
    @{ id = 'llmnr_enablemulticast';          category = 'hardening'; path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient'; name = 'EnableMulticast' }
    @{ id = 'nolmhash';                       category = 'hardening'; path = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'; name = 'NoLmHash' }
    @{ id = 'lmcompatibilitylevel';           category = 'hardening'; path = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'; name = 'LmCompatibilityLevel' }
    @{ id = 'restrictanonymous';              category = 'hardening'; path = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'; name = 'RestrictAnonymous' }
    @{ id = 'restrictanonymoussam';           category = 'hardening'; path = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'; name = 'RestrictAnonymousSAM' }
    @{ id = 'ntlmminclientsec';               category = 'hardening'; path = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0'; name = 'NtlmMinClientSec' }
    @{ id = 'ntlmminserversec';               category = 'hardening'; path = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0'; name = 'NtlmMinServerSec' }
    @{ id = 'wsh_enabled';                    category = 'hardening'; path = 'HKLM:\SOFTWARE\Microsoft\Windows Script Host\Settings'; name = 'Enabled' }
    @{ id = 'usbstor_start';                  category = 'hardening'; path = 'HKLM:\SYSTEM\CurrentControlSet\Services\UsbStor'; name = 'Start' }
    @{ id = 'alwaysinstallelevated_hklm';     category = 'hardening'; path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer'; name = 'AlwaysInstallElevated' }
    @{ id = 'rpc_restrictremoteclients';      category = 'hardening'; path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Rpc'; name = 'RestrictRemoteClients' }
    @{ id = 'cachedlogonscount';              category = 'hardening'; path = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'; name = 'CachedLogonsCount' }
    @{ id = 'localaccounttokenfilterpolicy';  category = 'hardening'; path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'; name = 'LocalAccountTokenFilterPolicy' }

    # --- Section D: remote access (registry-backed, no active probing) ---
    @{ id = 'rdp_denied';                     category = 'remote_access'; path = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'; name = 'fDenyTSConnections' }
    @{ id = 'rdp_nla';                        category = 'remote_access'; path = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp'; name = 'UserAuthentication' }
    @{ id = 'allowremoterpc';                 category = 'remote_access'; path = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'; name = 'AllowRemoteRPC' }

    # --- Section G: audit / logging ---
    @{ id = 'ps_scriptblocklogging';          category = 'audit'; path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging'; name = 'EnableScriptBlockLogging' }
    @{ id = 'ps_modulelogging';               category = 'audit'; path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging'; name = 'EnableModuleLogging' }
    @{ id = 'ps_transcription';               category = 'audit'; path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription'; name = 'EnableTranscripting' }
    @{ id = 'process_cmdline_audit';          category = 'audit'; path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit'; name = 'ProcessCreationIncludeCmdLine_Enabled' }

    # --- Section H: network ---
    @{ id = 'ip_forwarding';                  category = 'network'; path = 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters'; name = 'IPEnableRouter' }
)

#endregion

#region ===================== LAYER 3 — PROVIDER LAYER =====================
# THE ONLY PLACE CAPABILITY-DRIVEN BRANCHING HAPPENS.
# Every function below returns a normalized, schema-compliant result
# regardless of which method (modern cmdlet vs. WMI/console-tool fallback)
# was used to produce it. Nothing above this layer needs to know or care
# which path was taken.

function Get-FirewallProfilesCheck {
    param($Caps)
    try {
        $profiles = New-Object System.Collections.ArrayList
        if ($Caps['HasNetFirewallCmdlet']) {
            $raw = Get-NetFirewallProfile -ErrorAction Stop
            foreach ($p in $raw) {
                $entry = New-Object System.Collections.Specialized.OrderedDictionary
                $entry['Name'] = [string]$p.Name
                $entry['Enabled'] = [bool]$p.Enabled
                $entry['DefaultInboundAction'] = [string]$p.DefaultInboundAction
                $entry['DefaultOutboundAction'] = [string]$p.DefaultOutboundAction
                $entry['LogAllowed'] = [string]$p.LogAllowed
                $entry['LogBlocked'] = [string]$p.LogBlocked
                $entry['LogFileName'] = [string]$p.LogFileName
                [void]$profiles.Add($entry)
            }
            return New-CheckResult -Id 'firewall_profiles' -Category 'firewall' -Value $profiles -Status 'ok'
        } else {
            $rawText = & netsh.exe advfirewall show allprofiles 2>$null
            $blocks = Split-NetshProfileBlocks -Lines $rawText
            foreach ($b in $blocks) { [void]$profiles.Add($b) }
            return New-CheckResult -Id 'firewall_profiles' -Category 'firewall' -Value $profiles -Status 'ok' -Raw ([string]::Join("`n", $rawText))
        }
    } catch {
        return New-CheckResult -Id 'firewall_profiles' -Category 'firewall' -Value $null -Status 'error' -Raw $_.Exception.Message
    }
}

function Split-NetshProfileBlocks {
    param([string[]]$Lines)
    $blocks = New-Object System.Collections.ArrayList
    $current = $null
    foreach ($line in $Lines) {
        if ($line -match '^(Domain|Private|Public) Profile Settings') {
            if ($current -ne $null) { [void]$blocks.Add($current) }
            $current = New-Object System.Collections.Specialized.OrderedDictionary
            $current['Name'] = $Matches[1]
        } elseif ($current -ne $null) {
            if ($line -match '^\s*(\S.*?)\s{2,}(\S.*)$') {
                $key = $Matches[1].Trim()
                $val = $Matches[2].Trim()
                $current[$key] = $val
            }
        }
    }
    if ($current -ne $null) { [void]$blocks.Add($current) }
    return $blocks
}

function Get-FirewallRulesCheck {
    param($Caps, [string]$Direction, [string]$Id)
    try {
        $rules = New-Object System.Collections.ArrayList
        if ($Caps['HasNetFirewallRuleCmdlet']) {
            $raw = Get-NetFirewallRule -Direction $Direction -ErrorAction Stop | Where-Object { $_.Enabled -eq 'True' }
            foreach ($r in $raw) {
                $entry = New-Object System.Collections.Specialized.OrderedDictionary
                $entry['Name'] = [string]$r.Name
                $entry['DisplayName'] = [string]$r.DisplayName
                $entry['Action'] = [string]$r.Action
                $entry['Profile'] = [string]$r.Profile
                $entry['Direction'] = [string]$r.Direction
                try {
                    $portFilter = $r | Get-NetFirewallPortFilter -ErrorAction SilentlyContinue
                    if ($portFilter) {
                        $entry['Protocol'] = [string]$portFilter.Protocol
                        $entry['LocalPort'] = [string]$portFilter.LocalPort
                        $entry['RemotePort'] = [string]$portFilter.RemotePort
                    }
                } catch { }
                try {
                    $addrFilter = $r | Get-NetFirewallAddressFilter -ErrorAction SilentlyContinue
                    if ($addrFilter) {
                        $entry['RemoteAddress'] = [string]$addrFilter.RemoteAddress
                    }
                } catch { }
                [void]$rules.Add($entry)
            }
            return New-CheckResult -Id $Id -Category 'firewall' -Value $rules -Status 'ok'
        } else {
            $rawText = & netsh.exe advfirewall firewall show rule name=all 2>$null
            $allBlocks = Split-NetshRuleBlocks -Lines $rawText
            foreach ($b in $allBlocks) {
                $dir = $null
                if ($b.Contains('Direction')) { $dir = $b['Direction'] }
                if ($dir -and ($dir -match $Direction)) { [void]$rules.Add($b) }
            }
            return New-CheckResult -Id $Id -Category 'firewall' -Value $rules -Status 'ok'
        }
    } catch {
        return New-CheckResult -Id $Id -Category 'firewall' -Value $null -Status 'error' -Raw $_.Exception.Message
    }
}

function Split-NetshRuleBlocks {
    param([string[]]$Lines)
    $blocks = New-Object System.Collections.ArrayList
    $current = New-Object System.Collections.Specialized.OrderedDictionary
    foreach ($line in $Lines) {
        if ($line.Trim() -eq '') {
            if ($current.Count -gt 0) { [void]$blocks.Add($current) }
            $current = New-Object System.Collections.Specialized.OrderedDictionary
            continue
        }
        if ($line -match '^([^:]+):\s*(.*)$') {
            $key = $Matches[1].Trim()
            $val = $Matches[2].Trim()
            $current[$key] = $val
        }
    }
    if ($current.Count -gt 0) { [void]$blocks.Add($current) }
    return $blocks
}

function Get-AuditPolicyCheck {
    param($Caps)
    try {
        if (-not $Caps['HasAuditPolExe']) {
            return New-CheckResult -Id 'audit_policy' -Category 'audit' -Value $null -Status 'not_applicable'
        }
        $rawText = & auditpol.exe /get /category:* 2>$null
        $entries = New-Object System.Collections.ArrayList
        foreach ($line in $rawText) {
            if ($line -match '^\s{2,}(\S.+?)\s{2,}(Success and Failure|Success|Failure|No Auditing)\s*$') {
                $entry = New-Object System.Collections.Specialized.OrderedDictionary
                $entry['Subcategory'] = $Matches[1].Trim()
                $entry['Setting'] = $Matches[2].Trim()
                [void]$entries.Add($entry)
            }
        }
        return New-CheckResult -Id 'audit_policy' -Category 'audit' -Value $entries -Status 'ok' -Raw ([string]::Join("`n", $rawText))
    } catch {
        return New-CheckResult -Id 'audit_policy' -Category 'audit' -Value $null -Status 'error' -Raw $_.Exception.Message
    }
}

function Get-BitLockerCheck {
    param($Caps)
    try {
        if ($Caps['HasBitLockerCmdlet']) {
            $osVol = Get-BitLockerVolume -ErrorAction Stop | Where-Object { $_.VolumeType -eq 'OperatingSystem' } | Select-Object -First 1
            if (-not $osVol) { return New-CheckResult -Id 'bitlocker' -Category 'integrity_physical' -Value $null -Status 'absent' }
            $val = New-Object System.Collections.Specialized.OrderedDictionary
            $val['VolumeStatus'] = [string]$osVol.VolumeStatus
            $val['EncryptionMethod'] = [string]$osVol.EncryptionMethod
            return New-CheckResult -Id 'bitlocker' -Category 'integrity_physical' -Value $val -Status 'ok'
        } elseif ($Caps['HasManageBdeExe']) {
            $rawText = & manage-bde.exe -status 2>$null
            return New-CheckResult -Id 'bitlocker' -Category 'integrity_physical' -Value ([string]::Join("`n", $rawText)) -Status 'ok' -Raw ([string]::Join("`n", $rawText))
        } else {
            return New-CheckResult -Id 'bitlocker' -Category 'integrity_physical' -Value $null -Status 'not_applicable'
        }
    } catch {
        return New-CheckResult -Id 'bitlocker' -Category 'integrity_physical' -Value $null -Status 'error' -Raw $_.Exception.Message
    }
}

function Get-SecureBootCheck {
    param($Caps)
    try {
        if (-not $Caps['HasSecureBootCmdlet']) {
            return New-CheckResult -Id 'secureboot' -Category 'integrity_physical' -Value $null -Status 'not_applicable'
        }
        $enabled = Confirm-SecureBootUEFI -ErrorAction Stop
        return New-CheckResult -Id 'secureboot' -Category 'integrity_physical' -Value ([bool]$enabled) -Status 'ok'
    } catch {
        # Firmware is legacy BIOS -> Confirm-SecureBootUEFI throws; that's not an error, it's not_applicable.
        return New-CheckResult -Id 'secureboot' -Category 'integrity_physical' -Value $null -Status 'not_applicable' -Raw $_.Exception.Message
    }
}

function Get-DefenderStatusCheck {
    param($Caps)
    try {
        if (-not $Caps['HasDefenderStatusCmdlet']) {
            return New-CheckResult -Id 'defender_status' -Category 'av_edr' -Value $null -Status 'not_applicable'
        }
        $status = Get-MpComputerStatus -ErrorAction Stop
        $val = New-Object System.Collections.Specialized.OrderedDictionary
        $val['RealTimeProtectionEnabled'] = [bool]$status.RealTimeProtectionEnabled
        $val['IsTamperProtected'] = [bool]$status.IsTamperProtected
        $val['AntivirusSignatureAge'] = $status.AntivirusSignatureAge
        return New-CheckResult -Id 'defender_status' -Category 'av_edr' -Value $val -Status 'ok'
    } catch {
        return New-CheckResult -Id 'defender_status' -Category 'av_edr' -Value $null -Status 'error' -Raw $_.Exception.Message
    }
}

function Get-DefenderExclusionsCheck {
    param($Caps)
    try {
        if (-not $Caps['HasDefenderPreferenceCmdlet']) {
            return New-CheckResult -Id 'defender_exclusions' -Category 'av_edr' -Value $null -Status 'not_applicable'
        }
        $pref = Get-MpPreference -ErrorAction Stop
        $val = New-Object System.Collections.Specialized.OrderedDictionary
        $val['ExclusionPath'] = $pref.ExclusionPath
        $val['ExclusionProcess'] = $pref.ExclusionProcess
        $val['ExclusionExtension'] = $pref.ExclusionExtension
        return New-CheckResult -Id 'defender_exclusions' -Category 'av_edr' -Value $val -Status 'ok'
    } catch {
        return New-CheckResult -Id 'defender_exclusions' -Category 'av_edr' -Value $null -Status 'error' -Raw $_.Exception.Message
    }
}

function Get-NetbiosOverTcpipCheck {
    try {
        $adapters = Get-WmiObject -Class Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=True' -ErrorAction Stop
        $val = New-Object System.Collections.ArrayList
        foreach ($a in $adapters) {
            $entry = New-Object System.Collections.Specialized.OrderedDictionary
            $entry['Description'] = [string]$a.Description
            $entry['TcpipNetbiosOptions'] = $a.TcpipNetbiosOptions
            [void]$val.Add($entry)
        }
        return New-CheckResult -Id 'netbios_over_tcpip' -Category 'hardening' -Value $val -Status 'ok'
    } catch {
        return New-CheckResult -Id 'netbios_over_tcpip' -Category 'hardening' -Value $null -Status 'error' -Raw $_.Exception.Message
    }
}

function Get-RoutesCheck {
    param($Caps)
    try {
        $routes = New-Object System.Collections.ArrayList
        if ($Caps['HasNetRouteCmdlet']) {
            $raw = Get-NetRoute -ErrorAction Stop
            foreach ($r in $raw) {
                $entry = New-Object System.Collections.Specialized.OrderedDictionary
                $entry['DestinationPrefix'] = [string]$r.DestinationPrefix
                $entry['NextHop'] = [string]$r.NextHop
                $entry['InterfaceIndex'] = $r.InterfaceIndex
                $entry['RouteMetric'] = $r.RouteMetric
                [void]$routes.Add($entry)
            }
            return New-CheckResult -Id 'routes' -Category 'network' -Value $routes -Status 'ok'
        } else {
            $rawText = & route.exe print 2>$null
            return New-CheckResult -Id 'routes' -Category 'network' -Value ([string]::Join("`n", $rawText)) -Status 'ok' -Raw ([string]::Join("`n", $rawText))
        }
    } catch {
        return New-CheckResult -Id 'routes' -Category 'network' -Value $null -Status 'error' -Raw $_.Exception.Message
    }
}

function Get-TcpUdpEndpointsCheck {
    param($Caps)
    try {
        $endpoints = New-Object System.Collections.ArrayList
        if ($Caps['HasNetTcpConnectionCmdlet']) {
            $tcp = Get-NetTCPConnection -ErrorAction SilentlyContinue
            foreach ($c in $tcp) {
                $entry = New-Object System.Collections.Specialized.OrderedDictionary
                $entry['Protocol'] = 'TCP'
                $entry['LocalAddress'] = [string]$c.LocalAddress
                $entry['LocalPort'] = $c.LocalPort
                $entry['RemoteAddress'] = [string]$c.RemoteAddress
                $entry['RemotePort'] = $c.RemotePort
                $entry['State'] = [string]$c.State
                $entry['OwningProcess'] = $c.OwningProcess
                [void]$endpoints.Add($entry)
            }
            if ($Caps['HasNetUdpEndpointCmdlet']) {
                $udp = Get-NetUDPEndpoint -ErrorAction SilentlyContinue
                foreach ($c in $udp) {
                    $entry = New-Object System.Collections.Specialized.OrderedDictionary
                    $entry['Protocol'] = 'UDP'
                    $entry['LocalAddress'] = [string]$c.LocalAddress
                    $entry['LocalPort'] = $c.LocalPort
                    $entry['OwningProcess'] = $c.OwningProcess
                    [void]$endpoints.Add($entry)
                }
            }
            return New-CheckResult -Id 'tcp_udp_endpoints' -Category 'inventory' -Value $endpoints -Status 'ok'
        } elseif ($Caps['HasNetstatExe']) {
            $rawText = & netstat.exe -ano 2>$null
            foreach ($line in $rawText) {
                if ($line -match '^\s*(TCP|UDP)\s+(\S+)\s+(\S+)\s+(\S+)?\s*(\d+)\s*$') {
                    $entry = New-Object System.Collections.Specialized.OrderedDictionary
                    $entry['Protocol'] = $Matches[1]
                    $entry['LocalAddress'] = $Matches[2]
                    $entry['RemoteAddress'] = $Matches[3]
                    $entry['State'] = $Matches[4]
                    $entry['OwningProcess'] = $Matches[5]
                    [void]$endpoints.Add($entry)
                }
            }
            return New-CheckResult -Id 'tcp_udp_endpoints' -Category 'inventory' -Value $endpoints -Status 'ok'
        } else {
            return New-CheckResult -Id 'tcp_udp_endpoints' -Category 'inventory' -Value $null -Status 'not_applicable'
        }
    } catch {
        return New-CheckResult -Id 'tcp_udp_endpoints' -Category 'inventory' -Value $null -Status 'error' -Raw $_.Exception.Message
    }
}

function Get-PsV2InstalledCheck {
    param($Caps)
    try {
        if ($Caps['HasWindowsOptionalFeatureCmdlet']) {
            $feature = Get-WindowsOptionalFeature -Online -FeatureName 'MicrosoftWindowsPowerShellV2' -ErrorAction Stop
            return New-CheckResult -Id 'ps_v2_installed' -Category 'app_control' -Value ([string]$feature.State) -Status 'ok'
        }
        $enginePath = 'HKLM:\SOFTWARE\Microsoft\PowerShell\1\PowerShellEngine'
        if (Test-Path -LiteralPath $enginePath) {
            return New-CheckResult -Id 'ps_v2_installed' -Category 'app_control' -Value $true -Status 'ok' -Raw 'detected via legacy engine registry key'
        }
        return New-CheckResult -Id 'ps_v2_installed' -Category 'app_control' -Value $null -Status 'not_applicable'
    } catch {
        return New-CheckResult -Id 'ps_v2_installed' -Category 'app_control' -Value $null -Status 'error' -Raw $_.Exception.Message
    }
}

function Get-EventLogSizesCheck {
    param($Caps)
    try {
        $logs = @('Security', 'System', 'Application', 'Windows PowerShell')
        $val = New-Object System.Collections.Specialized.OrderedDictionary
        if ($Caps['HasWinEventCmdlet']) {
            foreach ($logName in $logs) {
                try {
                    $li = Get-WinEvent -ListLog $logName -ErrorAction Stop
                    $val[$logName] = $li.MaximumSizeInBytes
                } catch {
                    $val[$logName] = $null
                }
            }
        } else {
            $map = @{ 'Security' = 'Security'; 'System' = 'System'; 'Application' = 'Application'; 'Windows PowerShell' = 'Windows PowerShell' }
            foreach ($logName in $logs) {
                $regName = $map[$logName]
                $path = "HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\$regName"
                try {
                    if (Test-Path -LiteralPath $path) {
                        $item = Get-ItemProperty -LiteralPath $path -Name 'MaxSize' -ErrorAction SilentlyContinue
                        if ($item) { $val[$logName] = $item.MaxSize } else { $val[$logName] = $null }
                    } else {
                        $val[$logName] = $null
                    }
                } catch {
                    $val[$logName] = $null
                }
            }
        }
        return New-CheckResult -Id 'eventlog_sizes' -Category 'audit' -Value $val -Status 'ok'
    } catch {
        return New-CheckResult -Id 'eventlog_sizes' -Category 'audit' -Value $null -Status 'error' -Raw $_.Exception.Message
    }
}

#endregion

#region ===================== NON-PROVIDER CHECK FUNCTIONS =====================
# These are not capability-branching providers; they always use the same
# WMI/registry/console-tool method regardless of platform. They still each
# carry their own try/catch and always return the fixed Layer-4 shape.

# --- Section B: accounts ---

function Get-LocalUsersCheck {
    try {
        $users = Get-WmiObject -Class Win32_UserAccount -Filter 'LocalAccount=True' -ErrorAction Stop
        $val = New-Object System.Collections.ArrayList
        foreach ($u in $users) {
            $entry = New-Object System.Collections.Specialized.OrderedDictionary
            $entry['Name'] = [string]$u.Name
            $entry['SID'] = [string]$u.SID
            $entry['Disabled'] = [bool]$u.Disabled
            $entry['Lockout'] = [bool]$u.Lockout
            $entry['PasswordRequired'] = [bool]$u.PasswordRequired
            $entry['PasswordExpires'] = [bool]$u.PasswordExpires
            [void]$val.Add($entry)
        }
        return New-CheckResult -Id 'local_users' -Category 'accounts' -Value $val -Status 'ok'
    } catch {
        return New-CheckResult -Id 'local_users' -Category 'accounts' -Value $null -Status 'error' -Raw $_.Exception.Message
    }
}

function Get-BuiltinAccountBySidSuffix {
    param([string]$Id, [string]$SidSuffix)
    try {
        $users = Get-WmiObject -Class Win32_UserAccount -Filter 'LocalAccount=True' -ErrorAction Stop
        foreach ($u in $users) {
            if ([string]$u.SID -like "*$SidSuffix") {
                $val = New-Object System.Collections.Specialized.OrderedDictionary
                $val['Name'] = [string]$u.Name
                $val['SID'] = [string]$u.SID
                $val['Disabled'] = [bool]$u.Disabled
                return New-CheckResult -Id $Id -Category 'accounts' -Value $val -Status 'ok'
            }
        }
        return New-CheckResult -Id $Id -Category 'accounts' -Value $null -Status 'absent'
    } catch {
        return New-CheckResult -Id $Id -Category 'accounts' -Value $null -Status 'error' -Raw $_.Exception.Message
    }
}

function Get-AdminsGroupMembersCheck {
    try {
        $rawText = & net.exe localgroup Administrators 2>$null
        $members = New-Object System.Collections.ArrayList
        $inList = $false
        foreach ($line in $rawText) {
            if ($line -match '^-{5,}') { $inList = $true; continue }
            if ($line -match '^The command completed successfully') { $inList = $false; continue }
            if ($inList -and ($line.Trim() -ne '')) { [void]$members.Add($line.Trim()) }
        }
        return New-CheckResult -Id 'admins_group_members' -Category 'accounts' -Value $members -Status 'ok' -Raw ([string]::Join("`n", $rawText))
    } catch {
        return New-CheckResult -Id 'admins_group_members' -Category 'accounts' -Value $null -Status 'error' -Raw $_.Exception.Message
    }
}

function Get-NetAccountsFieldsCheck {
    param([string]$Id, [hashtable]$FieldPatternMap)
    try {
        $rawText = & net.exe accounts 2>$null
        $val = New-Object System.Collections.Specialized.OrderedDictionary
        foreach ($fieldName in $FieldPatternMap.Keys) {
            $pattern = $FieldPatternMap[$fieldName]
            $val[$fieldName] = $null
            foreach ($line in $rawText) {
                if ($line -match $pattern) {
                    $val[$fieldName] = $Matches[1].Trim()
                    break
                }
            }
        }
        return New-CheckResult -Id $Id -Category 'accounts' -Value $val -Status 'ok' -Raw ([string]::Join("`n", $rawText))
    } catch {
        return New-CheckResult -Id $Id -Category 'accounts' -Value $null -Status 'error' -Raw $_.Exception.Message
    }
}

# --- Section D: remote access services ---

function Get-ServiceStateCheck {
    param([string]$Id, [string]$ServiceName, [string]$Category = 'remote_access')
    try {
        $svc = Get-WmiObject -Class Win32_Service -Filter "Name='$ServiceName'" -ErrorAction Stop
        if (-not $svc) { return New-CheckResult -Id $Id -Category $Category -Value $null -Status 'absent' }
        $val = New-Object System.Collections.Specialized.OrderedDictionary
        $val['State'] = [string]$svc.State
        $val['StartMode'] = [string]$svc.StartMode
        return New-CheckResult -Id $Id -Category $Category -Value $val -Status 'ok'
    } catch {
        return New-CheckResult -Id $Id -Category $Category -Value $null -Status 'error' -Raw $_.Exception.Message
    }
}

# --- Section E: application control ---

function Get-SubkeyEnumerationCheck {
    param([string]$Id, [string]$Category, [string]$Path)
    try {
        if (-not (Test-Path -LiteralPath $Path)) {
            return New-CheckResult -Id $Id -Category $Category -Value $null -Status 'absent'
        }
        $names = New-Object System.Collections.ArrayList
        Get-ChildItem -LiteralPath $Path -Recurse -ErrorAction Stop | ForEach-Object { [void]$names.Add($_.PSPath -replace '^Microsoft\.PowerShell\.Core\\Registry::', '') }
        return New-CheckResult -Id $Id -Category $Category -Value $names -Status 'ok'
    } catch {
        return New-CheckResult -Id $Id -Category $Category -Value $null -Status 'error' -Raw $_.Exception.Message
    }
}

function Get-ApplockerSrpV2Check {
    param($Caps)
    try {
        $path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\SrpV2'
        $val = New-Object System.Collections.Specialized.OrderedDictionary
        if (Test-Path -LiteralPath $path) {
            $subkeys = New-Object System.Collections.ArrayList
            Get-ChildItem -LiteralPath $path -Recurse -ErrorAction SilentlyContinue | ForEach-Object { [void]$subkeys.Add(($_.PSPath -replace '^Microsoft\.PowerShell\.Core\\Registry::', '')) }
            $val['RegistrySubkeys'] = $subkeys
        } else {
            $val['RegistrySubkeys'] = $null
        }
        if ($Caps['HasAppLockerCmdlet']) {
            try {
                $policy = Get-AppLockerPolicy -Local -ErrorAction Stop
                $val['LocalPolicyXml'] = $policy.ToXml()
            } catch {
                $val['LocalPolicyXml'] = $null
            }
        }
        return New-CheckResult -Id 'applocker_srpv2' -Category 'app_control' -Value $val -Status 'ok'
    } catch {
        return New-CheckResult -Id 'applocker_srpv2' -Category 'app_control' -Value $null -Status 'error' -Raw $_.Exception.Message
    }
}

function Get-DeviceGuardCheck {
    try {
        $dg = Get-WmiObject -Namespace 'root\Microsoft\Windows\DeviceGuard' -Class Win32_DeviceGuard -ErrorAction Stop
        if (-not $dg) { return New-CheckResult -Id 'deviceguard' -Category 'app_control' -Value $null -Status 'not_applicable' }
        $val = New-Object System.Collections.Specialized.OrderedDictionary
        $val['SecurityServicesRunning'] = $dg.SecurityServicesRunning
        $val['VirtualizationBasedSecurityStatus'] = $dg.VirtualizationBasedSecurityStatus
        $val['CodeIntegrityPolicyEnforcementStatus'] = $dg.CodeIntegrityPolicyEnforcementStatus
        return New-CheckResult -Id 'deviceguard' -Category 'app_control' -Value $val -Status 'ok'
    } catch {
        return New-CheckResult -Id 'deviceguard' -Category 'app_control' -Value $null -Status 'not_applicable' -Raw $_.Exception.Message
    }
}

function Get-PsLanguageModeCheck {
    try {
        $mode = $ExecutionContext.SessionState.LanguageMode
        return New-CheckResult -Id 'ps_languagemode' -Category 'app_control' -Value ([string]$mode) -Status 'ok'
    } catch {
        return New-CheckResult -Id 'ps_languagemode' -Category 'app_control' -Value $null -Status 'error' -Raw $_.Exception.Message
    }
}

# --- Section F: AV / EDR ---

function Get-EdrServicesCheck {
    try {
        $patterns = @('CrowdStrike', 'CSFalcon', 'SentinelOne', 'Sentinel Agent', 'CarbonBlack', 'Cb Defense', 'WinDefend', 'Sense', 'Cortex', 'TrapsAgent', 'McAfee', 'Symantec', 'TrendMicro', 'Cylance')
        $services = Get-WmiObject -Class Win32_Service -ErrorAction Stop
        $val = New-Object System.Collections.ArrayList
        foreach ($svc in $services) {
            foreach ($pattern in $patterns) {
                if (([string]$svc.Name -match [regex]::Escape($pattern)) -or ([string]$svc.DisplayName -match [regex]::Escape($pattern))) {
                    $entry = New-Object System.Collections.Specialized.OrderedDictionary
                    $entry['Name'] = [string]$svc.Name
                    $entry['DisplayName'] = [string]$svc.DisplayName
                    $entry['State'] = [string]$svc.State
                    $entry['StartMode'] = [string]$svc.StartMode
                    $entry['MatchedPattern'] = $pattern
                    [void]$val.Add($entry)
                    break
                }
            }
        }
        return New-CheckResult -Id 'edr_services' -Category 'av_edr' -Value $val -Status 'ok'
    } catch {
        return New-CheckResult -Id 'edr_services' -Category 'av_edr' -Value $null -Status 'error' -Raw $_.Exception.Message
    }
}

# --- Section H: network ---

function Get-NetworkAdaptersCheck {
    try {
        $adapters = Get-WmiObject -Class Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=True' -ErrorAction Stop
        $val = New-Object System.Collections.ArrayList
        foreach ($a in $adapters) {
            $entry = New-Object System.Collections.Specialized.OrderedDictionary
            $entry['Description'] = [string]$a.Description
            $entry['MACAddress'] = [string]$a.MACAddress
            $entry['IPAddress'] = $a.IPAddress
            $entry['DefaultIPGateway'] = $a.DefaultIPGateway
            $entry['DNSServerSearchOrder'] = $a.DNSServerSearchOrder
            $entry['DHCPServer'] = [string]$a.DHCPServer
            $entry['DHCPEnabled'] = [bool]$a.DHCPEnabled
            [void]$val.Add($entry)
        }
        return New-CheckResult -Id 'network_adapters' -Category 'network' -Value $val -Status 'ok'
    } catch {
        return New-CheckResult -Id 'network_adapters' -Category 'network' -Value $null -Status 'error' -Raw $_.Exception.Message
    }
}

# --- Section I: service privesc surface (TIERED COST) ---

function Get-ServicesInventoryCheck {
    try {
        $services = Get-WmiObject -Class Win32_Service -ErrorAction Stop
        $val = New-Object System.Collections.ArrayList
        foreach ($svc in $services) {
            $entry = New-Object System.Collections.Specialized.OrderedDictionary
            $entry['Name'] = [string]$svc.Name
            $entry['DisplayName'] = [string]$svc.DisplayName
            $entry['PathName'] = [string]$svc.PathName
            $entry['StartName'] = [string]$svc.StartName
            $entry['State'] = [string]$svc.State
            $entry['StartMode'] = [string]$svc.StartMode
            [void]$val.Add($entry)
        }
        return New-CheckResult -Id 'services_inventory' -Category 'services' -Value $val -Status 'ok'
    } catch {
        return New-CheckResult -Id 'services_inventory' -Category 'services' -Value $null -Status 'error' -Raw $_.Exception.Message
    }
}

# Cheap detector: unquoted path containing a space and no leading quote.
# Returns the raw list of suspect (Name, PathName) pairs — no verdict.
function Find-UnquotedServicePaths {
    param($ServicesInventory)
    $suspects = New-Object System.Collections.ArrayList
    if (-not $ServicesInventory) { return $suspects }
    foreach ($svc in $ServicesInventory) {
        $path = $svc['PathName']
        if ([string]::IsNullOrEmpty($path)) { continue }
        $trimmed = $path.Trim()
        if ($trimmed.StartsWith('"')) { continue }
        if (-not ($trimmed -match ' ')) { continue }
        # Executable portion is everything up to the first space that appears before any switch/argument.
        $exePart = $trimmed
        if ($trimmed -match '^(.*?\.exe)') { $exePart = $Matches[1] } else { $exePart = ($trimmed -split ' ')[0] }
        if ($exePart -match ' ') {
            $entry = New-Object System.Collections.Specialized.OrderedDictionary
            $entry['Name'] = $svc['Name']
            $entry['PathName'] = $path
            $entry['ExecutablePathGuess'] = $exePart
            [void]$suspects.Add($entry)
        }
    }
    return $suspects
}

function Get-UnquotedServicePathsCheck {
    param($ServicesInventory)
    try {
        $suspects = Find-UnquotedServicePaths -ServicesInventory $ServicesInventory
        return New-CheckResult -Id 'unquoted_service_paths' -Category 'services' -Value $suspects -Status 'ok'
    } catch {
        return New-CheckResult -Id 'unquoted_service_paths' -Category 'services' -Value $null -Status 'error' -Raw $_.Exception.Message
    }
}

# EXPENSIVE — only ever invoked against the small suspect set produced by
# Find-UnquotedServicePaths above, never against the full service list.
function Get-WritableServiceBinaryAclsCheck {
    param($UnquotedSuspects)
    try {
        $val = New-Object System.Collections.ArrayList
        if (-not $UnquotedSuspects) {
            return New-CheckResult -Id 'writable_service_binary_acls' -Category 'services' -Value $val -Status 'ok'
        }
        foreach ($suspect in $UnquotedSuspects) {
            $entry = New-Object System.Collections.Specialized.OrderedDictionary
            $entry['Name'] = $suspect['Name']
            $entry['ExecutablePathGuess'] = $suspect['ExecutablePathGuess']
            try {
                $acl = Get-Acl -LiteralPath $suspect['ExecutablePathGuess'] -ErrorAction Stop
                $entry['Owner'] = [string]$acl.Owner
                $accessEntries = New-Object System.Collections.ArrayList
                foreach ($ace in $acl.Access) {
                    $aceEntry = New-Object System.Collections.Specialized.OrderedDictionary
                    $aceEntry['IdentityReference'] = [string]$ace.IdentityReference
                    $aceEntry['FileSystemRights'] = [string]$ace.FileSystemRights
                    $aceEntry['AccessControlType'] = [string]$ace.AccessControlType
                    [void]$accessEntries.Add($aceEntry)
                }
                $entry['Access'] = $accessEntries
                $entry['Status'] = 'ok'
            } catch {
                $entry['Access'] = $null
                $entry['Status'] = 'error'
                $entry['Error'] = $_.Exception.Message
            }
            [void]$val.Add($entry)
        }
        return New-CheckResult -Id 'writable_service_binary_acls' -Category 'services' -Value $val -Status 'ok'
    } catch {
        return New-CheckResult -Id 'writable_service_binary_acls' -Category 'services' -Value $null -Status 'error' -Raw $_.Exception.Message
    }
}

# --- Section J: OT application layer ---

function Get-ServiceAccountsCheck {
    param($ServicesInventory)
    try {
        $val = New-Object System.Collections.ArrayList
        $seen = New-Object System.Collections.ArrayList
        if ($ServicesInventory) {
            foreach ($svc in $ServicesInventory) {
                $startName = $svc['StartName']
                if ([string]::IsNullOrEmpty($startName)) { $startName = '(null)' }
                $entry = New-Object System.Collections.Specialized.OrderedDictionary
                $entry['ServiceName'] = $svc['Name']
                $entry['StartName'] = $startName
                [void]$val.Add($entry)
            }
        }
        return New-CheckResult -Id 'service_accounts' -Category 'ot_application' -Value $val -Status 'ok'
    } catch {
        return New-CheckResult -Id 'service_accounts' -Category 'ot_application' -Value $null -Status 'error' -Raw $_.Exception.Message
    }
}

function Get-DcomSettingsCheck {
    try {
        $path = 'HKLM:\SOFTWARE\Microsoft\Ole'
        if (-not (Test-Path -LiteralPath $path)) {
            return New-CheckResult -Id 'dcom_settings' -Category 'ot_application' -Value $null -Status 'absent'
        }
        $item = Get-ItemProperty -LiteralPath $path -ErrorAction Stop
        $val = New-Object System.Collections.Specialized.OrderedDictionary
        $val['EnableDCOM'] = $item.EnableDCOM
        $val['LegacyAuthenticationLevel'] = $item.LegacyAuthenticationLevel
        $val['LegacyImpersonationLevel'] = $item.LegacyImpersonationLevel
        return New-CheckResult -Id 'dcom_settings' -Category 'ot_application' -Value $val -Status 'ok'
    } catch {
        return New-CheckResult -Id 'dcom_settings' -Category 'ot_application' -Value $null -Status 'error' -Raw $_.Exception.Message
    }
}

# --- Section K: integrity / physical ---

function Get-ScreenLockTimeoutCheck {
    try {
        $val = New-Object System.Collections.Specialized.OrderedDictionary
        $hkcuPath = 'HKCU:\Control Panel\Desktop'
        if (Test-Path -LiteralPath $hkcuPath) {
            $item = Get-ItemProperty -LiteralPath $hkcuPath -ErrorAction SilentlyContinue
            $val['ScreenSaveTimeOut'] = $item.ScreenSaveTimeOut
            $val['ScreenSaverIsSecure'] = $item.ScreenSaverIsSecure
            $val['ScreenSaveActive'] = $item.ScreenSaveActive
        }
        $hklmPolicyPath = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Control Panel\Desktop'
        if (Test-Path -LiteralPath $hklmPolicyPath) {
            $policyItem = Get-ItemProperty -LiteralPath $hklmPolicyPath -ErrorAction SilentlyContinue
            $val['Policy_ScreenSaveTimeOut'] = $policyItem.ScreenSaveTimeOut
            $val['Policy_ScreenSaverIsSecure'] = $policyItem.ScreenSaverIsSecure
        }
        return New-CheckResult -Id 'screenlock_timeout' -Category 'integrity_physical' -Value $val -Status 'ok'
    } catch {
        return New-CheckResult -Id 'screenlock_timeout' -Category 'integrity_physical' -Value $null -Status 'error' -Raw $_.Exception.Message
    }
}

function Get-BiosPasswordCheck {
    return New-CheckResult -Id 'bios_password' -Category 'integrity_physical' -Value $null -Status 'manual' -Raw 'Not measurable via OS API; requires physical/firmware inspection'
}

# --- Section L: persistence ---

function Get-ScheduledTasksCheck {
    param($Caps)
    try {
        $val = New-Object System.Collections.ArrayList
        if ($Caps['HasScheduledTaskCmdlet']) {
            $tasks = Get-ScheduledTask -ErrorAction Stop
            foreach ($t in $tasks) {
                $entry = New-Object System.Collections.Specialized.OrderedDictionary
                $entry['TaskName'] = [string]$t.TaskName
                $entry['TaskPath'] = [string]$t.TaskPath
                $entry['State'] = [string]$t.State
                try { $entry['Author'] = [string]$t.Author } catch { $entry['Author'] = $null }
                [void]$val.Add($entry)
            }
        } else {
            $path = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tasks'
            if (Test-Path -LiteralPath $path) {
                Get-ChildItem -LiteralPath $path -ErrorAction SilentlyContinue | ForEach-Object {
                    try {
                        $item = Get-ItemProperty -LiteralPath $_.PSPath -ErrorAction SilentlyContinue
                        $entry = New-Object System.Collections.Specialized.OrderedDictionary
                        $entry['Path'] = [string]$item.Path
                        $entry['Author'] = [string]$item.Author
                        [void]$val.Add($entry)
                    } catch { }
                }
            }
        }
        return New-CheckResult -Id 'scheduled_tasks' -Category 'persistence' -Value $val -Status 'ok'
    } catch {
        return New-CheckResult -Id 'scheduled_tasks' -Category 'persistence' -Value $null -Status 'error' -Raw $_.Exception.Message
    }
}

function Get-StartupItemsCheck {
    try {
        $val = New-Object System.Collections.Specialized.OrderedDictionary
        $runPaths = @(
            'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
            'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
            'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
            'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce'
        )
        $runEntries = New-Object System.Collections.ArrayList
        foreach ($p in $runPaths) {
            try {
                if (Test-Path -LiteralPath $p) {
                    $item = Get-ItemProperty -LiteralPath $p -ErrorAction Stop
                    foreach ($prop in $item.PSObject.Properties) {
                        if ($prop.Name.StartsWith('PS')) { continue }
                        $entry = New-Object System.Collections.Specialized.OrderedDictionary
                        $entry['RegistryPath'] = $p
                        $entry['Name'] = $prop.Name
                        $entry['Value'] = [string]$prop.Value
                        [void]$runEntries.Add($entry)
                    }
                }
            } catch { }
        }
        $val['RunKeys'] = $runEntries

        $startupFolders = New-Object System.Collections.ArrayList
        try {
            $usersRoot = Join-Path -Path $env:SystemDrive -ChildPath 'Users'
            if (Test-Path -LiteralPath $usersRoot) {
                Get-ChildItem -LiteralPath $usersRoot -ErrorAction SilentlyContinue | Where-Object { $_.PSIsContainer } | ForEach-Object {
                    $profileName = $_.Name
                    try {
                        $startupPath = Join-Path -Path $_.FullName -ChildPath 'AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup'
                        if (Test-Path -LiteralPath $startupPath) {
                            Get-ChildItem -LiteralPath $startupPath -ErrorAction SilentlyContinue | ForEach-Object {
                                $entry = New-Object System.Collections.Specialized.OrderedDictionary
                                $entry['Profile'] = $profileName
                                $entry['FileName'] = $_.Name
                                [void]$startupFolders.Add($entry)
                            }
                        }
                    } catch { }
                }
            }
        } catch { }
        $val['StartupFolderItems'] = $startupFolders

        return New-CheckResult -Id 'startup_items' -Category 'persistence' -Value $val -Status 'ok'
    } catch {
        return New-CheckResult -Id 'startup_items' -Category 'persistence' -Value $null -Status 'error' -Raw $_.Exception.Message
    }
}

function Get-WmiPersistenceCheck {
    try {
        $val = New-Object System.Collections.Specialized.OrderedDictionary

        $filters = New-Object System.Collections.ArrayList
        try {
            Get-WmiObject -Namespace 'root\Subscription' -Class '__EventFilter' -ErrorAction Stop | ForEach-Object {
                $entry = New-Object System.Collections.Specialized.OrderedDictionary
                $entry['Name'] = [string]$_.Name
                $entry['Query'] = [string]$_.Query
                [void]$filters.Add($entry)
            }
        } catch { }
        $val['EventFilters'] = $filters

        $consumers = New-Object System.Collections.ArrayList
        foreach ($consumerClass in @('CommandLineEventConsumer', 'ActiveScriptEventConsumer')) {
            try {
                Get-WmiObject -Namespace 'root\Subscription' -Class $consumerClass -ErrorAction Stop | ForEach-Object {
                    $entry = New-Object System.Collections.Specialized.OrderedDictionary
                    $entry['ConsumerClass'] = $consumerClass
                    $entry['Name'] = [string]$_.Name
                    if ($consumerClass -eq 'CommandLineEventConsumer') { $entry['CommandLineTemplate'] = [string]$_.CommandLineTemplate }
                    if ($consumerClass -eq 'ActiveScriptEventConsumer') { $entry['ScriptText'] = [string]$_.ScriptText }
                    [void]$consumers.Add($entry)
                }
            } catch { }
        }
        $val['EventConsumers'] = $consumers

        $bindings = New-Object System.Collections.ArrayList
        try {
            Get-WmiObject -Namespace 'root\Subscription' -Class '__FilterToConsumerBinding' -ErrorAction Stop | ForEach-Object {
                $entry = New-Object System.Collections.Specialized.OrderedDictionary
                $entry['Filter'] = [string]$_.Filter
                $entry['Consumer'] = [string]$_.Consumer
                [void]$bindings.Add($entry)
            }
        } catch { }
        $val['FilterToConsumerBindings'] = $bindings

        return New-CheckResult -Id 'wmi_persistence' -Category 'persistence' -Value $val -Status 'ok'
    } catch {
        return New-CheckResult -Id 'wmi_persistence' -Category 'persistence' -Value $null -Status 'error' -Raw $_.Exception.Message
    }
}

# --- Section M: inventory ---

function Get-OsInfoCheck {
    try {
        $os = Get-WmiObject -Class Win32_OperatingSystem -ErrorAction Stop
        $val = New-Object System.Collections.Specialized.OrderedDictionary
        $val['Caption'] = [string]$os.Caption
        $val['Version'] = [string]$os.Version
        $val['BuildNumber'] = [string]$os.BuildNumber
        $val['CSDVersion'] = [string]$os.CSDVersion
        $val['OSArchitecture'] = [string]$os.OSArchitecture
        $val['InstallDate'] = [string]$os.InstallDate
        $val['LastBootUpTime'] = [string]$os.LastBootUpTime
        return New-CheckResult -Id 'os_info' -Category 'inventory' -Value $val -Status 'ok'
    } catch {
        return New-CheckResult -Id 'os_info' -Category 'inventory' -Value $null -Status 'error' -Raw $_.Exception.Message
    }
}

function Get-InstalledKbsCheck {
    try {
        $hotfixes = Get-WmiObject -Class Win32_QuickFixEngineering -ErrorAction Stop
        $val = New-Object System.Collections.ArrayList
        foreach ($h in $hotfixes) { [void]$val.Add([string]$h.HotFixID) }
        return New-CheckResult -Id 'installed_kbs' -Category 'inventory' -Value $val -Status 'ok'
    } catch {
        return New-CheckResult -Id 'installed_kbs' -Category 'inventory' -Value $null -Status 'error' -Raw $_.Exception.Message
    }
}

function Get-InstalledProgramsCheck {
    try {
        $paths = @(
            'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall',
            'HKLM:\SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\Uninstall',
            'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall'
        )
        $val = New-Object System.Collections.ArrayList
        foreach ($basePath in $paths) {
            try {
                if (-not (Test-Path -LiteralPath $basePath)) { continue }
                Get-ChildItem -LiteralPath $basePath -ErrorAction SilentlyContinue | ForEach-Object {
                    try {
                        $item = Get-ItemProperty -LiteralPath $_.PSPath -ErrorAction SilentlyContinue
                        if ($item.DisplayName) {
                            $entry = New-Object System.Collections.Specialized.OrderedDictionary
                            $entry['DisplayName'] = [string]$item.DisplayName
                            $entry['DisplayVersion'] = [string]$item.DisplayVersion
                            $entry['InstallDate'] = [string]$item.InstallDate
                            $entry['Publisher'] = [string]$item.Publisher
                            [void]$val.Add($entry)
                        }
                    } catch { }
                }
            } catch { }
        }
        return New-CheckResult -Id 'installed_programs' -Category 'inventory' -Value $val -Status 'ok'
    } catch {
        return New-CheckResult -Id 'installed_programs' -Category 'inventory' -Value $null -Status 'error' -Raw $_.Exception.Message
    }
}

function Get-WlanProfilesCheck {
    param($Caps)
    try {
        if (-not $Caps['HasNetshExe']) {
            return New-CheckResult -Id 'wlan_profiles' -Category 'inventory' -Value $null -Status 'not_applicable'
        }
        $rawText = & netsh.exe wlan show profiles 2>$null
        if (-not $rawText) {
            return New-CheckResult -Id 'wlan_profiles' -Category 'inventory' -Value $null -Status 'not_applicable'
        }
        $val = New-Object System.Collections.ArrayList
        foreach ($line in $rawText) {
            if ($line -match ':\s*(.+?)\s*$' -and $line -match 'All User Profile') {
                [void]$val.Add($Matches[1])
            }
        }
        return New-CheckResult -Id 'wlan_profiles' -Category 'inventory' -Value $val -Status 'ok'
    } catch {
        return New-CheckResult -Id 'wlan_profiles' -Category 'inventory' -Value $null -Status 'error' -Raw $_.Exception.Message
    }
}

function Get-PersonalFilesCheck {
    try {
        $val = New-Object System.Collections.ArrayList
        $usersRoot = Join-Path -Path $env:SystemDrive -ChildPath 'Users'
        if (Test-Path -LiteralPath $usersRoot) {
            Get-ChildItem -LiteralPath $usersRoot -ErrorAction SilentlyContinue | Where-Object { $_.PSIsContainer } | ForEach-Object {
                $profileName = $_.Name
                foreach ($folderName in @('Desktop', 'Documents', 'Downloads')) {
                    try {
                        $folderPath = Join-Path -Path $_.FullName -ChildPath $folderName
                        if (Test-Path -LiteralPath $folderPath) {
                            $files = Get-ChildItem -LiteralPath $folderPath -ErrorAction SilentlyContinue | Where-Object { -not $_.PSIsContainer }
                            $extCounts = New-Object System.Collections.Specialized.OrderedDictionary
                            $count = 0
                            foreach ($f in $files) {
                                $count = $count + 1
                                $ext = $f.Extension
                                if ([string]::IsNullOrEmpty($ext)) { $ext = '(none)' }
                                if ($extCounts.Contains($ext)) { $extCounts[$ext] = $extCounts[$ext] + 1 } else { $extCounts[$ext] = 1 }
                            }
                            $entry = New-Object System.Collections.Specialized.OrderedDictionary
                            $entry['Profile'] = $profileName
                            $entry['Folder'] = $folderName
                            $entry['FileCount'] = $count
                            $entry['ExtensionCounts'] = $extCounts
                            [void]$val.Add($entry)
                        }
                    } catch { }
                }
            }
        }
        return New-CheckResult -Id 'personal_files' -Category 'inventory' -Value $val -Status 'ok'
    } catch {
        return New-CheckResult -Id 'personal_files' -Category 'inventory' -Value $null -Status 'error' -Raw $_.Exception.Message
    }
}

function Get-BrowserHistoryPresentCheck {
    try {
        $val = New-Object System.Collections.ArrayList
        $usersRoot = Join-Path -Path $env:SystemDrive -ChildPath 'Users'
        $relativeTargets = @(
            @{ Browser = 'Edge (Chromium)'; RelPath = 'AppData\Local\Microsoft\Edge\User Data\Default\History' }
            @{ Browser = 'Chrome'; RelPath = 'AppData\Local\Google\Chrome\User Data\Default\History' }
            @{ Browser = 'Firefox'; RelPath = 'AppData\Roaming\Mozilla\Firefox\Profiles' }
        )
        if (Test-Path -LiteralPath $usersRoot) {
            Get-ChildItem -LiteralPath $usersRoot -ErrorAction SilentlyContinue | Where-Object { $_.PSIsContainer } | ForEach-Object {
                $profileName = $_.Name
                foreach ($target in $relativeTargets) {
                    try {
                        $fullPath = Join-Path -Path $_.FullName -ChildPath $target.RelPath
                        $present = Test-Path -LiteralPath $fullPath
                        $entry = New-Object System.Collections.Specialized.OrderedDictionary
                        $entry['Profile'] = $profileName
                        $entry['Browser'] = $target.Browser
                        $entry['Present'] = [bool]$present
                        [void]$val.Add($entry)
                    } catch { }
                }
            }
        }
        return New-CheckResult -Id 'browser_history_present' -Category 'inventory' -Value $val -Status 'ok'
    } catch {
        return New-CheckResult -Id 'browser_history_present' -Category 'inventory' -Value $null -Status 'error' -Raw $_.Exception.Message
    }
}

# --- Section N: cleartext password string scan (opt-in via -ScanFiles) ---

function Get-CleartextPasswordHitsCheck {
    param([bool]$Enabled)
    try {
        if (-not $Enabled) {
            return New-CheckResult -Id 'cleartext_password_hits' -Category 'cleartext_scan' -Value $null -Status 'not_applicable' -Raw 'Skipped: -ScanFiles not passed'
        }
        $hits = New-Object System.Collections.ArrayList
        foreach ($root in $CleartextScanRoots) {
            if ([string]::IsNullOrEmpty($root)) { continue }
            if (-not (Test-Path -LiteralPath $root)) { continue }
            try {
                $allItems = Get-ChildItem -LiteralPath $root -Recurse -ErrorAction SilentlyContinue
                $files = $allItems | Where-Object { -not $_.PSIsContainer }
                foreach ($file in $files) {
                    try {
                        $extMatch = $false
                        $fileExt = [System.IO.Path]::GetExtension($file.Name)
                        foreach ($allowedExt in $CleartextScanExtensions) {
                            if ($fileExt -eq $allowedExt) { $extMatch = $true; break }
                        }
                        if (-not $extMatch) { continue }

                        $excluded = $false
                        foreach ($ex in $CleartextScanExcludeDirs) {
                            if ($file.FullName.StartsWith($ex, [System.StringComparison]::OrdinalIgnoreCase)) { $excluded = $true; break }
                        }
                        if ($excluded) { continue }
                        if ($file.Length -gt $CleartextScanMaxFileSizeBytes) { continue }

                        $matches = Select-String -Path $file.FullName -Pattern $CleartextScanPatterns -ErrorAction SilentlyContinue
                        foreach ($m in $matches) {
                            # Only path + line number are recorded. The matched line text is
                            # NEVER written to the report — doing so would make this JSON
                            # file itself carry a cleartext credential.
                            $entry = New-Object System.Collections.Specialized.OrderedDictionary
                            $entry['FilePath'] = $m.Path
                            $entry['LineNumber'] = $m.LineNumber
                            [void]$hits.Add($entry)
                        }
                    } catch { }
                }
            } catch { }
        }
        return New-CheckResult -Id 'cleartext_password_hits' -Category 'cleartext_scan' -Value $hits -Status 'ok'
    } catch {
        return New-CheckResult -Id 'cleartext_password_hits' -Category 'cleartext_scan' -Value $null -Status 'error' -Raw $_.Exception.Message
    }
}

#endregion

#region ===================== MAIN EXECUTION =====================

Write-Progress-Line 'Probing platform capabilities...'
$caps = Get-PlatformCapabilities

$isElevated = $false
try {
    $currentIdentity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object System.Security.Principal.WindowsPrincipal($currentIdentity)
    $isElevated = $principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
} catch { }

$checks = New-Object System.Collections.ArrayList

Write-Progress-Line 'Collecting declarative registry checks...'
foreach ($rc in $registryChecks) {
    $sb = { Read-RegistryValueCheck -CheckDef $rc }.GetNewClosure()
    [void]$checks.Add((Invoke-CheckSafely -Id $rc.id -Category $rc.category -ScriptBlock $sb))
}

Write-Progress-Line 'Collecting account inventory...'
[void]$checks.Add((Invoke-CheckSafely -Id 'local_users' -Category 'accounts' -ScriptBlock { Get-LocalUsersCheck }))
[void]$checks.Add((Invoke-CheckSafely -Id 'builtin_admin' -Category 'accounts' -ScriptBlock { Get-BuiltinAccountBySidSuffix -Id 'builtin_admin' -SidSuffix '-500' }))
[void]$checks.Add((Invoke-CheckSafely -Id 'builtin_guest' -Category 'accounts' -ScriptBlock { Get-BuiltinAccountBySidSuffix -Id 'builtin_guest' -SidSuffix '-501' }))
[void]$checks.Add((Invoke-CheckSafely -Id 'admins_group_members' -Category 'accounts' -ScriptBlock { Get-AdminsGroupMembersCheck }))
[void]$checks.Add((Invoke-CheckSafely -Id 'lockout_policy' -Category 'accounts' -ScriptBlock {
    Get-NetAccountsFieldsCheck -Id 'lockout_policy' -FieldPatternMap @{
        'LockoutThreshold' = 'Lockout threshold:\s*(.+)$'
        'LockoutDurationMinutes' = 'Lockout duration.*:\s*(.+)$'
        'LockoutObservationWindowMinutes' = 'Lockout observation window.*:\s*(.+)$'
    }
}))
[void]$checks.Add((Invoke-CheckSafely -Id 'password_policy' -Category 'accounts' -ScriptBlock {
    Get-NetAccountsFieldsCheck -Id 'password_policy' -FieldPatternMap @{
        'MinimumPasswordLength' = 'Minimum password length:\s*(.+)$'
        'MaximumPasswordAgeDays' = 'Maximum password age.*:\s*(.+)$'
        'PasswordHistoryLength' = 'Length of password history maintained:\s*(.+)$'
    }
}))

Write-Progress-Line 'Collecting firewall configuration...'
[void]$checks.Add((Invoke-CheckSafely -Id 'firewall_profiles' -Category 'firewall' -ScriptBlock { Get-FirewallProfilesCheck -Caps $caps }))
[void]$checks.Add((Invoke-CheckSafely -Id 'firewall_inbound_rules' -Category 'firewall' -ScriptBlock { Get-FirewallRulesCheck -Caps $caps -Direction 'Inbound' -Id 'firewall_inbound_rules' }))
[void]$checks.Add((Invoke-CheckSafely -Id 'firewall_outbound_rules' -Category 'firewall' -ScriptBlock { Get-FirewallRulesCheck -Caps $caps -Direction 'Outbound' -Id 'firewall_outbound_rules' }))

Write-Progress-Line 'Collecting remote access service state...'
[void]$checks.Add((Invoke-CheckSafely -Id 'winrm_service' -Category 'remote_access' -ScriptBlock { Get-ServiceStateCheck -Id 'winrm_service' -ServiceName 'WinRM' }))
[void]$checks.Add((Invoke-CheckSafely -Id 'rdp_service' -Category 'remote_access' -ScriptBlock { Get-ServiceStateCheck -Id 'rdp_service' -ServiceName 'TermService' }))

Write-Progress-Line 'Collecting application control state...'
[void]$checks.Add((Invoke-CheckSafely -Id 'applocker_srpv2' -Category 'app_control' -ScriptBlock { Get-ApplockerSrpV2Check -Caps $caps }))
[void]$checks.Add((Invoke-CheckSafely -Id 'srp_legacy' -Category 'app_control' -ScriptBlock { Get-SubkeyEnumerationCheck -Id 'srp_legacy' -Category 'app_control' -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Safer\CodeIdentifiers' }))
[void]$checks.Add((Invoke-CheckSafely -Id 'deviceguard' -Category 'app_control' -ScriptBlock { Get-DeviceGuardCheck }))
[void]$checks.Add((Invoke-CheckSafely -Id 'ps_languagemode' -Category 'app_control' -ScriptBlock { Get-PsLanguageModeCheck }))
[void]$checks.Add((Invoke-CheckSafely -Id 'ps_v2_installed' -Category 'app_control' -ScriptBlock { Get-PsV2InstalledCheck -Caps $caps }))

Write-Progress-Line 'Collecting AV/EDR state...'
[void]$checks.Add((Invoke-CheckSafely -Id 'defender_status' -Category 'av_edr' -ScriptBlock { Get-DefenderStatusCheck -Caps $caps }))
[void]$checks.Add((Invoke-CheckSafely -Id 'defender_exclusions' -Category 'av_edr' -ScriptBlock { Get-DefenderExclusionsCheck -Caps $caps }))
[void]$checks.Add((Invoke-CheckSafely -Id 'edr_services' -Category 'av_edr' -ScriptBlock { Get-EdrServicesCheck }))

Write-Progress-Line 'Collecting audit / logging configuration...'
[void]$checks.Add((Invoke-CheckSafely -Id 'audit_policy' -Category 'audit' -ScriptBlock { Get-AuditPolicyCheck -Caps $caps }))
[void]$checks.Add((Invoke-CheckSafely -Id 'eventlog_sizes' -Category 'audit' -ScriptBlock { Get-EventLogSizesCheck -Caps $caps }))

Write-Progress-Line 'Collecting network / segmentation data...'
[void]$checks.Add((Invoke-CheckSafely -Id 'network_adapters' -Category 'network' -ScriptBlock { Get-NetworkAdaptersCheck }))
[void]$checks.Add((Invoke-CheckSafely -Id 'routes' -Category 'network' -ScriptBlock { Get-RoutesCheck -Caps $caps }))
[void]$checks.Add((Invoke-CheckSafely -Id 'netbios_over_tcpip' -Category 'hardening' -ScriptBlock { Get-NetbiosOverTcpipCheck }))

Write-Progress-Line 'Collecting service inventory and privesc surface (tiered cost)...'
$servicesInventoryResult = Invoke-CheckSafely -Id 'services_inventory' -Category 'services' -ScriptBlock { Get-ServicesInventoryCheck }
[void]$checks.Add($servicesInventoryResult)
$servicesInventoryValue = $servicesInventoryResult['value']
$unquotedResult = Invoke-CheckSafely -Id 'unquoted_service_paths' -Category 'services' -ScriptBlock { Get-UnquotedServicePathsCheck -ServicesInventory $servicesInventoryValue }
[void]$checks.Add($unquotedResult)
$unquotedSuspects = $unquotedResult['value']
[void]$checks.Add((Invoke-CheckSafely -Id 'writable_service_binary_acls' -Category 'services' -ScriptBlock { Get-WritableServiceBinaryAclsCheck -UnquotedSuspects $unquotedSuspects }))

Write-Progress-Line 'Collecting OT application layer settings...'
[void]$checks.Add((Invoke-CheckSafely -Id 'service_accounts' -Category 'ot_application' -ScriptBlock { Get-ServiceAccountsCheck -ServicesInventory $servicesInventoryValue }))
[void]$checks.Add((Invoke-CheckSafely -Id 'dcom_settings' -Category 'ot_application' -ScriptBlock { Get-DcomSettingsCheck }))

Write-Progress-Line 'Collecting integrity / physical security data...'
[void]$checks.Add((Invoke-CheckSafely -Id 'bitlocker' -Category 'integrity_physical' -ScriptBlock { Get-BitLockerCheck -Caps $caps }))
[void]$checks.Add((Invoke-CheckSafely -Id 'secureboot' -Category 'integrity_physical' -ScriptBlock { Get-SecureBootCheck -Caps $caps }))
[void]$checks.Add((Invoke-CheckSafely -Id 'screenlock_timeout' -Category 'integrity_physical' -ScriptBlock { Get-ScreenLockTimeoutCheck }))
[void]$checks.Add((Invoke-CheckSafely -Id 'bios_password' -Category 'integrity_physical' -ScriptBlock { Get-BiosPasswordCheck }))

Write-Progress-Line 'Collecting persistence artifacts...'
[void]$checks.Add((Invoke-CheckSafely -Id 'scheduled_tasks' -Category 'persistence' -ScriptBlock { Get-ScheduledTasksCheck -Caps $caps }))
[void]$checks.Add((Invoke-CheckSafely -Id 'startup_items' -Category 'persistence' -ScriptBlock { Get-StartupItemsCheck }))
[void]$checks.Add((Invoke-CheckSafely -Id 'wmi_persistence' -Category 'persistence' -ScriptBlock { Get-WmiPersistenceCheck }))

Write-Progress-Line 'Collecting reference inventory...'
[void]$checks.Add((Invoke-CheckSafely -Id 'os_info' -Category 'inventory' -ScriptBlock { Get-OsInfoCheck }))
[void]$checks.Add((Invoke-CheckSafely -Id 'installed_kbs' -Category 'inventory' -ScriptBlock { Get-InstalledKbsCheck }))
[void]$checks.Add((Invoke-CheckSafely -Id 'installed_programs' -Category 'inventory' -ScriptBlock { Get-InstalledProgramsCheck }))
[void]$checks.Add((Invoke-CheckSafely -Id 'tcp_udp_endpoints' -Category 'inventory' -ScriptBlock { Get-TcpUdpEndpointsCheck -Caps $caps }))
[void]$checks.Add((Invoke-CheckSafely -Id 'wlan_profiles' -Category 'inventory' -ScriptBlock { Get-WlanProfilesCheck -Caps $caps }))
[void]$checks.Add((Invoke-CheckSafely -Id 'personal_files' -Category 'inventory' -ScriptBlock { Get-PersonalFilesCheck }))
[void]$checks.Add((Invoke-CheckSafely -Id 'browser_history_present' -Category 'inventory' -ScriptBlock { Get-BrowserHistoryPresentCheck }))

Write-Progress-Line 'Running cleartext password string scan (if enabled)...'
$scanFilesEnabled = [bool]$ScanFiles
[void]$checks.Add((Invoke-CheckSafely -Id 'cleartext_password_hits' -Category 'cleartext_scan' -ScriptBlock { Get-CleartextPasswordHitsCheck -Enabled $scanFilesEnabled }))

Write-Progress-Line 'Assembling report...'

$epoch = New-Object DateTime(1970, 1, 1, 0, 0, 0, [DateTimeKind]::Utc)
$collectionTimeUTC = [long](([DateTime]::UtcNow - $epoch).TotalMilliseconds)

$report = New-Object System.Collections.Specialized.OrderedDictionary
$report['machineName'] = $env:COMPUTERNAME
$report['scriptVersion'] = $ScriptVersion
$report['collectionTimeUTC'] = $collectionTimeUTC
$report['isElevated'] = [bool]$isElevated
$report['capabilities'] = $caps
$report['checks'] = $checks

Write-Progress-Line ("Writing report to {0}" -f $OutputPath)
Write-JsonReport -ReportObject $report -Path $OutputPath

Write-Progress-Line 'Done.'

#endregion
