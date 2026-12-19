<#
.SYNOPSIS
  Single-file, zero-dependency Windows Server 2022 Security Audit, README Parser, Hardening & Rollback script.
  Covers Domain Controllers, Member Servers, Standalone Servers, and Server Core using only
  built-in Windows PowerShell 5.1 - no Git, Python, PS7, Sysinternals, or extra downloads required.

.DESCRIPTION
  Built exclusively for Windows Server 2022 (requires server product type and build 20348).
  Contains only Windows Server controls (AD DS, DNS, IIS, FTP, DHCP, OpenSSH, SMB, RDP, WinRM,
  Firewall, Defender, IE ESC, LSA/Kerberos/NTLM, SCHANNEL TLS 1.2/1.3, PrintNightmare, CIS Server
  2022 auditing, persistence detection, offline README parsing, and fail-closed ACL-locked rollback).

  Modes:
    Default (no flags) : Read-only Server 2022 audit (with local README check) + dry-run preview (0 changes).
    -AuditOnly         : Read-only Server 2022 vulnerability, README, AD/IIS/DNS/DHCP & persistence audit (0 changes).
    -Apply             : Enforce safe local Server 2022 hardening with verified ACL-locked backup & incremental rollback manifests.
                         Domain-wide Active Directory / GPO changes are OFF by default unless -AllowDomainChanges is passed.
    -Rollback Latest   : Restore prior state (registry, services, secpol, auditpol, firewall, local GPO) from the latest backup.

.EXAMPLE
  .\START-HERE.cmd audit
#>
[CmdletBinding(SupportsShouldProcess = $false)]
param(
    [ValidateSet('Auto', 'MemberServer', 'DomainController', 'LabCyberPatriot')]
    [string]$Profile = 'Auto',

    # Read-only Server 2022 security audit only (changes nothing)
    [switch]$AuditOnly,
    [switch]$Preview,

    # Enforce Server 2022 hardening changes (omitted = safe read-only audit + dry-run preview)
    [switch]$Apply,

    # Restore previous state from a backup folder path or 'Latest'
    [string]$Rollback,

    # Retained for CLI compatibility. The Server 2022 platform gate always applies.
    [switch]$Force,

    # Offline local README parsing (auto-discovers local README files unless -NoReadme is set)
    [string]$ReadmePath,
    [switch]$NoReadme,
    [switch]$ParseReadmeOnly,
    [switch]$ReadmeJson,
    [string[]]$CriticalService = @(),
    [string]$ExportReadmeJson,

    # Explicit opt-in required before modifying any Active Directory or domain-wide GPO/share state on a DC
    [switch]$AllowDomainChanges,

    # Opt-in high-impact / environment-dependent server controls
    [switch]$EnforceStrictAuth,
    [switch]$EnforceStrictWorkgroupUac,
    [switch]$EnforceTls12Plus,
    [switch]$EnableSmbEncryption,
    [switch]$AllowUnencryptedSmbFallback,
    [switch]$EnforceKerberosAesOnly,
    [switch]$DisableNetBios,
    [switch]$EnableExploitProtection,
    [switch]$BlockRestrictedAdmin,
    [switch]$AllowRestrictedAdmin,
    [switch]$EnableDefenderCloudSamples,
    [switch]$AllowAutoRebootUpdates,
    [switch]$KeepServices,
    [switch]$SkipFeatures,
    [switch]$SkipUserFlags,
    [switch]$SkipAudit,
    [switch]$NoLog,
    [switch]$RevealSecrets,

    [ValidateSet('LocalOnly', 'DefaultPoliciesOnly', 'None')]
    [string]$GpoScope = 'LocalOnly',

    [ValidateSet('AuditMode', 'Enabled', 'Skip')]
    [string]$NetworkProtection = 'AuditMode'
)

$ErrorActionPreference = 'Continue'
$ProgressPreference    = 'SilentlyContinue'
$ScriptVersion         = '1.1.1'

# ------------------------------------------------------------------ 0. PREFLIGHT & WINDOWS SERVER 2022 GATE
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator
)
if (($Apply -or $Rollback) -and -not $isAdmin) {
    Write-Host '[ERROR] -Apply and -Rollback require an elevated PowerShell (Run as Administrator).' -ForegroundColor Red
    exit 1
}

$osInfo      = Get-CimInstance -ClassName Win32_OperatingSystem
$csInfo      = Get-CimInstance -ClassName Win32_ComputerSystem
$productType = [int]$osInfo.ProductType   # 1 = Workstation, 2 = Domain Controller, 3 = Member/Standalone Server
$buildNum    = [int]$osInfo.BuildNumber   # Windows Server 2022 = 20348

if ($productType -notin 2, 3 -or $buildNum -ne 20348 -or -not $csInfo) {
    Write-Host '[ERROR] Requires Windows Server 2022 build 20348 and readable local CIM inventory.'
    exit 1
}
if ((@($Apply, $Rollback, $AuditOnly, $ParseReadmeOnly, $Preview) | Where-Object { $_ }).Count -gt 1) {
    Write-Host '[ERROR] Select exactly one operation.'
    exit 1
}

$dryRun    = (-not $Apply) -and (-not $Rollback)
$inDomain  = [bool]$csInfo.PartOfDomain
$isRdpSess = ([string]$env:SESSIONNAME -like 'RDP-*')
$sysRoot   = $env:SystemRoot.TrimEnd('\')
$sys32     = Join-Path $sysRoot 'System32'
$sysRootRx = [regex]::Escape($sysRoot)
$meSid     = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$meName    = $env:USERNAME

# Explicit System32 binary paths to defeat PATH hijacking on compromised servers
$exeSecedit  = Join-Path $sys32 'secedit.exe'
$exeAuditpol = Join-Path $sys32 'auditpol.exe'
$exeNetsh    = Join-Path $sys32 'netsh.exe'
$exeWevtutil = Join-Path $sys32 'wevtutil.exe'
$exeBcdedit  = Join-Path $sys32 'bcdedit.exe'
$exeGpupdate = Join-Path $sys32 'gpupdate.exe'
$exeNet      = Join-Path $sys32 'net.exe'
$exeSfc      = Join-Path $sys32 'sfc.exe'

if ($Profile -eq 'Auto') {
    $resolvedProfile = if ($productType -eq 2) { 'DomainController' } else { 'MemberServer' }
} else {
    $resolvedProfile = $Profile
}
$isDC         = ($productType -eq 2) -or ($resolvedProfile -eq 'DomainController')
$isLab        = ($resolvedProfile -eq 'LabCyberPatriot')
$strictAuthOn = [bool]$EnforceStrictAuth -or $isLab

# Scoring-engine exemptions activate in LabCyberPatriot profile or when a competition README is loaded
$script:ScoringPathRx = '(?i)\\(aeacus|CyberPatriot|CCS)\\|\\(phocus|CCSClient)\.exe|\\Scoring\\Magistrate\\|\\Magistrate(\.Windows|HUD)\.exe'
$script:ScoringUserRx = '^(?i)(magistrate|aeacus|cyberpatriot|ccsclient)$'
$engineRx     = if ($isLab) { $script:ScoringPathRx } else { '$^' }
$engineUserRx = if ($isLab) { $script:ScoringUserRx } else { '$^' }

$stamp      = Get-Date -Format 'yyyyMMdd-HHmmss'
$baseDir    = Join-Path $env:ProgramData 'WindowsServer2022Defense'
$backupRoot = Join-Path $baseDir 'Backups'
$reportRoot = Join-Path $baseDir 'Reports'
$backupDir  = Join-Path $backupRoot $stamp

$script:LogLines          = New-Object System.Collections.Generic.List[string]
$script:LogFile           = $null
$script:RegHistory        = New-Object System.Collections.Generic.List[object]
$script:ServiceHistory    = New-Object System.Collections.Generic.List[object]
$script:AdHistory         = New-Object System.Collections.Generic.List[object]
$script:Desired           = @{}
$script:Undesired         = @{}
$script:ChangeCount       = 0
$script:FailCount         = 0
$script:AuditStats        = @{ Pass = 0; Fail = 0; Warn = 0; Info = 0 }
$script:ReadmeData        = $null
$script:ProtectedServices = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
$script:ProtectedFeatures = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)

# ------------------------------------------------------------------ CORE HELPERS
function Write-Log {
    param([string]$Message, [string]$Color = 'Gray')
    Write-Host $Message -ForegroundColor $Color
    $script:LogLines.Add($Message)
    if ($script:LogFile) {
        try { Add-Content -LiteralPath $script:LogFile -Value $Message -Encoding UTF8 } catch {}
    }
}

function Write-Step {
    param([string]$Title)
    Write-Log ''
    Write-Log "== $Title" 'Cyan'
}

function Add-AuditResult {
    param(
        [ValidateSet('PASS', 'FAIL', 'WARN', 'INFO')][string]$Status,
        [string]$Category,
        [string]$Message
    )
    switch ($Status) {
        'PASS' { $script:AuditStats.Pass++; Write-Log ("  [PASS] {0}: {1}" -f $Category, $Message) 'Green' }
        'FAIL' { $script:AuditStats.Fail++; Write-Log ("  [FAIL] {0}: {1}" -f $Category, $Message) 'Red' }
        'WARN' { $script:AuditStats.Warn++; Write-Log ("  [WARN] {0}: {1}" -f $Category, $Message) 'Yellow' }
        'INFO' { $script:AuditStats.Info++; Write-Log ("  [INFO] {0}: {1}" -f $Category, $Message) 'Gray' }
    }
}

function Lock-DirectoryAcl {
    param([string]$Path)
    if (-not $isAdmin) { return }
    $acl = New-Object System.Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection($true, $false)
    $flags = [System.Security.AccessControl.InheritanceFlags]'ContainerInherit,ObjectInherit'
    $prop  = [System.Security.AccessControl.PropagationFlags]::None
    $allow = [System.Security.AccessControl.AccessControlType]::Allow
    $sysSid = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-18')
    $admSid = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544')
    $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($sysSid, 'FullControl', $flags, $prop, $allow)))
    $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($admSid, 'FullControl', $flags, $prop, $allow)))
    Set-Acl -LiteralPath $Path -AclObject $acl
}

function Ensure-LockedDir {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) { New-Item -ItemType Directory -Path $Path -Force | Out-Null }
    if ($isAdmin) { Lock-DirectoryAcl -Path $Path }
}

function Get-FileSha256 {
    param([string]$Path)
    $sha = $null; $fs = $null
    try {
        $sha = [System.Security.Cryptography.SHA256]::Create()
        $fs  = [IO.File]::OpenRead($Path)
        return ([BitConverter]::ToString($sha.ComputeHash($fs)) -replace '-', '')
    } catch { return $null }
    finally {
        if ($fs)  { $fs.Dispose() }
        if ($sha) { $sha.Dispose() }
    }
}

$script:HasAuthSig = $false
try {
    Import-Module Microsoft.PowerShell.Security -ErrorAction Stop
    if (Get-Command Get-AuthenticodeSignature -ErrorAction SilentlyContinue) { $script:HasAuthSig = $true }
} catch {}

function Get-FileSigStatus {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) { return 'Missing' }
    if ($script:HasAuthSig) {
        try { return [string](Get-AuthenticodeSignature -LiteralPath $Path -ErrorAction Stop).Status } catch { return 'Unknown' }
    }
    return 'Unknown'
}

function Open-RegKey {
    param([string]$Path, [bool]$Writable = $false, [bool]$Create = $false)
    $norm = $Path -replace '^Microsoft\.PowerShell\.Core\\Registry::', '' -replace '^Registry::', ''
    if ($norm -match '^(?:HKLM:|HKEY_LOCAL_MACHINE)\\(.+)$') {
        $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Default)
        $sub  = $Matches[1]
    } elseif ($norm -match '^(?:HKCU:|HKEY_CURRENT_USER)\\(.+)$') {
        $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::CurrentUser, [Microsoft.Win32.RegistryView]::Default)
        $sub  = $Matches[1]
    } elseif ($norm -match '^(?:HKU:|HKEY_USERS)\\(.+)$') {
        $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::Users, [Microsoft.Win32.RegistryView]::Default)
        $sub  = $Matches[1]
    } elseif ($norm -match '^(?:HKCR:|HKEY_CLASSES_ROOT)\\(.+)$') {
        $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::ClassesRoot, [Microsoft.Win32.RegistryView]::Default)
        $sub  = $Matches[1]
    } else {
        throw "Unsupported registry path: $Path"
    }
    try {
        if ($Create) { return $base.CreateSubKey($sub, $true) }
        return $base.OpenSubKey($sub, $Writable)
    } finally {
        $base.Dispose()
    }
}

function Get-RegValSafe {
    param([string]$Path, [string]$Name, [switch]$PresenceOnly)
    $k = $null
    try {
        $k = Open-RegKey -Path $Path -Writable $false -Create $false
        if (-not $k) { return $null }
        if (@($k.GetValueNames()) -notcontains $Name) { return $null }
        if ($PresenceOnly) { return $true }
        return $k.GetValue($Name, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
    } catch { return $null }
    finally { if ($k) { $k.Dispose() } }
}

function Get-LoadedUserHives {
    $hives = New-Object System.Collections.Generic.List[string]
    $hives.Add('HKCU:')
    foreach ($k in @(Get-ChildItem 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match '^S-1-5-21-[\d-]+$' })) {
        $hives.Add("Registry::HKEY_USERS\$($k.PSChildName)")
    }
    return @($hives | Select-Object -Unique)
}

function ConvertTo-DWordInt32 {
    param($Value)
    $u = [uint32]([int64]$Value -band 0xFFFFFFFFL)
    return [BitConverter]::ToInt32([BitConverter]::GetBytes($u), 0)
}

function ConvertTo-RegKind {
    param([string]$PropertyType)
    switch ($PropertyType) {
        'DWord'        { return [Microsoft.Win32.RegistryValueKind]::DWord }
        'QWord'        { return [Microsoft.Win32.RegistryValueKind]::QWord }
        'String'       { return [Microsoft.Win32.RegistryValueKind]::String }
        'ExpandString' { return [Microsoft.Win32.RegistryValueKind]::ExpandString }
        'MultiString'  { return [Microsoft.Win32.RegistryValueKind]::MultiString }
        'Binary'       { return [Microsoft.Win32.RegistryValueKind]::Binary }
        default        { return [Microsoft.Win32.RegistryValueKind]::Unknown }
    }
}

function Test-RegValuesEqual {
    param($OldVal, $OldKind, $NewVal, [string]$NewType)
    $wantKind = ConvertTo-RegKind $NewType
    if ($OldKind -ne $wantKind) { return $false }
    if ($NewType -eq 'MultiString') {
        $a = @($OldVal | ForEach-Object { [string]$_ })
        $b = @($NewVal | ForEach-Object { [string]$_ })
        if ($a.Count -ne $b.Count) { return $false }
        for ($i = 0; $i -lt $a.Count; $i++) { if ($a[$i] -cne $b[$i]) { return $false } }
        return $true
    }
    if ($NewType -eq 'DWord') {
        try { return ((ConvertTo-DWordInt32 $OldVal) -eq (ConvertTo-DWordInt32 $NewVal)) } catch { return $false }
    }
    if ($NewType -eq 'QWord') {
        try { return ([int64]$OldVal -eq [int64]$NewVal) } catch { return $false }
    }
    return ([string]$OldVal -ceq [string]$NewVal)
}

function Format-RegDisplay {
    param($Value)
    if ($null -eq $Value) { return '(not set)' }
    if ($Value -is [array]) {
        if ($Value.Count -eq 0) { return '(empty)' }
        return '(' + ($Value -join ', ') + ')'
    }
    return [string]$Value
}

function Save-JsonManifest {
    param([string]$FileName, $Items)
    if ($dryRun -or -not $backupDir -or -not (Test-Path -LiteralPath $backupDir)) { return }
    $arr = New-Object System.Collections.ArrayList
    if ($null -ne $Items) { foreach ($x in $Items) { [void]$arr.Add($x) } }
    $json = if ($arr.Count -eq 0) { '[]' } else { ConvertTo-Json -InputObject $arr.ToArray() -Depth 5 }
    $dest = Join-Path $backupDir $FileName
    $tmp  = "$dest.tmp"
    [IO.File]::WriteAllText($tmp, $json, (New-Object System.Text.UTF8Encoding($false)))
    Move-Item -LiteralPath $tmp -Destination $dest -Force
}

function Invoke-RegManifestRestore {
    param([string]$ManifestPath)
    $fails = 0
    if (-not (Test-Path -LiteralPath $ManifestPath)) { return 0 }
    $rawJson = Get-Content -LiteralPath $ManifestPath -Raw
    $items = if ($rawJson -and $rawJson.Trim()) { @($rawJson | ConvertFrom-Json | Where-Object { $null -ne $_ }) } else { @() }
    [array]::Reverse($items)
    foreach ($it in $items) {
        try {
            $dispName = if ($it.Name -eq '') { '(default)' } else { $it.Name }
            if (-not $it.Existed) {
                $wk = Open-RegKey -Path $it.Path -Writable $true -Create $false
                if ($wk) { try { $wk.DeleteValue($it.Name, $false) } finally { $wk.Dispose() } }
                Write-Host "  [RESTORED] removed $($it.Path)\$dispName" -ForegroundColor Green
            } else {
                $wk = Open-RegKey -Path $it.Path -Writable $true -Create $true
                try {
                    $kind = ConvertTo-RegKind $it.OldKind
                    if ($it.OldKind -eq 'MultiString') {
                        $sList = New-Object System.Collections.Generic.List[string]
                        if ($null -ne $it.OldValue) { foreach ($item in @($it.OldValue)) { $sList.Add([string]$item) } }
                        $wk.SetValue($it.Name, $sList.ToArray(), $kind)
                    } elseif ($it.OldKind -eq 'Binary') {
                        $bList = New-Object System.Collections.Generic.List[byte]
                        if ($null -ne $it.OldValue) { foreach ($item in @($it.OldValue)) { $bList.Add([byte]$item) } }
                        $wk.SetValue($it.Name, $bList.ToArray(), $kind)
                    } elseif ($it.OldKind -eq 'DWord') {
                        $wk.SetValue($it.Name, (ConvertTo-DWordInt32 $it.OldValue), $kind)
                    } elseif ($it.OldKind -eq 'QWord') {
                        $wk.SetValue($it.Name, [int64]$it.OldValue, $kind)
                    } else {
                        $wk.SetValue($it.Name, [string]$it.OldValue, $kind)
                    }
                } finally { $wk.Dispose() }
                Write-Host "  [RESTORED] $($it.Path)\$dispName" -ForegroundColor Green
            }
        } catch {
            $fails++
            Write-Host "  [FAILED] $($it.Path)\$($it.Name): $($_.Exception.Message)" -ForegroundColor Red
        }
    }
    return $fails
}

function Set-HardenedService {
    param(
        [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)][ValidateSet('Disabled', 'Manual', 'Automatic')][string]$StartupType,
        [switch]$Stop,
        [string]$Label
    )
    $s = Get-Service -Name $Name -ErrorAction SilentlyContinue
    if (-not $s) { return }
    $desc = if ($Label) { "$Label ($Name)" } else { $Name }
    if ($StartupType -eq 'Disabled' -and $script:ProtectedServices.Contains($Name)) {
        Write-Log "  [PROTECTED] Kept service $desc (listed as critical in README / -CriticalService)" 'Cyan'
        return
    }
    $needStartType = ([string]$s.StartType -ine $StartupType)
    $needStop      = ($Stop -and [string]$s.Status -ine 'Stopped')
    if (-not $needStartType -and -not $needStop) { return }
    $actionText = if ($Stop) { "stop & set $desc -> $StartupType" } else { "set $desc startup $($s.StartType) -> $StartupType" }
    if ($dryRun) { Write-Log "  [DRY-RUN] would $actionText" 'Yellow'; return }
    $script:ServiceHistory.Add([pscustomobject]@{
        Name         = $Name
        OldStartType = [string]$s.StartType
        OldStatus    = [string]$s.Status
    })
    Save-JsonManifest -FileName 'services-manifest.json' -Items $script:ServiceHistory
    try {
        if ($needStop) { Stop-Service -Name $Name -Force -ErrorAction SilentlyContinue }
        if ($needStartType) { Set-Service -Name $Name -StartupType $StartupType -ErrorAction Stop }
        $script:ChangeCount++
        Write-Log "  [OK] $actionText" 'Green'
    } catch {
        $script:FailCount++
        Write-Log "  [FAILED] $actionText - $($_.Exception.Message)" 'Red'
    }
}

function Set-HardenedReg {
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][AllowEmptyString()][string]$Name,
        $Value,
        [ValidateSet('DWord', 'QWord', 'String', 'ExpandString', 'MultiString')]
        [string]$Type = 'DWord'
    )
    if ($Path -like 'HKLM:\*') {
        $mk = (($Path -replace '^HKLM:\\', 'MACHINE\') + '\' + $Name).ToLowerInvariant()
        $script:Desired[$mk] = @($Value, $Type, "$Path\$Name")
    }

    $existed = $false
    $oldVal  = $null
    $oldKind = [Microsoft.Win32.RegistryValueKind]::Unknown
    $key = Open-RegKey -Path $Path -Writable $false -Create $false
    if ($key) {
        try {
            if (@($key.GetValueNames()) -contains $Name) {
                $existed = $true
                $oldVal  = $key.GetValue($Name, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
                $oldKind = $key.GetValueKind($Name)
            }
        } finally { $key.Dispose() }
    }

    if ($existed -and (Test-RegValuesEqual -OldVal $oldVal -OldKind $oldKind -NewVal $Value -NewType $Type)) { return }

    $dispName = if ($Name -eq '') { '(default)' } else { $Name }
    $kindNote = if ($existed -and $oldKind -ne (ConvertTo-RegKind $Type)) { " [$oldKind -> $Type]" } else { '' }
    $msg = "{0}\{1}: {2} -> {3}{4}" -f $Path, $dispName, (Format-RegDisplay $oldVal), (Format-RegDisplay $Value), $kindNote
    if ($dryRun) { Write-Log "  [DRY-RUN] would set $msg" 'Yellow'; return }

    $script:RegHistory.Add([pscustomobject]@{
        Path     = $Path
        Name     = $Name
        Existed  = $existed
        OldKind  = [string]$oldKind
        OldValue = $oldVal
    })
    Save-JsonManifest -FileName 'reg-manifest.json' -Items $script:RegHistory

    $wKey = Open-RegKey -Path $Path -Writable $true -Create $true
    try {
        $kind = ConvertTo-RegKind $Type
        if ($Type -eq 'DWord') {
            $wKey.SetValue($Name, (ConvertTo-DWordInt32 $Value), $kind)
        } elseif ($Type -eq 'QWord') {
            $wKey.SetValue($Name, [int64]$Value, $kind)
        } elseif ($Type -eq 'MultiString') {
            $sList = New-Object System.Collections.Generic.List[string]
            if ($null -ne $Value) { foreach ($item in @($Value)) { $sList.Add([string]$item) } }
            $wKey.SetValue($Name, $sList.ToArray(), $kind)
        } else {
            $wKey.SetValue($Name, [string]$Value, $kind)
        }
    } finally { $wKey.Dispose() }
    $script:ChangeCount++
    Write-Log "  [SET] $msg" 'Green'
}

function Remove-HardenedReg {
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][AllowEmptyString()][string]$Name,
        [switch]$Sensitive
    )
    if ($Path -like 'HKLM:\*') {
        $mk = (($Path -replace '^HKLM:\\', 'MACHINE\') + '\' + $Name).ToLowerInvariant()
        $script:Undesired[$mk] = "$Path\$Name"
    }

    $key = Open-RegKey -Path $Path -Writable $false -Create $false
    if (-not $key) { return }
    try {
        if (@($key.GetValueNames()) -notcontains $Name) { return }
        $oldVal = if (-not $Sensitive) { $key.GetValue($Name, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames) }
        $oldKind = $key.GetValueKind($Name)
    } finally { $key.Dispose() }

    $shown = if ($Sensitive) { '<REDACTED>' } else { Format-RegDisplay $oldVal }
    if ($dryRun) { Write-Log "  [DRY-RUN] would remove $Path\$Name (was $shown)" 'Yellow'; return }

    if (-not $Sensitive) {
        $script:RegHistory.Add([pscustomobject]@{
            Path     = $Path
            Name     = $Name
            Existed  = $true
            OldKind  = [string]$oldKind
            OldValue = $oldVal
        })
        Save-JsonManifest -FileName 'reg-manifest.json' -Items $script:RegHistory
    }

    $wKey = Open-RegKey -Path $Path -Writable $true -Create $false
    if ($wKey) { try { $wKey.DeleteValue($Name, $false) } finally { $wKey.Dispose() } }
    $script:ChangeCount++
    Write-Log "  [REMOVED] $Path\$Name (was $shown)" 'Green'
}

function Invoke-Action {
    param([string]$Description, [scriptblock]$ScriptBlock)
    if ($dryRun) { Write-Log "  [DRY-RUN] would $Description" 'Yellow'; return }
    try {
        & $ScriptBlock
        $script:ChangeCount++
        Write-Log "  [OK] $Description" 'Green'
    } catch {
        $script:FailCount++
        Write-Log "  [FAILED] $Description - $($_.Exception.Message)" 'Red'
    }
}

function Build-HardenedUserRights {
    # Surgically removes dangerous broad principals while preserving SQL Server / IIS / JVM / service SIDs
    param([hashtable]$CurrentRights)
    $badBroad = @('*S-1-1-0', '*S-1-5-32-545', '*S-1-5-32-546', '*S-1-5-11', '*S-1-5-7', '*S-1-5-4', '*S-1-5-32-547')
    $nobodyRights = @('SeTrustedCredManAccessPrivilege', 'SeTcbPrivilege', 'SeCreateTokenPrivilege', 'SeCreatePermanentPrivilege', 'SeRelabelPrivilege', 'SeEnableDelegationPrivilege')
    $preserveSvcRights = @('SeDebugPrivilege', 'SeTakeOwnershipPrivilege', 'SeLoadDriverPrivilege', 'SeSystemEnvironmentPrivilege',
                           'SeManageVolumePrivilege', 'SeLockMemoryPrivilege', 'SeProfileSingleProcessPrivilege', 'SeRemoteShutdownPrivilege', 'SeSecurityPrivilege')
    $denyRights = @('SeDenyNetworkLogonRight', 'SeDenyInteractiveLogonRight', 'SeDenyRemoteInteractiveLogonRight', 'SeDenyBatchLogonRight', 'SeDenyServiceLogonRight')
    $out = [ordered]@{}

    foreach ($r in $nobodyRights) {
        if ($CurrentRights.ContainsKey($r) -and $CurrentRights[$r]) { $out[$r] = '' }
    }
    foreach ($r in $preserveSvcRights) {
        if (-not $CurrentRights.ContainsKey($r)) { continue }
        $entries = @($CurrentRights[$r] -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
        $kept    = @($entries | Where-Object { $badBroad -notcontains $_ })
        if (($kept -join ',') -ne ($entries -join ',')) { $out[$r] = ($kept -join ',') }
    }
    foreach ($r in $denyRights) {
        $entries = if ($CurrentRights.ContainsKey($r)) { @($CurrentRights[$r] -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ }) } else { @() }
        $kept = @($entries | Where-Object { $_ -notin @('*S-1-5-32-544', '*S-1-5-32-545', '*S-1-1-0', '*S-1-5-11') })
        if ($kept -notcontains '*S-1-5-32-546') { $kept += '*S-1-5-32-546' }
        if (($kept -join ',') -ne ($entries -join ',')) { $out[$r] = ($kept -join ',') }
    }
    return $out
}

function Read-PolEntries {
    param([string]$Path)
    $b = [IO.File]::ReadAllBytes($Path)
    if ($b.Length -lt 8 -or [Text.Encoding]::ASCII.GetString($b, 0, 4) -ne 'PReg') { return $null }
    $u = [Text.Encoding]::Unicode
    $readStr = {
        param([ref]$pos)
        $s0 = $pos.Value
        while ($pos.Value + 1 -lt $b.Length -and ($b[$pos.Value] -ne 0 -or $b[$pos.Value + 1] -ne 0)) { $pos.Value += 2 }
        if ($pos.Value + 1 -ge $b.Length) { throw "Truncated string in $Path" }
        $t = $u.GetString($b, $s0, $pos.Value - $s0)
        $pos.Value += 2
        return $t
    }
    $p = 8
    $out = New-Object System.Collections.Generic.List[object]
    while ($p + 2 -le $b.Length -and $b[$p] -eq 0x5B -and $b[$p + 1] -eq 0x00) {
        $p += 2
        $key  = & $readStr ([ref]$p); $p += 2
        $name = & $readStr ([ref]$p); $p += 2
        if ($p + 12 -gt $b.Length) { throw "Truncated header in $Path" }
        $type = [BitConverter]::ToUInt32($b, $p); $p += 6
        $size = [BitConverter]::ToUInt32($b, $p); $p += 6
        if ($size -gt ($b.Length - $p - 2)) { throw "Invalid entry length ($size) in $Path" }
        $data = New-Object byte[] $size
        if ($size -gt 0) { [Array]::Copy($b, $p, $data, 0, $size) }
        $p += $size + 2
        $out.Add([pscustomobject]@{ Key = $key; Name = $name; Type = $type; Data = $data })
    }
    return ,$out
}

function Write-PolEntries {
    param([string]$Path, $Entries)
    $u  = [Text.Encoding]::Unicode
    $ms = New-Object IO.MemoryStream
    $w  = { param([byte[]]$x) $ms.Write($x, 0, $x.Length) }
    & $w ([Text.Encoding]::ASCII.GetBytes('PReg'))
    & $w ([BitConverter]::GetBytes([uint32]1))
    foreach ($e in $Entries) {
        & $w $u.GetBytes('[')
        & $w $u.GetBytes($e.Key + [char]0); & $w $u.GetBytes(';')
        & $w $u.GetBytes($e.Name + [char]0); & $w $u.GetBytes(';')
        & $w ([BitConverter]::GetBytes([uint32]$e.Type)); & $w $u.GetBytes(';')
        & $w ([BitConverter]::GetBytes([uint32]$e.Data.Length)); & $w $u.GetBytes(';')
        & $w ([byte[]]$e.Data)
        & $w $u.GetBytes(']')
    }
    [IO.File]::WriteAllBytes($Path, $ms.ToArray())
}

function Repair-PolFile {
    param([string]$PolPath)
    try { $entries = Read-PolEntries -Path $PolPath } catch {
        Write-Log "  [WARN] Could not parse $PolPath : $($_.Exception.Message)" 'Yellow'
        return @()
    }
    if ($null -eq $entries) { return @() }

    $u = [Text.Encoding]::Unicode
    $changes = New-Object System.Collections.Generic.List[string]
    $keep    = New-Object System.Collections.Generic.List[object]

    foreach ($e in $entries) {
        $eName = [string]$e.Name
        if ($eName -match '^\*\*del\.(.+)$') {
            $delTarget = ('machine\' + $e.Key + '\' + $Matches[1]).ToLowerInvariant()
            if ($script:Desired.ContainsKey($delTarget)) {
                $changes.Add("removed conflicting delete directive $($e.Key)\$eName")
                continue
            }
            $keep.Add($e); continue
        }
        if ($eName -ieq '**delvals.') {
            $keyPrefix = ('machine\' + $e.Key + '\').ToLowerInvariant()
            if (@($script:Desired.Keys | Where-Object { $_.StartsWith($keyPrefix) }).Count -gt 0) {
                $changes.Add("removed conflicting key-wipe directive $($e.Key)\$eName")
                continue
            }
            $keep.Add($e); continue
        }

        $mk = ('machine\' + $e.Key + '\' + $eName).ToLowerInvariant()
        if ($eName -and -not $eName.StartsWith('**') -and $script:Undesired.ContainsKey($mk)) {
            $changes.Add("removed $($e.Key)\$eName")
            continue
        }
        if ($eName -and $script:Desired.ContainsKey($mk)) {
            $want = $script:Desired[$mk]; $wv = $want[0]; $code = $null; $bytes = $null
            switch ([string]$want[1]) {
                'DWord'        { $code = 4; $bytes = [BitConverter]::GetBytes((ConvertTo-DWordInt32 $wv)) }
                'String'       { $code = 1; $bytes = $u.GetBytes([string]$wv + [char]0) }
                'ExpandString' { $code = 2; $bytes = $u.GetBytes([string]$wv + [char]0) }
                'MultiString'  { $code = 7; $bytes = $u.GetBytes((@($wv | ForEach-Object { [string]$_ + [char]0 }) -join '') + [char]0) }
            }
            if ($null -ne $code -and ($e.Type -ne $code -or [Convert]::ToBase64String($e.Data) -ne [Convert]::ToBase64String($bytes))) {
                $changes.Add("$($e.Key)\$eName -> $(Format-RegDisplay $wv)")
                $e = [pscustomobject]@{ Key = $e.Key; Name = $eName; Type = $code; Data = $bytes }
            }
        }
        $keep.Add($e)
    }

    if ($changes.Count -gt 0 -and -not $dryRun) {
        $hashId = [BitConverter]::ToString(
            [Security.Cryptography.SHA256]::Create().ComputeHash([Text.Encoding]::UTF8.GetBytes($PolPath))
        ).Replace('-', '').Substring(0, 12)
        Copy-Item -LiteralPath $PolPath -Destination (Join-Path $backupDir "Registry-$hashId.pol") -Force
        Write-PolEntries -Path $PolPath -Entries $keep
    }
    return @($changes)
}

function Get-IisVal {
    param($Obj)
    if ($null -ne $Obj -and $Obj.PSObject.Properties['Value']) { return $Obj.Value }
    return $Obj
}

# ------------------------------------------------------------------ OFFLINE README DISCOVERY & PARSING ENGINE
function Convert-HtmlToPlainText {
    param([string]$RawText)
    if ($null -eq $RawText) { return '' }
    $t = $RawText
    $t = [regex]::Replace($t, '(?is)<script\b[^>]*>.*?</script>', "`n")
    $t = [regex]::Replace($t, '(?is)<style\b[^>]*>.*?</style>', "`n")
    $t = [regex]::Replace($t, '(?s)<!--.*?-->', '')
    $t = [regex]::Replace($t, '(?i)<br\s*/?>', "`n")
    $t = [regex]::Replace($t, '(?i)</(?:p|div|li|tr|h[1-6]|pre|blockquote|section|article|header|footer|dd|dt)>', "`n")
    $t = [regex]::Replace($t, '(?i)</(?:td|th)>', "`t")
    $t = [regex]::Replace($t, '(?i)<(?:li|tr|p|div|h[1-6])\b[^>]*>', "`n")
    $t = [regex]::Replace($t, '<[^>]+>', '')
    $t = [System.Net.WebUtility]::HtmlDecode($t)
    $t = $t -replace [char]0x00A0, ' '
    $t = $t -replace "`r`n", "`n" -replace "`r", "`n"
    return $t
}

# Check the drive and every ancestor before opening a discovery root or file.
function Test-LocalReadmePath {
    param([string]$Path)
    try {
        $full = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
        if ($full -notmatch '^[a-zA-Z]:\\') { return $false }
        $root = [IO.Path]::GetPathRoot($full)
        if ([IO.DriveInfo]::new($root).DriveType -notin 'Fixed', 'Removable', 'CDRom', 'Ram') { return $false }
        $cursor = $root
        foreach ($part in $full.Substring($root.Length).Split('\', [StringSplitOptions]::RemoveEmptyEntries)) {
            $cursor = [IO.Path]::Combine($cursor, $part)
            if ([IO.File]::Exists($cursor) -or [IO.Directory]::Exists($cursor)) {
                if ([IO.File]::GetAttributes($cursor) -band [IO.FileAttributes]::ReparsePoint) { return $false }
            }
        }
        return $true
    } catch { return $false }
}

function Resolve-LocalUrlShortcut {
    param([string]$UrlFilePath)
    try {
        $fi = Get-Item -LiteralPath $UrlFilePath -Force -ErrorAction Stop
        if ($fi.Attributes -band [IO.FileAttributes]::ReparsePoint) { return [pscustomobject]@{ Kind = 'Skipped'; Target = $null; Reason = 'ReparsePoint' } }
        if ($fi.Length -gt 65536) { return [pscustomobject]@{ Kind = 'Skipped'; Target = $null; Reason = 'TooLarge' } }
        $raw = [IO.File]::ReadAllText($UrlFilePath)
        if ($raw -match '(?im)^\s*URL\s*=\s*(.+?)\s*$') {
            $u = $Matches[1].Trim().Trim('"')
            if ($u -match '^\\\\' -or $u -match '^file://[^/]') {
                return [pscustomobject]@{ Kind = 'RemoteUnc'; Target = $u; Reason = 'UncRejected' }
            }
            if ($u -match '^file:///(.+)$') {
                $local = [Uri]::UnescapeDataString($Matches[1]).Replace('/', '\')
                if ($local -match '^\\\\') { return [pscustomobject]@{ Kind = 'RemoteUnc'; Target = $local; Reason = 'UncRejected' } }
                if ((Test-LocalReadmePath $local) -and (Test-Path -LiteralPath $local) -and -not ((Get-Item -LiteralPath $local -Force -ErrorAction SilentlyContinue).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
                    return [pscustomobject]@{ Kind = 'LocalFile'; Target = $local; Reason = $null }
                }
                return [pscustomobject]@{ Kind = 'BrokenLocal'; Target = $local; Reason = 'TargetNotFound' }
            }
            if ($u -match '^https?://') {
                return [pscustomobject]@{ Kind = 'RemoteUrl'; Target = $u; Reason = 'OfflineOnly' }
            }
            if ($u -match '^[A-Za-z]:\\') {
                if ((Test-LocalReadmePath $u) -and (Test-Path -LiteralPath $u) -and -not ((Get-Item -LiteralPath $u -Force -ErrorAction SilentlyContinue).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
                    return [pscustomobject]@{ Kind = 'LocalFile'; Target = $u; Reason = $null }
                }
                return [pscustomobject]@{ Kind = 'BrokenLocal'; Target = $u; Reason = 'TargetNotFound' }
            }
        }
    } catch {}
    return [pscustomobject]@{ Kind = 'Invalid'; Target = $null; Reason = 'NoUrlField' }
}

function ConvertTo-StringArray {
    param($Value)
    $arr = New-Object System.Collections.ArrayList
    if ($null -ne $Value) {
        if ($Value -is [string]) {
            [void]$arr.Add($Value)
        } else {
            foreach ($x in $Value) {
                if ($null -ne $x) { [void]$arr.Add([string]$x) }
            }
        }
    }
    return ,([string[]]$arr.ToArray([string]))
}

function Map-CriticalServiceName {
    param([string]$Label)
    $clean = ([string]$Label).Trim()
    if (-not $clean) { return [pscustomobject]@{ Matched = $false; Services = [string[]]@(); Features = [string[]]@(); FirewallKeywords = [string[]]@(); CanonicalNames = [string[]]@() } }
    $svcs  = New-Object System.Collections.Generic.List[string]
    $feats = New-Object System.Collections.Generic.List[string]
    $fws   = New-Object System.Collections.Generic.List[string]
    $canon = New-Object System.Collections.Generic.List[string]
    $matched = $false

    $map = @(
        @{ Canonical = 'IIS';              Rx = '(?i)\b(iis|world\s+wide\s+web|w3svc|web\s+server|http|https|apache|nginx)\b'; Services = @('W3SVC', 'WAS'); Features = @('Web-Server'); Fw = @('http', 'https', 'iis') }
        @{ Canonical = 'FTP';              Rx = '(?i)\b(ftp|ftps|ftpsvc|filezilla)\b'; Services = @('FTPSVC'); Features = @('Web-Ftp-Server'); Fw = @('ftp') }
        @{ Canonical = 'Active Directory'; Rx = '(?i)\b(active\s+directory|ad\s*ds|domain\s+controller|ntds|kerberos|ldap)\b'; Services = @('NTDS', 'ADWS', 'Kdc', 'Netlogon', 'DFSR', 'DNS'); Features = @('AD-Domain-Services'); Fw = @('ad', 'ldap', 'kerberos', 'dns') }
        @{ Canonical = 'AD CS';            Rx = '(?i)\b(ad\s*cs|certificate\s+services|certsvc)\b'; Services = @('CertSvc'); Features = @('AD-Certificate'); Fw = @('adcs') }
        @{ Canonical = 'DNS';              Rx = '(?i)\b(dns|domain\s+name\s+system)\b'; Services = @('DNS'); Features = @('DNS'); Fw = @('dns') }
        @{ Canonical = 'DHCP';             Rx = '(?i)\b(dhcp|dhcpserver)\b'; Services = @('DHCPServer'); Features = @('DHCP'); Fw = @('dhcp') }
        @{ Canonical = 'RDP';              Rx = '(?i)\b(rdp|remote\s+desktop|terminal\s+services|termservice)\b'; Services = @('TermService', 'SessionEnv', 'UmRdpService'); Features = @(); Fw = @('rdp') }
        @{ Canonical = 'OpenSSH';          Rx = '(?i)\b(openssh|ssh|sshd|sftp)\b'; Services = @('sshd'); Features = @(); Fw = @('ssh') }
        @{ Canonical = 'SMB';              Rx = '(?i)\b(smb|file\s+sharing|file\s+server|lanmanserver|samba|cifs)\b'; Services = @('LanmanServer', 'LanmanWorkstation'); Features = @(); Fw = @('smb') }
        @{ Canonical = 'WinRM';            Rx = '(?i)\b(winrm|powershell\s+remoting|ws-man)\b'; Services = @('WinRM'); Features = @(); Fw = @('winrm') }
        @{ Canonical = 'Print Spooler';    Rx = '(?i)\b(print\s+spooler|print\s+server|printing|spooler)\b'; Services = @('Spooler'); Features = @(); Fw = @('print') }
        @{ Canonical = 'SQL Server';       Rx = '(?i)\b(sql\s+server|mssql|mssqlserver|mysql|mariadb|postgres)\b'; Services = @('MSSQLSERVER', 'SQLSERVERAGENT'); Features = @(); Fw = @('sql') }
        @{ Canonical = 'SNMP';             Rx = '(?i)\b(snmp)\b'; Services = @('SNMP'); Features = @('SNMP-Service'); Fw = @('snmp') }
        @{ Canonical = 'WebDAV';           Rx = '(?i)\b(webdav|webclient)\b'; Services = @('WebClient', 'W3SVC'); Features = @('Web-DAV-Publishing'); Fw = @('http', 'https') }
        @{ Canonical = 'Telnet';           Rx = '(?i)\b(telnet)\b'; Services = @('TlntSvr'); Features = @('Telnet-Client'); Fw = @('telnet') }
        @{ Canonical = 'TFTP';             Rx = '(?i)\b(tftp)\b'; Services = @(); Features = @('TFTP-Client'); Fw = @('tftp') }
        @{ Canonical = 'Simple TCP/IP';    Rx = '(?i)\b(simple\s+tcp/ip|simptcp)\b'; Services = @('simptcp'); Features = @('Simple-TCPIP'); Fw = @() }
        @{ Canonical = 'SMTP';             Rx = '(?i)\b(smtp|mail\s+server|smtpsvc)\b'; Services = @('SMTPSVC'); Features = @('SMTP-Server'); Fw = @('smtp') }
        @{ Canonical = 'Remote Registry';  Rx = '(?i)\b(remote\s+registry|remoteregistry)\b'; Services = @('RemoteRegistry'); Features = @(); Fw = @() }
        @{ Canonical = 'Windows Update';   Rx = '(?i)\b(windows\s+update|wuauserv)\b'; Services = @('wuauserv', 'UsoSvc', 'BITS'); Features = @(); Fw = @() }
    )
    foreach ($entry in $map) {
        if ($clean -match $entry.Rx) {
            $matched = $true
            if (-not $canon.Contains($entry.Canonical)) { $canon.Add($entry.Canonical) }
            foreach ($s in $entry.Services) { if (-not $svcs.Contains($s)) { $svcs.Add($s) } }
            foreach ($f in $entry.Features) { if (-not $feats.Contains($f)) { $feats.Add($f) } }
            foreach ($k in $entry.Fw)       { if (-not $fws.Contains($k))   { $fws.Add($k) } }
        }
    }
    return [pscustomobject]@{
        Matched          = $matched
        Services         = [string[]]$svcs.ToArray()
        Features         = [string[]]$feats.ToArray()
        FirewallKeywords = [string[]]$fws.ToArray()
        CanonicalNames   = [string[]]$canon.ToArray()
    }
}

function Resolve-ReadmePrimaryStatus {
    param([string[]]$Flags)
    $f = @($Flags)
    if ($f -contains 'README_ERROR' -or $f -contains 'README_FORMAT' -or $f -contains 'README_REMOTE_URL') { return 'README_ERROR' }
    if ($f -contains 'README_SKIPPED')   { return 'README_SKIPPED' }
    if ($f -contains 'README_MISSING')   { return 'README_MISSING' }
    if ($f -contains 'README_CONFLICT')  { return 'README_CONFLICT' }
    if ($f -contains 'README_AMBIGUOUS') { return 'README_AMBIGUOUS' }
    if ($f -contains 'README_PARTIAL' -or $f -contains 'README_SECTION') { return 'README_PARTIAL' }
    return 'README_OK'
}

function ConvertTo-ReadmeContractObject {
    param($ReadmeObj)
    if (-not $ReadmeObj) { return $null }
    $st = if ($ReadmeObj.PSObject.Properties['status'] -and $ReadmeObj.status) { $ReadmeObj.status } else { Resolve-ReadmePrimaryStatus -Flags (ConvertTo-StringArray $ReadmeObj.statusFlags) }
    $candsRaw = if ($ReadmeObj.PSObject.Properties['candidates'] -and $null -ne $ReadmeObj.candidates) { $ReadmeObj.candidates } elseif ($ReadmeObj.source) { @($ReadmeObj.source) } else { @() }
    return [ordered]@{
        Status                = $st
        Path                  = $ReadmeObj.source
        Candidates            = (ConvertTo-StringArray $candsRaw)
        AuthorizedAdmins      = (ConvertTo-StringArray $ReadmeObj.admins)
        AuthorizedUsers       = (ConvertTo-StringArray $ReadmeObj.users)
        CriticalServices      = (ConvertTo-StringArray $ReadmeObj.criticalServices)
        ServiceNames          = (ConvertTo-StringArray $ReadmeObj.mappedServices)
        ProtectedFeatures     = (ConvertTo-StringArray $ReadmeObj.protectedFeatures)
        UnrecognizedServices  = (ConvertTo-StringArray $ReadmeObj.unrecognizedServices)
        FirewallKeywords      = (ConvertTo-StringArray $ReadmeObj.firewallKeywords)
        PasswordLinesRedacted = [int]$ReadmeObj.passwordLinesRedacted
        Notes                 = (ConvertTo-StringArray $ReadmeObj.warnings)
        You                   = $ReadmeObj.you
        StatusFlags           = (ConvertTo-StringArray $ReadmeObj.statusFlags)
        SchemaVersion         = 1
    }
}

function Import-ScenarioReadme {
    param(
        [Parameter(Mandatory)][string]$Content,
        [string]$SourcePath = '(memory)',
        [switch]$IsHtml
    )
    $text = if ($IsHtml -or $SourcePath -match '\.(?i)html?$' -or $Content -match '(?i)<(html|body|pre|div|p|ul|ol|li|h[1-6]|table)\b') {
        Convert-HtmlToPlainText -RawText $Content
    } else {
        ($Content -replace "`r`n", "`n" -replace "`r", "`n")
    }

    # Tag (you) before stripping parenthetical comments (including multi-line comments like "carol (Hey...\n...)")
    $text = [regex]::Replace($text, '(?i)\(\s*you\s*\)', ' __YOU_MARKER__ ')
    $text = [regex]::Replace($text, '\([^()]*\)', '')
    $text = [regex]::Replace($text, '\([^()]*\)', '')
    # Handle any unclosed multi-line comment starting with "(" on a user line up to a closing ")" later
    $text = [regex]::Replace($text, '(?s)\([^)]*\)', '')

    $admins       = New-Object System.Collections.Generic.List[string]
    $users        = New-Object System.Collections.Generic.List[string]
    $critServices = New-Object System.Collections.Generic.List[string]
    $mappedSvcs   = New-Object System.Collections.Generic.List[string]
    $protFeats    = New-Object System.Collections.Generic.List[string]
    $fwKeywords   = New-Object System.Collections.Generic.List[string]
    $unrecSvcs    = New-Object System.Collections.Generic.List[string]
    $flags        = New-Object System.Collections.Generic.List[string]
    $warnings     = New-Object System.Collections.Generic.List[string]
    $youUser      = $null
    $pwdRedacted  = 0

    $seenAdminSec   = $false; $emptyAdminSec = $false
    $seenUserSec    = $false; $emptyUserSec  = $false
    $seenSvcSec     = $false; $emptySvcSec   = $false
    $hasAuthText    = ($text -match '(?i)\bauthorized\b')

    $addUnique = {
        param($list, [string]$val)
        foreach ($existing in $list) { if ($existing -ieq $val) { return } }
        $list.Add($val)
    }

    # Regex patterns (pure 7-bit ASCII source; \p{L}\p{N} supports Unicode names natively in .NET)
    $barePwdRx     = '(?i)^(password|pass|pwd|passphrase)\s*[:=]\s*$'
    $leadPwdRx     = '(?i)^(password|pass|pwd|passphrase)\s*[:=]'
    $inlinePwdRx   = '(?i)(?:^|[\s\-\|:;,])(password|pass|pwd|passphrase)\s*[:=]'
    $stripPwdRx    = '(?i)[\s\-\|:;,]*\b(password|pass|pwd|passphrase)\s*[:=].*$'
    $adminHdrRx    = '(?i)^(?:\[\s*(?:authorized\s+)?(?:domain\s+|local\s+)?admin(?:istrator)?s?\s*\]|(?:authorized\s+)?(?:domain\s+|local\s+)?admin(?:istrator)?s?\s*:?)$'
    $userHdrRx     = '(?i)^(?:\[\s*(?:authorized\s+)?(?:standard\s+|regular\s+|domain\s+|local\s+)?users?\s*\]|(?:authorized\s+)?(?:standard\s+|regular\s+|domain\s+|local\s+)?users?\s*:?)$'
    $svcHdrRx      = '(?i)^(?:\[\s*(?:(?:critical|required|essential|scored)\s+)?services?\s*\]|(?:critical|required|essential|scored)\s+services?\s*:?)$'
    $otherHdrRx    = '(?i)^(?:\[\s*(?:forensic|scenario|competition|scoring|guidelines|prohibited|software|notes?|readme|overview|instructions?|background|rules?|security\s+policy|tasks?)\b[^\]]*\]|(?:forensic|scenario|competition|scoring|guidelines|prohibited|software|notes?|readme|overview|instructions?|background|rules?|security\s+policy|tasks?)\b.*:?)$'
    $negatedSvcRx  = '(?i)\b(not\s+required|not\s+needed|no\s+longer\s+(?:needed|required)|must\s+not\s+(?:run|be\s+running|be\s+enabled)|do\s+not\s+(?:run|enable|need|keep)|should\s+be\s+(?:disabled|stopped|removed)|unnecessary|prohibited|disabled\s+by\s+policy)\b'
    $proseReqRx    = '(?i)\b(must\s+(?:keep|remain|stay|run|have|be\s+running|not\s+(?:stop|disable|remove))|required\s+to\s+(?:run|stay|remain|keep)|critical\s+service|needs?\s+to\s+(?:stay|remain|be)\s+(?:running|enabled|up|online))\b'
    $validUserRx   = '^(?:[\p{L}\p{N}][\p{L}\p{N}._-]{0,63}\\[\p{L}\p{N}][\p{L}\p{N}._-]{0,63}|[\p{L}\p{N}][\p{L}\p{N}._-]{0,63}(?:@[\p{L}\p{N}._-]{1,128})?)$'

    $section = ''
    $skipNextPasswordLine = $false
    foreach ($rawLine in ($text -split "`n")) {
        $line = $rawLine.Trim()
        if (-not $line) { continue }
        $hdrLine = ($line -replace '^[#>\-\*\u2022]+\s*', '').Trim()
        if (-not $hdrLine) { continue }

        # Detect headers first so a section boundary always clears pending split-password skip
        $isUmbrellaHdr = ($hdrLine -match '(?i)^authorized\s+administrators?\s+(and|&)\s+(standard\s+)?users?\s*:?$')
        $isAdminHdr    = ($hdrLine -match $adminHdrRx)
        $isUserHdr     = ($hdrLine -match $userHdrRx)
        $isSvcHdr      = ($hdrLine -match $svcHdrRx)
        $isOtherHdr    = ($hdrLine -match $otherHdrRx)
        if ($isUmbrellaHdr -or $isAdminHdr -or $isUserHdr -or $isSvcHdr -or $isOtherHdr) {
            $skipNextPasswordLine = $false
            if ($isUmbrellaHdr) { $section = ''; continue }
            if ($isAdminHdr)    { $section = 'admins'; $seenAdminSec = $true; continue }
            if ($isUserHdr)     { $section = 'users'; $seenUserSec = $true; continue }
            if ($isSvcHdr)      { $section = 'services'; $seenSvcSec = $true; continue }
            $section = ''; continue
        }

        # Split-line password value immediately following bare "Password:" / "Pass:" line
        if ($skipNextPasswordLine) {
            $skipNextPasswordLine = $false
            continue
        }

        # Bare password label line ("Password:" with value on next line)
        if ($hdrLine -match $barePwdRx) {
            $pwdRedacted++
            $skipNextPasswordLine = $true
            continue
        }

        # Leading password line ("password: ...") is ALWAYS dropped before any processing or logging
        if ($hdrLine -match $leadPwdRx) {
            $pwdRedacted++
            continue
        }

        # Prose outside explicit sections: extract positive required services (never negated, never passwords)
        if (-not $section) {
            if ($line -match $inlinePwdRx) { $pwdRedacted++; continue }
            if (($line -match $proseReqRx) -and ($line -notmatch $negatedSvcRx)) {
                $pm = Map-CriticalServiceName -Label $line
                if ($pm.Matched) {
                    $seenSvcSec = $true
                    foreach ($cn in $pm.CanonicalNames)   { & $addUnique $critServices $cn }
                    foreach ($ms in $pm.Services)         { & $addUnique $mappedSvcs $ms }
                    foreach ($mf in $pm.Features)         { & $addUnique $protFeats  $mf }
                    foreach ($fk in $pm.FirewallKeywords) { & $addUnique $fwKeywords $fk }
                }
            }
            continue
        }

        # Handle "None" / "N/A" inside a section
        if ($hdrLine -match '(?i)^(none|n/a|none\s+listed|no\s+critical\s+services)\.?$') {
            if ($section -eq 'admins')   { $emptyAdminSec = $true }
            if ($section -eq 'users')    { $emptyUserSec  = $true }
            if ($section -eq 'services') { $emptySvcSec   = $true }
            continue
        }

        if ($section -eq 'admins' -or $section -eq 'users') {
            $itemLine = ($line -replace '^[\-\*\+]\s+', '' -replace '^\d+[\.\)]\s+', '').Trim()
            # Drop any inline password fragment AND any separator before it ("orbit.reader - password: ...")
            if ($itemLine -match $inlinePwdRx) {
                $pwdRedacted++
                $itemLine = [regex]::Replace($itemLine, $stripPwdRx, '').Trim()
                $itemLine = ($itemLine -replace '[\s\-\|:;,]+$', '').Trim()
            }
            $isYou = ($itemLine -match '__YOU_MARKER__')
            $itemLine = ($itemLine -replace '__YOU_MARKER__', '').Trim()
            # Drop leftover unclosed parenthetical fragment and trailing separators
            $itemLine = [regex]::Replace($itemLine, '\(.*$', '').Trim()
            $itemLine = ($itemLine -replace '[\s\-\|:;,]+$', '').Trim()
            if (-not $itemLine) { continue }
            # Support login-first tables (tab separated)
            $firstCol = ($itemLine -split "`t")[0].Trim()
            if (-not $firstCol) { continue }
            # Reject obvious prose or header lines inside user lists
            if ($firstCol -match '^(?i)(username|user\s*name|account|login|logon\s*name|name|role)$') { continue }
            if ($firstCol -match $validUserRx) {
                if ($isYou) { $youUser = $firstCol }
                if ($section -eq 'admins') { & $addUnique $admins $firstCol }
                else { & $addUnique $users $firstCol }
            } else {
                & $addUnique $flags 'README_AMBIGUOUS'
                & $addUnique $warnings "Ambiguous entry in $section section (verify manually): '$firstCol'"
            }
        } elseif ($section -eq 'services') {
            $svcLine = ($line -replace '^[\-\*\+]\s+', '' -replace '^\d+[\.\)]\s+', '' -replace '__YOU_MARKER__', '').Trim()
            if (-not $svcLine -or $svcLine -match '^(?i)(service|service\s*name|description)$') { continue }
            # Never emit inline password markers or secrets in CriticalServices, UnrecognizedServices, or Notes
            $hadInlinePwd = $false
            if ($svcLine -match $inlinePwdRx) {
                $hadInlinePwd = $true
                $pwdRedacted++
                $svcLine = [regex]::Replace($svcLine, $stripPwdRx, '').Trim()
                $svcLine = ($svcLine -replace '[\s\-\|:;,]+$', '').Trim()
                if (-not $svcLine) { continue }
            }
            # Ignore negated service statements (e.g. "DNS is not required")
            if ($svcLine -match $negatedSvcRx) { continue }
            $m = Map-CriticalServiceName -Label $svcLine
            if ($m.Matched) {
                if ($hadInlinePwd) {
                    foreach ($cn in $m.CanonicalNames) { & $addUnique $critServices $cn }
                } else {
                    & $addUnique $critServices $svcLine
                }
                foreach ($ms in $m.Services)         { & $addUnique $mappedSvcs $ms }
                foreach ($mf in $m.Features)         { & $addUnique $protFeats  $mf }
                foreach ($fk in $m.FirewallKeywords) { & $addUnique $fwKeywords $fk }
            } elseif (-not $hadInlinePwd) {
                & $addUnique $critServices $svcLine
                & $addUnique $unrecSvcs $svcLine
                & $addUnique $flags 'README_PARTIAL'
                & $addUnique $warnings "Unrecognized critical service '$svcLine' - verify manually before stopping services"
            }
        }
    }

    # Check admin/user overlap (compare both full qualified names and short names)
    foreach ($a in $admins) {
        $aShort = ($a -split '\\')[-1] -replace '@.*$', ''
        foreach ($u in $users) {
            $uShort = ($u -split '\\')[-1] -replace '@.*$', ''
            if ($a -ieq $u -or $aShort -ieq $uShort) {
                & $addUnique $flags 'README_AMBIGUOUS'
                & $addUnique $warnings "User '$a' appears in both Authorized Administrators and Authorized Users - withholding automatic account diff"
            }
        }
    }

    if (-not $seenAdminSec) { & $addUnique $flags 'README_SECTION'; & $addUnique $warnings 'Authorized Administrators section not found in README' }
    if (-not $seenUserSec)  { & $addUnique $flags 'README_SECTION'; & $addUnique $warnings 'Authorized Users section not found in README' }
    if (-not $seenSvcSec)   { & $addUnique $flags 'README_SECTION'; & $addUnique $warnings 'Critical Services: none found in README (verify scenario text manually)' }

    $primaryStatus = Resolve-ReadmePrimaryStatus -Flags ([string[]]$flags.ToArray())
    return [pscustomobject]@{
        schemaVersion         = 1
        status                = $primaryStatus
        source                = $SourcePath
        candidates            = [string[]]@($SourcePath)
        you                   = $youUser
        admins                = [string[]]$admins.ToArray()
        users                 = [string[]]$users.ToArray()
        criticalServices      = [string[]]$critServices.ToArray()
        mappedServices        = [string[]]$mappedSvcs.ToArray()
        protectedFeatures     = [string[]]$protFeats.ToArray()
        firewallKeywords      = [string[]]$fwKeywords.ToArray()
        unrecognizedServices  = [string[]]$unrecSvcs.ToArray()
        passwordLinesRedacted = $pwdRedacted
        statusFlags           = [string[]]$flags.ToArray()
        warnings              = [string[]]$warnings.ToArray()
        explicitEmptyAdmins   = $emptyAdminSec
        explicitEmptyUsers    = $emptyUserSec
        explicitEmptyServices = $emptySvcSec
        hasAuthorizedText     = $hasAuthText
        conflictCategories    = [string[]]@()
        remoteUrls            = [string[]]@()
    }
}

function Find-ScenarioReadme {
    param(
        [string]$ExplicitPath,
        [switch]$DisableAutoDiscovery,
        [string[]]$SearchRoots
    )
    $maxFiles = 32
    $maxBytes = 2097152
    $remoteUrls = New-Object System.Collections.Generic.List[string]
    $candidateFiles = New-Object System.Collections.Generic.List[string]
    $seenPaths = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)

    $addFileCandidate = {
        param([string]$fp)
        if (-not $fp -or $candidateFiles.Count -ge $maxFiles) { return }
        if (-not (Test-Path -LiteralPath $fp -PathType Leaf)) { return }
        $fi = Get-Item -LiteralPath $fp -Force -ErrorAction SilentlyContinue
        if (-not $fi -or ($fi.Attributes -band [IO.FileAttributes]::ReparsePoint)) { return }
        $full = $fi.FullName
        if ($full -match '\.(?i)url$') {
            $res = Resolve-LocalUrlShortcut -UrlFilePath $full
            if ($res.Kind -eq 'LocalFile' -and $res.Target) {
                $tfi = Get-Item -LiteralPath $res.Target -Force -ErrorAction SilentlyContinue
                if ($tfi -and -not ($tfi.Attributes -band [IO.FileAttributes]::ReparsePoint) -and $tfi.Length -le $maxBytes) {
                    if ($seenPaths.Add($tfi.FullName)) { $candidateFiles.Add($tfi.FullName) }
                }
            } elseif ($res.Kind -eq 'RemoteUrl' -and $res.Target) {
                if (-not $remoteUrls.Contains($res.Target)) { $remoteUrls.Add($res.Target) }
            }
            return
        }
        if ($full -notmatch '\.(?i)(html?|txt|md)$') { return }
        if ($fi.Length -le 0 -or $fi.Length -gt $maxBytes) { return }
        if ($seenPaths.Add($full)) { $candidateFiles.Add($full) }
    }

    if ($DisableAutoDiscovery -and -not $ExplicitPath) {
        return [pscustomobject]@{
            schemaVersion = 1; status = 'README_SKIPPED'; source = $null; candidates = @(); you = $null; admins = @(); users = @()
            criticalServices = @(); mappedServices = @(); protectedFeatures = @(); firewallKeywords = @(); unrecognizedServices = @()
            passwordLinesRedacted = 0; statusFlags = @('README_SKIPPED'); warnings = @('README auto-discovery disabled (-NoReadme)')
            conflictCategories = @(); remoteUrls = @(); explicitEmptyAdmins = $false; explicitEmptyUsers = $false; explicitEmptyServices = $false; hasAuthorizedText = $false
        }
    }

    if ($ExplicitPath) {
        if ($ExplicitPath -match '^\\\\' -or -not (Test-LocalReadmePath $ExplicitPath)) {
            return [pscustomobject]@{
                schemaVersion = 1; status = 'README_ERROR'; source = $ExplicitPath; candidates = @(); you = $null; admins = @(); users = @()
                criticalServices = @(); mappedServices = @(); protectedFeatures = @(); firewallKeywords = @(); unrecognizedServices = @()
                passwordLinesRedacted = 0; statusFlags = @('README_ERROR'); warnings = @("Remote or UNC paths are rejected for offline safety: $ExplicitPath")
                conflictCategories = @(); remoteUrls = @(); explicitEmptyAdmins = $false; explicitEmptyUsers = $false; explicitEmptyServices = $false; hasAuthorizedText = $false
            }
        }
        if (-not (Test-Path -LiteralPath $ExplicitPath -PathType Leaf)) {
            return [pscustomobject]@{
                schemaVersion = 1; status = 'README_MISSING'; source = $ExplicitPath; candidates = @(); you = $null; admins = @(); users = @()
                criticalServices = @(); mappedServices = @(); protectedFeatures = @(); firewallKeywords = @(); unrecognizedServices = @()
                passwordLinesRedacted = 0; statusFlags = @('README_MISSING'); warnings = @("Specified -ReadmePath not found: $ExplicitPath")
                conflictCategories = @(); remoteUrls = @(); explicitEmptyAdmins = $false; explicitEmptyUsers = $false; explicitEmptyServices = $false; hasAuthorizedText = $false
            }
        }
        & $addFileCandidate $ExplicitPath
    } else {
        $roots = if ($SearchRoots -and $SearchRoots.Count -gt 0) {
            $SearchRoots
        } else {
            $rList = New-Object System.Collections.Generic.List[string]
            foreach ($d in @(
                [Environment]::GetFolderPath('Desktop'),
                'C:\Users\Public\Desktop',
                [Environment]::GetFolderPath('MyDocuments'),
                'C:\aeacus',
                'C:\CyberPatriot',
                $PSScriptRoot
            )) { if ($d -and (Test-LocalReadmePath $d) -and (Test-Path -LiteralPath $d -PathType Container)) { $rList.Add($d) } }
            foreach ($uDir in @(Get-ChildItem 'C:\Users' -Directory -ErrorAction SilentlyContinue | Select-Object -First 40)) {
                $ud = Join-Path $uDir.FullName 'Desktop'
                if ((Test-LocalReadmePath $ud) -and (Test-Path -LiteralPath $ud -PathType Container)) { $rList.Add($ud) }
            }
            @($rList | Select-Object -Unique)
        }
        foreach ($rt in $roots) {
            if (-not (Test-LocalReadmePath $rt)) { continue }
            if ($candidateFiles.Count -ge $maxFiles) { break }
            $isScoringDir = ($rt -match '(?i)\\(aeacus|CyberPatriot)$')
            foreach ($f in @(Get-ChildItem -LiteralPath $rt -File -ErrorAction SilentlyContinue | Select-Object -First 64)) {
                if ($candidateFiles.Count -ge $maxFiles) { break }
                if ($f.Name -match '(?i)read[\s._-]*me.*\.(html?|txt|md|url)$' -or ($isScoringDir -and $f.Name -match '(?i)\.(html?|txt|url)$')) {
                    & $addFileCandidate $f.FullName
                }
            }
        }
    }

    $parsedList = New-Object System.Collections.Generic.List[object]
    foreach ($cf in $candidateFiles) {
        try {
            $rawTxt = [IO.File]::ReadAllText($cf, [Text.Encoding]::UTF8)
            $pr = Import-ScenarioReadme -Content $rawTxt -SourcePath $cf
            if ($ExplicitPath -or $pr.hasAuthorizedText -or $pr.admins.Count -gt 0 -or $pr.users.Count -gt 0 -or $pr.criticalServices.Count -gt 0) {
                $parsedList.Add($pr)
            }
        } catch {}
    }

    if ($parsedList.Count -eq 0) {
        $fl = New-Object System.Collections.Generic.List[string]
        $wn = New-Object System.Collections.Generic.List[string]
        if ($remoteUrls.Count -gt 0) {
            $fl.Add('README_REMOTE_URL')
            $wn.Add("Found web-only README shortcut ($($remoteUrls -join ', ')). This script stays strictly offline: open the link in a browser, save the page locally as HTML (Ctrl+S), and re-run with -ReadmePath <saved.html>.")
        } elseif ($ExplicitPath) {
            $fl.Add('README_ERROR')
            $fl.Add('README_FORMAT')
            $wn.Add("File at -ReadmePath could not be parsed as a supported local text/HTML README (or exceeded 2 MiB / was a symlink): $ExplicitPath")
        } else {
            $fl.Add('README_MISSING')
            $wn.Add('No local competition/deployment README found; continuing with standard Windows Server 2022 checks.')
        }
        $pSt = Resolve-ReadmePrimaryStatus -Flags ([string[]]$fl.ToArray())
        return [pscustomobject]@{
            schemaVersion = 1; status = $pSt; source = $ExplicitPath; candidates = [string[]]$candidateFiles.ToArray(); you = $null; admins = [string[]]@(); users = [string[]]@()
            criticalServices = [string[]]@(); mappedServices = [string[]]@(); protectedFeatures = [string[]]@(); firewallKeywords = [string[]]@(); unrecognizedServices = [string[]]@()
            passwordLinesRedacted = 0; statusFlags = [string[]]$fl.ToArray(); warnings = [string[]]$wn.ToArray()
            conflictCategories = [string[]]@(); remoteUrls = [string[]]$remoteUrls.ToArray(); explicitEmptyAdmins = $false; explicitEmptyUsers = $false; explicitEmptyServices = $false; hasAuthorizedText = $false
        }
    }

    if ($parsedList.Count -eq 1) {
        $one = $parsedList[0]
        $one.remoteUrls = [string[]]$remoteUrls.ToArray()
        $one.candidates = [string[]]$candidateFiles.ToArray()
        return $one
    }

    # Multiple valid README candidates: check agreement per category and fail closed on conflicts
    $normSet = { param($arr) (@($arr | ForEach-Object { $_.ToLowerInvariant() } | Sort-Object -Unique) -join '|') }
    $base = $parsedList[0]
    $conflicts = New-Object System.Collections.Generic.List[string]
    $allSources = @($parsedList | ForEach-Object { $_.source })
    $admSigs = @($parsedList | ForEach-Object { & $normSet $_.admins } | Select-Object -Unique)
    $usrSigs = @($parsedList | ForEach-Object { & $normSet $_.users } | Select-Object -Unique)
    $svcSigs = @($parsedList | ForEach-Object { & $normSet $_.criticalServices } | Select-Object -Unique)
    if ($admSigs.Count -gt 1) { $conflicts.Add('admins') }
    if ($usrSigs.Count -gt 1) { $conflicts.Add('users') }
    if ($svcSigs.Count -gt 1) { $conflicts.Add('services') }

    $fl2 = New-Object System.Collections.Generic.List[string]
    foreach ($f in $base.statusFlags) { $fl2.Add($f) }
    $wn2 = New-Object System.Collections.Generic.List[string]
    foreach ($w in $base.warnings) { $wn2.Add($w) }
    if ($conflicts.Count -gt 0) {
        if (-not $fl2.Contains('README_CONFLICT')) { $fl2.Add('README_CONFLICT') }
        $wn2.Add("Multiple local README files disagree on [$($conflicts -join ', ')] ($($allSources -join '; ')). Withholding automatic comparisons for conflicting categories; pass -ReadmePath to select one.")
    }
    $totPwd = 0; foreach ($prItem in $parsedList) { $totPwd += [int]$prItem.passwordLinesRedacted }
    $pSt2 = Resolve-ReadmePrimaryStatus -Flags @($fl2)
    return [pscustomobject]@{
        schemaVersion         = 1
        status                = $pSt2
        source                = ($allSources -join '; ')
        candidates            = @($allSources)
        you                   = if ($conflicts.Contains('admins') -or $conflicts.Contains('users')) { $null } else { $base.you }
        admins                = if ($conflicts.Contains('admins'))   { @() } else { @($base.admins) }
        users                 = if ($conflicts.Contains('users'))    { @() } else { @($base.users) }
        criticalServices      = if ($conflicts.Contains('services')) { @() } else { @($base.criticalServices) }
        mappedServices        = if ($conflicts.Contains('services')) { @() } else { @($base.mappedServices) }
        protectedFeatures     = if ($conflicts.Contains('services')) { @() } else { @($base.protectedFeatures) }
        firewallKeywords      = if ($conflicts.Contains('services')) { @() } else { @($base.firewallKeywords) }
        unrecognizedServices  = if ($conflicts.Contains('services')) { @() } else { @($base.unrecognizedServices) }
        passwordLinesRedacted = $totPwd
        statusFlags           = @($fl2)
        warnings              = @($wn2)
        explicitEmptyAdmins   = $base.explicitEmptyAdmins
        explicitEmptyUsers    = $base.explicitEmptyUsers
        explicitEmptyServices = $base.explicitEmptyServices
        hasAuthorizedText     = $true
        conflictCategories    = @($conflicts)
        remoteUrls            = @($remoteUrls)
    }
}

function Test-PossibleRename {
    param([string]$AccountA, [string]$AccountB)
    $tA = @(([string]$AccountA).ToLowerInvariant() -split '[._-]' | Where-Object { $_.Length -ge 4 })
    $tB = @(([string]$AccountB).ToLowerInvariant() -split '[._-]' | Where-Object { $_.Length -ge 4 })
    foreach ($x in $tA) {
        if ($tB -contains $x) { return $true }
    }
    return $false
}

function Register-ProtectedServicesFromReadme {
    param($ReadmeObj, [string[]]$ExtraCritical)
    if ($ReadmeObj) {
        foreach ($s in @($ReadmeObj.mappedServices))    { if ($s) { [void]$script:ProtectedServices.Add($s) } }
        foreach ($f in @($ReadmeObj.protectedFeatures)) { if ($f) { [void]$script:ProtectedFeatures.Add($f) } }
        if ($ReadmeObj.source -and $ReadmeObj.statusFlags -notcontains 'README_MISSING' -and $ReadmeObj.statusFlags -notcontains 'README_SKIPPED') {
            $script:engineRx     = $script:ScoringPathRx
            $script:engineUserRx = $script:ScoringUserRx
        }
    }
    foreach ($rawSvc in @($ExtraCritical)) {
        if (-not $rawSvc) { continue }
        $m = Map-CriticalServiceName -Label $rawSvc
        if ($m.Matched) {
            foreach ($s in $m.Services) { [void]$script:ProtectedServices.Add($s) }
            foreach ($f in $m.Features) { [void]$script:ProtectedFeatures.Add($f) }
        } else {
            [void]$script:ProtectedServices.Add($rawSvc.Trim())
        }
    }
    if ($ExportReadmeJson -and $ReadmeObj) {
        try {
            $exportObj = ConvertTo-ReadmeContractObject -ReadmeObj $ReadmeObj
            $exportObj | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $ExportReadmeJson -Encoding UTF8
            if (-not $ParseReadmeOnly) { Write-Log "  [INFO] README: Exported parsed JSON to $ExportReadmeJson" 'Cyan' }
        } catch {
            if (-not $ParseReadmeOnly) { Write-Log "  [WARN] README: Could not export JSON to $ExportReadmeJson - $($_.Exception.Message)" 'Yellow' }
        }
    }
}

function Invoke-ReadmeAudit {
    param($ReadmeObj)
    if (-not $ReadmeObj) { return }
    if ($ReadmeObj.status -eq 'README_SKIPPED' -or $ReadmeObj.statusFlags -contains 'README_SKIPPED') {
        Add-AuditResult 'INFO' 'README' 'Auto-discovery skipped (-NoReadme)'
        return
    }
    Add-AuditResult 'INFO' 'README' ("README_STATUS: {0}  SOURCE: {1}" -f $ReadmeObj.status, $(if ($ReadmeObj.source) { $ReadmeObj.source } else { '(none)' }))
    foreach ($w in @($ReadmeObj.warnings)) { Add-AuditResult 'WARN' 'README' $w }
    if ($ReadmeObj.status -in 'README_MISSING', 'README_ERROR' -or $ReadmeObj.statusFlags -contains 'README_REMOTE_URL' -or $ReadmeObj.statusFlags -contains 'README_FORMAT') { return }

    if ($ReadmeObj.you) { Add-AuditResult 'INFO' 'README' "README_YOU (protected operator): $($ReadmeObj.you)" }
    Add-AuditResult 'INFO' 'README' ("README_ADMINS ({0}): {1}" -f $ReadmeObj.admins.Count, $(if ($ReadmeObj.admins.Count) { $ReadmeObj.admins -join ', ' } else { '(none)' }))
    Add-AuditResult 'INFO' 'README' ("README_USERS ({0}): {1}" -f $ReadmeObj.users.Count, $(if ($ReadmeObj.users.Count) { $ReadmeObj.users -join ', ' } else { '(none)' }))
    Add-AuditResult 'INFO' 'README' ("README_SERVICES ({0}): {1}" -f $ReadmeObj.criticalServices.Count, $(if ($ReadmeObj.criticalServices.Count) { $ReadmeObj.criticalServices -join ', ' } else { 'none found' }))

    # Critical Services status check
    if ($ReadmeObj.conflictCategories -notcontains 'services') {
        foreach ($ms in @($ReadmeObj.mappedServices)) {
            $svc = Get-Service -Name $ms -ErrorAction SilentlyContinue
            if (-not $svc) { Add-AuditResult 'FAIL' 'README/Service' "Critical service '$ms' is NOT installed" }
            elseif ($svc.Status -ne 'Running' -or $svc.StartType -eq 'Disabled') { Add-AuditResult 'FAIL' 'README/Service' "Critical service '$ms' is $($svc.Status)/$($svc.StartType) (expected Running)" }
            else { Add-AuditResult 'PASS' 'README/Service' "Critical service '$ms' is Running ($($svc.StartType))" }
        }
    }

    # Account comparison (report-only - NEVER auto-deletes or resets passwords)
    if ($ReadmeObj.status -eq 'README_AMBIGUOUS' -or $ReadmeObj.statusFlags -contains 'README_AMBIGUOUS') {
        Add-AuditResult 'WARN' 'README/Account' 'Withholding automatic account comparison because README account list is ambiguous (review manually)'
        return
    }
    $canCompareAdmins = ($ReadmeObj.conflictCategories -notcontains 'admins') -and ($ReadmeObj.admins.Count -gt 0 -or $ReadmeObj.explicitEmptyAdmins)
    $canCompareUsers  = ($ReadmeObj.conflictCategories -notcontains 'users')  -and ($ReadmeObj.users.Count -gt 0 -or $ReadmeObj.explicitEmptyUsers)
    if (-not $canCompareAdmins -and -not $canCompareUsers) { return }
    if ($canCompareAdmins -and -not $canCompareUsers) {
        Add-AuditResult 'INFO' 'README/Account' 'Authorized Users list is incomplete/missing; treating standard-user authorization as unknown'
    }

    $authAdmins = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    $authAll    = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($a in @($ReadmeObj.admins)) {
        [void]$authAdmins.Add($a); [void]$authAll.Add($a)
        $aShort = ($a -split '\\')[-1] -replace '@.*$', ''
        if ($aShort) { [void]$authAdmins.Add($aShort); [void]$authAll.Add($aShort) }
    }
    foreach ($u in @($ReadmeObj.users)) {
        [void]$authAll.Add($u)
        $uShort = ($u -split '\\')[-1] -replace '@.*$', ''
        if ($uShort) { [void]$authAll.Add($uShort) }
    }
    $youShort = if ($ReadmeObj.you) { ($ReadmeObj.you -split '\\')[-1] -replace '@.*$', '' } else { $null }

    $hostUsers  = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    $hostAdmins = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    $hostEnabled = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)

    if ($isDC) {
        Import-Module ActiveDirectory -ErrorAction SilentlyContinue
        if (Get-Command Get-ADUser -ErrorAction SilentlyContinue) {
            foreach ($u in @(Get-ADUser -Filter * -Properties Enabled, ObjectClass -ErrorAction SilentlyContinue)) {
                if ($u.SamAccountName -eq 'krbtgt' -or $u.SamAccountName -like '*$' -or $u.SID.Value -match '-(500|501|502|503|504)$' -or $u.ObjectClass -eq 'msDS-GroupManagedServiceAccount') { continue }
                if ($u.SamAccountName -match $script:ScoringUserRx) { Add-AuditResult 'INFO' 'README/Account' "Scoring-engine AD account '$($u.SamAccountName)' protected (excluded from unauthorized list)"; continue }
                [void]$hostUsers.Add($u.SamAccountName)
                if ($u.Enabled) { [void]$hostEnabled.Add($u.SamAccountName) }
            }
            $domSid = (Get-ADDomain -ErrorAction SilentlyContinue).DomainSID.Value
            foreach ($grpId in @('S-1-5-32-544', "$domSid-512")) {
                foreach ($gm in @(Get-ADGroupMember -Identity $grpId -ErrorAction SilentlyContinue | Where-Object { $_.objectClass -eq 'user' })) {
                    if ($gm.SID.Value -match '-(500|502)$' -or $gm.SamAccountName -match $script:ScoringUserRx) { continue }
                    [void]$hostAdmins.Add($gm.SamAccountName)
                }
            }
        }
    } elseif (Get-Command Get-LocalUser -ErrorAction SilentlyContinue) {
        foreach ($u in @(Get-LocalUser -ErrorAction SilentlyContinue)) {
            if ($u.SID.Value -match '-(500|501|503|504)$') { continue }
            if ($u.Name -match $script:ScoringUserRx) { Add-AuditResult 'INFO' 'README/Account' "Scoring-engine account '$($u.Name)' protected (excluded from unauthorized list)"; continue }
            [void]$hostUsers.Add($u.Name)
            if ($u.Enabled) { [void]$hostEnabled.Add($u.Name) }
        }
        $admGrp = Get-LocalGroup -SID 'S-1-5-32-544' -ErrorAction SilentlyContinue
        if ($admGrp) {
            foreach ($gm in @(Get-LocalGroupMember -Group $admGrp -ErrorAction SilentlyContinue | Where-Object { $_.ObjectClass -eq 'User' })) {
                $short = ($gm.Name -split '\\')[-1]
                if ($gm.SID.Value -match '-500$' -or $short -match $script:ScoringUserRx) { continue }
                [void]$hostAdmins.Add($short)
            }
        }
    }

    $unlistedUsers = New-Object System.Collections.Generic.List[string]
    $missingUsers  = New-Object System.Collections.Generic.List[string]

    if ($canCompareAdmins) {
        foreach ($ha in $hostAdmins) {
            if (-not $authAdmins.Contains($ha) -and $ha -ine $ReadmeObj.you -and (-not $youShort -or $ha -ine $youShort)) {
                Add-AuditResult 'FAIL' 'README/Admin' "UNLISTED_ADMIN: '$ha' is in Administrators but not in README Authorized Administrators (review manually)"
            }
        }
        foreach ($ra in @($ReadmeObj.admins)) {
            $raShort = ($ra -split '\\')[-1] -replace '@.*$', ''
            if (-not $hostUsers.Contains($ra) -and -not $hostUsers.Contains($raShort)) { [void]$missingUsers.Add($ra) }
            elseif (-not $hostAdmins.Contains($ra) -and -not $hostAdmins.Contains($raShort)) { Add-AuditResult 'WARN' 'README/Admin' "WRONG_GROUP: Authorized admin '$ra' is not a member of Administrators" }
        }
    }
    if ($canCompareUsers -and $canCompareAdmins) {
        foreach ($hu in $hostEnabled) {
            if (-not $authAll.Contains($hu)) { $unlistedUsers.Add($hu) }
        }
        foreach ($ru in @($ReadmeObj.admins) + @($ReadmeObj.users)) {
            $ruShort = ($ru -split '\\')[-1] -replace '@.*$', ''
            if (-not $hostUsers.Contains($ru) -and -not $hostUsers.Contains($ruShort)) { if (-not $missingUsers.Contains($ru)) { $missingUsers.Add($ru) } }
            elseif (-not $hostEnabled.Contains($ru) -and -not $hostEnabled.Contains($ruShort)) { Add-AuditResult 'WARN' 'README/Account' "DISABLED_AUTHORIZED: '$ru' is listed in README but currently disabled" }
        }
        foreach ($uu in $unlistedUsers) {
            $renameMatch = $null
            foreach ($mu in $missingUsers) { if (Test-PossibleRename -AccountA $uu -AccountB $mu) { $renameMatch = $mu; break } }
            if ($renameMatch) {
                Add-AuditResult 'WARN' 'README/Account' "POSSIBLE_RENAMED_USER: host '$uu' may be README user '$renameMatch' (review manually; never delete and recreate)"
            } else {
                Add-AuditResult 'FAIL' 'README/Account' "UNLISTED_USER: enabled account '$uu' is not listed in README (review manually)"
            }
        }
        foreach ($mu in $missingUsers) {
            $paired = $false
            foreach ($uu in $unlistedUsers) { if (Test-PossibleRename -AccountA $uu -AccountB $mu) { $paired = $true; break } }
            if (-not $paired) { Add-AuditResult 'WARN' 'README/Account' "MISSING_USER: README account '$mu' was not found on host" }
        }
    }
}

# ------------------------------------------------------------------ SERVER 2022 READ-ONLY AUDIT ENGINE
function Invoke-Server2022Audit {
    Write-Step 'WINDOWS SERVER 2022 READ-ONLY SECURITY & ROLE AUDIT (zero system changes)'
    if (-not $isAdmin) {
        Write-Log '  [WARN] Not running as Administrator - some Server checks (secedit, auditpol, TaskCache, IIS, ADCS) require elevation.' 'Yellow'
    }
    if ($script:ReadmeData) { Invoke-ReadmeAudit -ReadmeObj $script:ReadmeData }

    $instType = Get-RegValSafe 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' 'InstallationType'
    Add-AuditResult 'INFO' 'Server' "InstallType=$instType  Role=$resolvedProfile  DomainJoined=$inDomain  Build=$buildNum"

    # 1. Server Roles & Risky Server Features
    if (Get-Command Get-WindowsFeature -ErrorAction SilentlyContinue) {
        $installedFeats = @(Get-WindowsFeature -ErrorAction SilentlyContinue | Where-Object { $_.Installed })
        $roles = @($installedFeats | Where-Object { $_.FeatureType -eq 'Role' } | ForEach-Object { $_.Name })
        Add-AuditResult 'INFO' 'Roles' "Installed server roles: $(if ($roles.Count) { $roles -join ', ' } else { 'none' })"
        $riskyServerFeats = [ordered]@{
            'FS-SMB1'             = 'SMBv1 File Sharing'
            'Telnet-Client'       = 'Telnet Client'
            'TFTP-Client'         = 'TFTP Client'
            'PowerShell-V2'       = 'PowerShell 2.0 Engine'
            'Simple-TCPIP'        = 'Simple TCP/IP Services'
            'SNMP-Service'        = 'SNMP Service'
            'Web-DAV-Publishing'  = 'IIS WebDAV Publishing'
            'Web-Basic-Auth'      = 'IIS Basic Auth'
            'ADCS-Web-Enrollment' = 'AD CS Web Enrollment (ESC8 relay surface)'
            'NFS-Server'          = 'Server for NFS'
            'WINS'                = 'WINS Server'
            'MSMQ'                = 'Message Queuing (MSMQ)'
        }
        foreach ($ft in $installedFeats) {
            if ($riskyServerFeats.Contains($ft.Name)) {
                Add-AuditResult 'WARN' 'Features' "Risky/optional server feature installed: $($ft.Name) ($($riskyServerFeats[$ft.Name]))"
            }
        }
        $wdFeat = Get-WindowsFeature -Name Windows-Defender -ErrorAction SilentlyContinue
        if ($wdFeat -and -not $wdFeat.Installed) {
            Add-AuditResult 'FAIL' 'Defender' "Windows-Defender server feature is NOT installed (state: $($wdFeat.InstallState))"
        }
    }

    # 2. Core Server Posture Checks
    $LSA = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
    $SYS = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
    $LS  = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'
    $LW  = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters'
    $wl  = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'

    $postureChecks = @(
        @{ Cat = 'UAC';     Path = $SYS; Name = 'EnableLUA';                  Want = 1;   FailMsg = 'UAC Admin Approval Mode is disabled' }
        @{ Cat = 'UAC';     Path = $SYS; Name = 'ConsentPromptBehaviorUser';  Want = 0;   FailMsg = 'Standard user elevation is not auto-denied on this server' }
        @{ Cat = 'UAC';     Path = $SYS; Name = 'PromptOnSecureDesktop';      Want = 1;   FailMsg = 'UAC Secure Desktop is disabled' }
        @{ Cat = 'UAC';     Path = $SYS; Name = 'DisableCAD';                 Want = 0;   FailMsg = 'Ctrl+Alt+Del logon requirement is disabled' }
        @{ Cat = 'Creds';   Path = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest'; Name = 'UseLogonCredential'; Want = 0; FailMsg = 'WDigest plaintext credential caching is enabled' }
        @{ Cat = 'Creds';   Path = $LSA; Name = 'NoLMHash';                   Want = 1;   FailMsg = 'LM hash storage is not disabled' }
        @{ Cat = 'Creds';   Path = $LSA; Name = 'DisableDomainCreds';         Want = 1;   FailMsg = 'Network password storage (DisableDomainCreds) is not blocked' }
        @{ Cat = 'Creds';   Path = $LSA; Name = 'RestrictAnonymous';          Want = 1;   FailMsg = 'Anonymous SAM/share enumeration is allowed' }
        @{ Cat = 'Creds';   Path = $LSA; Name = 'RestrictAnonymousSAM';       Want = 1;   FailMsg = 'Anonymous SAM enumeration is allowed' }
        @{ Cat = 'Creds';   Path = $LSA; Name = 'EveryoneIncludesAnonymous';  Want = 0;   FailMsg = 'Everyone permissions apply to anonymous users' }
        @{ Cat = 'Creds';   Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer'; Name = 'AlwaysInstallElevated'; Want = 0; FailMsg = 'HKLM AlwaysInstallElevated is enabled' }
        @{ Cat = 'SMB';     Path = $LS;  Name = 'RestrictNullSessAccess';     Want = 1;   FailMsg = 'SMB server allows null session access' }
        @{ Cat = 'SMB';     Path = $LS;  Name = 'DisableCompression';         Want = 1;   FailMsg = 'SMB compression is not disabled (SMBGhost)' }
        @{ Cat = 'SMB';     Path = $LW;  Name = 'EnablePlainTextPassword';    Want = 0;   FailMsg = 'SMB client allows unencrypted passwords' }
        @{ Cat = 'Print';   Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint'; Name = 'RestrictDriverInstallationToAdministrators'; Want = 1; FailMsg = 'Non-admins can install printer drivers (PrintNightmare)' }
        @{ Cat = 'Print';   Path = 'HKLM:\SYSTEM\CurrentControlSet\Control\Print'; Name = 'RpcAuthnLevelPrivacyEnabled'; Want = 1; FailMsg = 'Print Spooler RPC privacy is disabled' }
        @{ Cat = 'Net';     Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient'; Name = 'EnableMulticast'; Want = 0; FailMsg = 'LLMNR multicast name resolution is not disabled' }
        @{ Cat = 'Net';     Path = 'HKLM:\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters'; Name = 'EnableMDNS'; Want = 0; FailMsg = 'mDNS is not disabled' }
        @{ Cat = 'Net';     Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\WinHttp'; Name = 'DisableWpad'; Want = 1; FailMsg = 'WPAD auto-proxy discovery is not disabled' }
        @{ Cat = 'Audit';   Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit'; Name = 'ProcessCreationIncludeCmdLine_Enabled'; Want = 1; FailMsg = 'Process creation command-line auditing is off' }
        @{ Cat = 'Audit';   Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging'; Name = 'EnableScriptBlockLogging'; Want = 1; FailMsg = 'PowerShell ScriptBlock logging is off' }
    )
    foreach ($c in $postureChecks) {
        $v = Get-RegValSafe $c.Path $c.Name
        if ($null -ne $v -and [string]$v -eq [string]$c.Want) { Add-AuditResult 'PASS' $c.Cat "$($c.Name) = $v" }
        elseif ($null -eq $v) { Add-AuditResult 'WARN' $c.Cat "$($c.Name) not explicitly set (recommended $($c.Want))" }
        else { Add-AuditResult 'FAIL' $c.Cat "$($c.FailMsg) (current: $v, want: $($c.Want))" }
    }
    $pplVal = Get-RegValSafe $LSA 'RunAsPPL'
    if ($pplVal -eq 1)     { Add-AuditResult 'PASS' 'Creds' 'RunAsPPL = 1 (LSA Protection enabled with UEFI lock)' }
    elseif ($pplVal -eq 2) { Add-AuditResult 'PASS' 'Creds' 'RunAsPPL = 2 (LSA Protection enabled without UEFI lock)' }
    elseif ($null -eq $pplVal) { Add-AuditResult 'WARN' 'Creds' 'RunAsPPL not explicitly set (recommended 1)' }
    else                   { Add-AuditResult 'FAIL' 'Creds' "LSA Protection (RunAsPPL) is disabled (current: $pplVal, want: 1 or 2)" }

    # IE Enhanced Security Configuration (Windows Server specific)
    foreach ($pair in @(@('{A509B1A7-37EF-4b3f-8CFC-4F3A74704073}', 'Administrators'), @('{A509B1A8-37EF-4b3f-8CFC-4F3A74704073}', 'Users'))) {
        $escVal = Get-RegValSafe "HKLM:\SOFTWARE\Microsoft\Active Setup\Installed Components\$($pair[0])" 'IsInstalled'
        if ($escVal -eq 0) { Add-AuditResult 'WARN' 'Server' "IE Enhanced Security Configuration is OFF for $($pair[1])" }
    }

    if ((Get-RegValSafe $LSA 'DisableRestrictedAdmin') -eq 0) { Add-AuditResult 'WARN' 'RDP/PtH' 'DisableRestrictedAdmin = 0 (permits Pass-the-Hash over RDP unless jump-host intended)' }
    if ((Get-RegValSafe $wl 'AutoAdminLogon') -eq '1')        { Add-AuditResult 'FAIL' 'Creds' 'Winlogon AutoAdminLogon is enabled' }
    if ($null -ne (Get-RegValSafe $wl 'DefaultPassword' -PresenceOnly))     { Add-AuditResult 'FAIL' 'Creds' 'Winlogon stores a plaintext DefaultPassword in the registry' }
    foreach ($uh in Get-LoadedUserHives) {
        if ((Get-RegValSafe "$uh\SOFTWARE\Policies\Microsoft\Windows\Installer" 'AlwaysInstallElevated') -eq 1) {
            Add-AuditResult 'FAIL' 'Creds' "AlwaysInstallElevated = 1 in $uh"
        }
    }

    # WinRM check
    foreach ($side in 'Service', 'Client') {
        if ((Get-RegValSafe "HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\$side" 'AllowBasic') -eq 1)              { Add-AuditResult 'FAIL' 'WinRM' "WinRM $side allows Basic auth" }
        if ((Get-RegValSafe "HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\$side" 'AllowUnencryptedTraffic') -eq 1) { Add-AuditResult 'FAIL' 'WinRM' "WinRM $side allows unencrypted traffic" }
    }

    # 3. Core Services, Firewall, Defender, SMB, RDP, TLS
    $mustRun = @('EventLog', 'MpsSvc', 'BFE', 'WinDefend', 'RpcSs', 'Dnscache', 'SamSs', 'LanmanWorkstation')
    if ($isDC) { $mustRun += @('NTDS', 'ADWS', 'Kdc', 'Netlogon', 'LanmanServer', 'W32Time', 'DFSR'); if (Get-Service -Name DNS -ErrorAction SilentlyContinue) { $mustRun += 'DNS' } }
    foreach ($sn in $mustRun) {
        $s = Get-Service -Name $sn -ErrorAction SilentlyContinue
        if (-not $s) { Add-AuditResult 'WARN' 'Service' "Expected server service '$sn' not installed"; continue }
        if ($s.StartType -eq 'Disabled' -or $s.Status -ne 'Running') { Add-AuditResult 'FAIL' 'Service' "$sn is $($s.Status)/$($s.StartType) (should be Running)" }
    }
    if ($isDC) {
        $sp = Get-Service -Name Spooler -ErrorAction SilentlyContinue
        if ($sp -and $sp.Status -eq 'Running') { Add-AuditResult 'FAIL' 'DC' 'Print Spooler is running on a Domain Controller (PrintNightmare)' }
    }
    $wcSvc = Get-Service -Name WebClient -ErrorAction SilentlyContinue
    if ($wcSvc -and $wcSvc.StartType -ne 'Disabled') { Add-AuditResult 'WARN' 'Server' "WebClient service is $($wcSvc.StartType)/$($wcSvc.Status) (WebDAV NTLM coercion surface)" }

    if (Get-Command Get-NetFirewallProfile -ErrorAction SilentlyContinue) {
        foreach ($fp in @(Get-NetFirewallProfile -ErrorAction SilentlyContinue)) {
            if ("$($fp.Enabled)" -eq 'True' -and "$($fp.DefaultInboundAction)" -eq 'Block') {
                Add-AuditResult 'PASS' 'Firewall' "$($fp.Name) profile ON (DefaultInbound=Block, LogBlocked=$($fp.LogBlocked))"
            } elseif ("$($fp.Enabled)" -eq 'True' -and "$($fp.DefaultInboundAction)" -eq 'NotConfigured') {
                Add-AuditResult 'WARN' 'Firewall' "$($fp.Name) profile ON (DefaultInbound=NotConfigured; Windows defaults to Block, explicitly set Block for CIS)"
            } else {
                Add-AuditResult 'FAIL' 'Firewall' "$($fp.Name) profile Enabled=$($fp.Enabled) DefaultInbound=$($fp.DefaultInboundAction)"
            }
        }
    }
    foreach ($pp in 'DomainProfile', 'PrivateProfile', 'PublicProfile') {
        if ((Get-RegValSafe "HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\$pp" 'EnableFirewall') -eq 0) {
            Add-AuditResult 'FAIL' 'Firewall' "GPO disables $pp firewall (EnableFirewall=0)"
        }
    }

    if (Get-Command Get-MpComputerStatus -ErrorAction SilentlyContinue) {
        $mpSt = Get-MpComputerStatus -ErrorAction SilentlyContinue
        if ($mpSt) {
            if ($mpSt.AntivirusEnabled -and $mpSt.RealTimeProtectionEnabled) { Add-AuditResult 'PASS' 'Defender' "Real-time protection ON (TamperProtected=$($mpSt.IsTamperProtected))" }
            else { Add-AuditResult 'FAIL' 'Defender' "Antivirus=$($mpSt.AntivirusEnabled), RealTime=$($mpSt.RealTimeProtectionEnabled)" }
        }
        $mpPref = Get-MpPreference -ErrorAction SilentlyContinue
        if ($mpPref) {
            foreach ($x in @($mpPref.ExclusionPath) | Where-Object { $_ -match '^[A-Za-z]:\\?$' }) { Add-AuditResult 'FAIL' 'Defender' "Whole-drive exclusion: $x" }
            foreach ($e in @($mpPref.ExclusionExtension) | Where-Object { $_ -and $_.TrimStart('.') -match '^(?i)(exe|dll|ps1|bat|cmd|vbs|js|hta|scr)$' }) { Add-AuditResult 'FAIL' 'Defender' "Risky extension exclusion: $e" }
        }
    }

    if (Get-Command Get-SmbServerConfiguration -ErrorAction SilentlyContinue) {
        $smb = Get-SmbServerConfiguration -ErrorAction SilentlyContinue
        if ($smb) {
            if ($smb.EnableSMB1Protocol) { Add-AuditResult 'FAIL' 'SMB' 'SMBv1 server protocol is ENABLED' }
            else { Add-AuditResult 'PASS' 'SMB' 'SMBv1 server protocol is disabled' }
            if ($smb.RequireSecuritySignature) { Add-AuditResult 'PASS' 'SMB' 'SMB server signing required' }
            else { Add-AuditResult 'WARN' 'SMB' 'SMB server signing not required' }
        }
    }
    if ((Get-RegValSafe 'HKLM:\SYSTEM\CurrentControlSet\Services\mrxsmb20' 'Start') -eq 4) {
        Add-AuditResult 'FAIL' 'SMB' 'SMBv2/3 client driver (mrxsmb20) is disabled'
    }
    $rdpOff = Get-RegValSafe 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' 'fDenyTSConnections'
    if ($rdpOff -eq 0) {
        $nla = Get-RegValSafe 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' 'UserAuthentication'
        if ($nla -eq 1) { Add-AuditResult 'PASS' 'RDP' 'RDP is ON and requires NLA' }
        else { Add-AuditResult 'FAIL' 'RDP' 'RDP is ON without Network Level Authentication (NLA)' }
    } else { Add-AuditResult 'INFO' 'RDP' 'Remote Desktop is OFF' }

    foreach ($weakTls in 'SSL 2.0', 'SSL 3.0', 'TLS 1.0', 'TLS 1.1') {
        $en = Get-RegValSafe "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\$weakTls\Server" 'Enabled'
        if ($en -eq 1 -or $en -eq -1) { Add-AuditResult 'FAIL' 'TLS' "Legacy protocol $weakTls Server explicitly enabled" }
    }

    # 4. IIS & FTP Server Audit
    if (Get-Service -Name W3SVC -ErrorAction SilentlyContinue) {
        Import-Module WebAdministration -ErrorAction SilentlyContinue
        if (Get-Command Get-WebConfigurationProperty -ErrorAction SilentlyContinue) {
            foreach ($ap in @(Get-ChildItem IIS:\AppPools -ErrorAction SilentlyContinue)) {
                if ([string]$ap.processModel.identityType -eq 'LocalSystem') { Add-AuditResult 'FAIL' 'IIS' "AppPool '$($ap.Name)' runs as LocalSystem" }
            }
            foreach ($site in @(Get-ChildItem IIS:\Sites -ErrorAction SilentlyContinue)) {
                $n = $site.Name; $ps = "IIS:\Sites\$n"
                $bind = ($site.Bindings.Collection | ForEach-Object { "$($_.protocol) $($_.bindingInformation)" }) -join '; '
                if ($bind -match 'http') {
                    if (Get-IisVal (Get-WebConfigurationProperty -Filter /system.webServer/directoryBrowse -Name enabled -PSPath $ps -ErrorAction SilentlyContinue)) { Add-AuditResult 'FAIL' 'IIS' "Site '$n': directory browsing is ON" }
                    if ([string](Get-IisVal (Get-WebConfigurationProperty -Filter /system.webServer/httpErrors -Name errorMode -PSPath $ps -ErrorAction SilentlyContinue)) -eq 'Detailed') { Add-AuditResult 'FAIL' 'IIS' "Site '$n': detailed error pages enabled" }
                    $ah = 'MACHINE/WEBROOT/APPHOST'
                    if ((Get-IisVal (Get-WebConfigurationProperty -PSPath $ah -Location $n -Filter system.webServer/security/authentication/basicAuthentication -Name enabled -ErrorAction SilentlyContinue)) -and $bind -notmatch 'https') {
                        Add-AuditResult 'FAIL' 'IIS' "Site '$n': Basic auth enabled over plain HTTP"
                    }
                    $apol = [string](Get-IisVal (Get-WebConfigurationProperty -PSPath $ps -Filter system.webServer/handlers -Name accessPolicy -ErrorAction SilentlyContinue))
                    if ($apol -match 'Write' -and $apol -match 'Script|Execute') { Add-AuditResult 'FAIL' 'IIS' "Site '$n': handler accessPolicy '$apol' allows Write+Script/Execute" }
                    $wc = Join-Path ([Environment]::ExpandEnvironmentVariables([string]$site.PhysicalPath)) 'web.config'
                    if (Test-Path -LiteralPath $wc) {
                        $wt = [IO.File]::ReadAllText($wc)
                        if ($wt -match '<compilation[^>]*debug\s*=\s*"true"') { Add-AuditResult 'FAIL' 'IIS' "Site '$n': ASP.NET debug=true in web.config" }
                        if ($wt -match '<customErrors[^>]*mode\s*=\s*"Off"') { Add-AuditResult 'FAIL' 'IIS' "Site '$n': customErrors mode=Off in web.config" }
                    }
                }
                if (-not (Get-IisVal (Get-ItemProperty $ps -Name logFile.enabled -ErrorAction SilentlyContinue))) { Add-AuditResult 'FAIL' 'IIS' "Site '$n': logging is disabled" }
                if ($bind -match 'ftp') {
                    if (Get-IisVal (Get-ItemProperty $ps -Name ftpServer.security.authentication.anonymousAuthentication.enabled -ErrorAction SilentlyContinue)) { Add-AuditResult 'FAIL' 'FTP' "FTP site '$n' allows anonymous login" }
                    $ssl = [string](Get-IisVal (Get-ItemProperty $ps -Name ftpServer.security.ssl.controlChannelPolicy -ErrorAction SilentlyContinue))
                    if ($ssl -and $ssl -ne 'SslRequire') { Add-AuditResult 'WARN' 'FTP' "FTP site '$n' control channel SSL policy is $ssl (recommend SslRequire)" }
                }
            }
            foreach ($gm in @(Get-WebGlobalModule -ErrorAction SilentlyContinue)) {
                $img = [Environment]::ExpandEnvironmentVariables([string]$gm.Image)
                if ($img -notmatch "^(?i)$sysRootRx\\(System32|SysWOW64)\\inetsrv\\" -and $img -notmatch '(?i)\\Microsoft\.NET\\Framework(64)?\\|\\IIS\\') {
                    Add-AuditResult 'FAIL' 'IIS' "Non-standard IIS global native module '$($gm.Name)': $img"
                }
            }
        }
    }

    # 5. DNS & DHCP Server Audit
    if (Get-Service -Name DNS -ErrorAction SilentlyContinue) {
        if (Get-Command Get-DnsServerZone -ErrorAction SilentlyContinue) {
            foreach ($z in @(Get-DnsServerZone -ErrorAction SilentlyContinue | Where-Object { -not $_.IsAutoCreated -and $_.ZoneName -ne 'TrustAnchors' })) {
                if ($z.SecureSecondaries -eq 'TransferAnyServer') { Add-AuditResult 'FAIL' 'DNS' "Zone '$($z.ZoneName)' allows zone transfers to ANY server" }
                if ($z.DynamicUpdate -eq 'NonsecureAndSecure')    { Add-AuditResult 'FAIL' 'DNS' "Zone '$($z.ZoneName)' allows non-secure dynamic updates" }
            }
            $dcCache = Get-DnsServerCache -ErrorAction SilentlyContinue
            if ($dcCache -and -not $dcCache.EnablePollutionProtection) { Add-AuditResult 'FAIL' 'DNS' 'DNS cache pollution protection is OFF' }
            $gqbl = Get-DnsServerGlobalQueryBlockList -ErrorAction SilentlyContinue
            if ($gqbl -and -not $gqbl.Enable) { Add-AuditResult 'FAIL' 'DNS' 'DNS global query block list (wpad/isatap) is OFF' }
        }
        $dnsPar = 'HKLM:\SYSTEM\CurrentControlSet\Services\DNS\Parameters'
        $plug = Get-RegValSafe $dnsPar 'ServerLevelPluginDll'
        if ($plug) { Add-AuditResult 'FAIL' 'DNS' "DNS ServerLevelPluginDll set (DnsAdmins RCE backdoor): $plug" }
        if ((Get-RegValSafe $dnsPar 'TcpReceivePacketSize') -ne 0xFF00) { Add-AuditResult 'WARN' 'DNS' 'SIGRed workaround TcpReceivePacketSize != 0xFF00' }
    }
    if (Get-Service -Name DHCPServer -ErrorAction SilentlyContinue) {
        if (Get-Command Get-DhcpServerAuditLog -ErrorAction SilentlyContinue) {
            $al = Get-DhcpServerAuditLog -ErrorAction SilentlyContinue
            if ($al -and -not $al.Enable) { Add-AuditResult 'WARN' 'DHCP' 'DHCP audit logging is OFF' }
            $dds = Get-DhcpServerv4DnsSetting -ErrorAction SilentlyContinue
            if ($dds -and -not $dds.NameProtection) { Add-AuditResult 'WARN' 'DHCP' 'DHCP DNS Name Protection is OFF' }
        }
    }

    # 6. Active Directory, Domain Controller & AD CS (ESC1-ESC8) Audit
    if ($isDC) {
        Import-Module ActiveDirectory -ErrorAction SilentlyContinue
        if (Get-Command Get-ADDomain -ErrorAction SilentlyContinue) {
            $dom = Get-ADDomain -ErrorAction SilentlyContinue
            if ($dom) {
                $myIps  = @(Get-NetIPAddress -ErrorAction SilentlyContinue | ForEach-Object { $_.IPAddress })
                $dnsSrv = @(Get-DnsClientServerAddress -ErrorAction SilentlyContinue | ForEach-Object { $_.ServerAddresses } | Select-Object -Unique)
                if ($dnsSrv.Count -and -not @($dnsSrv | Where-Object { $_ -match '^(127\.|::1$)' -or $myIps -contains $_ }).Count) {
                    Add-AuditResult 'WARN' 'DC/DNS' "DC DNS client ($($dnsSrv -join ', ')) does not point to itself (127.0.0.1 or local IP)"
                }
                foreach ($u in @(Get-ADUser -Filter * -Properties Enabled, PasswordNotRequired, DoesNotRequirePreAuth, AllowReversiblePasswordEncryption, TrustedForDelegation, PrimaryGroupID, SIDHistory, ServicePrincipalName, userAccountControl, adminCount -ErrorAction SilentlyContinue)) {
                    $sam = $u.SamAccountName; $rid = [int]($u.SID.Value -split '-')[-1]
                    if ($sam -eq 'krbtgt' -or $sam -match $engineUserRx) { continue }
                    if ($rid -eq 501 -and $u.Enabled)                 { Add-AuditResult 'FAIL' 'AD' "AD Guest account '$sam' is ENABLED" }
                    if ($u.DoesNotRequirePreAuth)                     { Add-AuditResult 'FAIL' 'AD' "AD user '$sam' is AS-REP roastable (DoesNotRequirePreAuth)" }
                    if ($u.PasswordNotRequired -and $rid -ne 501)     { Add-AuditResult 'FAIL' 'AD' "AD user '$sam' has PasswordNotRequired" }
                    if ($u.AllowReversiblePasswordEncryption)         { Add-AuditResult 'FAIL' 'AD' "AD user '$sam' uses reversible password encryption" }
                    if ([int]$u.userAccountControl -band 0x200000)    { Add-AuditResult 'FAIL' 'AD' "AD user '$sam' uses DES-only Kerberos" }
                    if ($u.TrustedForDelegation)                      { Add-AuditResult 'FAIL' 'AD' "AD user '$sam' has unconstrained delegation" }
                    if ($u.PrimaryGroupID -and [int]$u.PrimaryGroupID -ne 513 -and $rid -ne 501) { Add-AuditResult 'FAIL' 'AD' "AD user '$sam' has non-default PrimaryGroupID $($u.PrimaryGroupID) (hidden group membership)" }
                    if (@($u.SIDHistory).Count)                       { Add-AuditResult 'FAIL' 'AD' "AD user '$sam' has SIDHistory populated" }
                    if ($u.adminCount -eq 1 -and @($u.ServicePrincipalName).Count) { Add-AuditResult 'FAIL' 'AD' "Privileged AD account '$sam' has SPN(s) (Kerberoastable)" }
                }
                foreach ($c in @(Get-ADComputer -Filter 'TrustedForDelegation -eq $true' -Properties PrimaryGroupID -ErrorAction SilentlyContinue)) {
                    if ([int]$c.PrimaryGroupID -notin 516, 521) { Add-AuditResult 'FAIL' 'AD' "Non-DC computer '$($c.Name)' has unconstrained delegation" }
                }
                foreach ($c in @(Get-ADComputer -Filter * -Properties 'msDS-AllowedToActOnBehalfOfOtherIdentity' -ErrorAction SilentlyContinue | Where-Object { $_.'msDS-AllowedToActOnBehalfOfOtherIdentity' })) {
                    Add-AuditResult 'FAIL' 'AD' "Computer '$($c.Name)' has RBCD (msDS-AllowedToActOnBehalfOfOtherIdentity) configured"
                }
                $dsh = (Get-ADObject "CN=Directory Service,CN=Windows NT,CN=Services,$((Get-ADRootDSE).configurationNamingContext)" -Properties dsHeuristics -ErrorAction SilentlyContinue).dsHeuristics
                if ($dsh -and $dsh.Length -ge 7 -and $dsh[6] -eq '2')   { Add-AuditResult 'FAIL' 'AD' "dsHeuristics='$dsh' allows anonymous LDAP operations" }
                if ($dsh -and $dsh.Length -ge 16 -and $dsh[15] -ne '0') { Add-AuditResult 'FAIL' 'AD' "dsHeuristics char 16 != 0 (AdminSDHolder exclusions active)" }
                $maq = (Get-ADObject $dom.DistinguishedName -Properties 'ms-DS-MachineAccountQuota' -ErrorAction SilentlyContinue).'ms-DS-MachineAccountQuota'
                if ($maq -gt 0) { Add-AuditResult 'WARN' 'AD' "ms-DS-MachineAccountQuota = $maq (recommend 0)" }
                $nlp = 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters'
                if (Get-RegValSafe $nlp 'VulnerableChannelAllowList')          { Add-AuditResult 'FAIL' 'AD' 'Netlogon VulnerableChannelAllowList set (re-opens Zerologon)' }
                if ((Get-RegValSafe $nlp 'FullSecureChannelProtection') -eq 0) { Add-AuditResult 'FAIL' 'AD' 'Netlogon FullSecureChannelProtection = 0 (Zerologon enforcement off)' }
                if ((Get-RegValSafe $LSA 'DsrmAdminLogonBehavior') -in 1, 2)   { Add-AuditResult 'FAIL' 'AD' 'DsrmAdminLogonBehavior enables DSRM logon backdoor' }
                if ((Get-RegValSafe 'HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters' 'LDAPServerIntegrity') -ne 2)      { Add-AuditResult 'WARN' 'AD' 'LDAPServerIntegrity != 2 (audit Event 2889 before enforcing)' }
                if ((Get-RegValSafe 'HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters' 'LdapEnforceChannelBinding') -ne 2) { Add-AuditResult 'WARN' 'AD' 'LdapEnforceChannelBinding != 2 (audit Event 3039 before enforcing)' }

                # DCSync ACE audit on domain root
                $replGuids = @('1131f6aa-9c07-11d1-f79f-00c04fc2dcd2', '1131f6ad-9c07-11d1-f79f-00c04fc2dcd2')
                foreach ($ace in @((Get-Acl -Path "AD:$($dom.DistinguishedName)" -ErrorAction SilentlyContinue).Access)) {
                    if ($ace.AccessControlType -eq 'Allow' -and ($replGuids -contains $ace.ObjectType.ToString())) {
                        $who = $ace.IdentityReference.Value
                        $sidVal = ''
                        try { $sidVal = $ace.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value } catch {}
                        $isExpectedDcSync = ($sidVal -in 'S-1-5-9', 'S-1-5-32-544', 'S-1-5-18') -or ($sidVal -match '-(498|516|521)$') -or
                            ($who -match 'Domain Controllers|Enterprise Domain Controllers|Enterprise Read-only Domain Controllers|BUILTIN\\Administrators|Read-only Domain Controllers')
                        if (-not $isExpectedDcSync) {
                            Add-AuditResult 'FAIL' 'AD/DCSync' "$who holds DCSync replication rights on $($dom.DistinguishedName)"
                        }
                    }
                }

                # GPP cpassword (MS14-025) scan in SYSVOL (redacted - never dumps plaintext password)
                $sysvolRoot = Get-RegValSafe $nlp 'SysVol'
                if (-not $sysvolRoot -or -not (Test-Path -LiteralPath $sysvolRoot)) { $sysvolRoot = Join-Path $sysRoot 'SYSVOL\sysvol' }
                foreach ($xmlF in @(Get-ChildItem "$sysvolRoot\*\Policies\*\*\Preferences" -Recurse -File -Filter *.xml -ErrorAction SilentlyContinue)) {
                    if ([IO.File]::ReadAllText($xmlF.FullName) -match 'cpassword="[^"]+"') {
                        Add-AuditResult 'FAIL' 'AD/GPP' "MS14-025 decryptable GPP cpassword found in $($xmlF.FullName)"
                    }
                }

                # AD CS ESC1 / ESC2 / ESC3 / ESC4 / ESC6 audit
                $pks = "CN=Public Key Services,CN=Services,$((Get-ADRootDSE).configurationNamingContext)"
                $cas = @(Get-ADObject -SearchBase "CN=Enrollment Services,$pks" -Filter "objectClass -eq 'pKIEnrollmentService'" -Properties certificateTemplates -ErrorAction SilentlyContinue)
                if ($cas.Count -gt 0) {
                    $published   = @($cas | ForEach-Object { $_.certificateTemplates } | Sort-Object -Unique)
                    $authEku     = @('1.3.6.1.5.5.7.3.2', '1.3.6.1.5.2.3.4', '1.3.6.1.4.1.311.20.2.2', '2.5.29.37.0')
                    $enrollGuids = @('0e10c968-78fb-11d2-90d4-00c04f79dc55', 'a05b8cc2-17bc-4802-a710-e7c15ab866a2', '00000000-0000-0000-0000-000000000000')
                    $lowPrivRx   = '(?i)\\(Domain Users|Domain Computers|Users)$|^NT AUTHORITY\\Authenticated Users$|^Everyone$|^BUILTIN\\Users$'
                    foreach ($t in @(Get-ADObject -SearchBase "CN=Certificate Templates,$pks" -Filter "objectClass -eq 'pKICertificateTemplate'" -Properties 'msPKI-Certificate-Name-Flag', 'pKIExtendedKeyUsage', 'msPKI-Enrollment-Flag', 'msPKI-RA-Signature', nTSecurityDescriptor -ErrorAction SilentlyContinue)) {
                        if ($published -notcontains $t.Name) { continue }
                        $aces = @($t.nTSecurityDescriptor.Access | Where-Object { $_.AccessControlType -eq 'Allow' -and $_.IdentityReference.Value -match $lowPrivRx })
                        $canEnroll = @($aces | Where-Object { ([string]$_.ActiveDirectoryRights -match 'ExtendedRight' -and $enrollGuids -contains $_.ObjectType.ToString()) -or [string]$_.ActiveDirectoryRights -match 'GenericAll' }).Count -gt 0
                        $canEdit   = @($aces | Where-Object { [string]$_.ActiveDirectoryRights -match 'GenericAll|GenericWrite|WriteDacl|WriteOwner|WriteProperty' }) | Select-Object -First 1
                        $ekus      = @($t.pKIExtendedKeyUsage | Where-Object { $_ })
                        $supplies  = ([int]$t.'msPKI-Certificate-Name-Flag' -band 1) -ne 0
                        $approval  = ([int]$t.'msPKI-Enrollment-Flag' -band 2) -ne 0
                        $noRa      = [int]$t.'msPKI-RA-Signature' -eq 0
                        $hasAuth   = ($ekus.Count -eq 0) -or (@($ekus | Where-Object { $authEku -contains $_ }).Count -gt 0)
                        if ($canEnroll -and -not $approval -and $noRa) {
                            if ($supplies -and $hasAuth) { Add-AuditResult 'FAIL' 'ADCS' "Template '$($t.Name)' vulnerable to ESC1 (enrollee supplies subject + client auth)" }
                            if ($ekus.Count -eq 0 -or ($ekus -contains '2.5.29.37.0')) { Add-AuditResult 'FAIL' 'ADCS' "Template '$($t.Name)' vulnerable to ESC2 (Any Purpose / no EKU)" }
                            if ($ekus -contains '1.3.6.1.4.1.311.20.2.1') { Add-AuditResult 'FAIL' 'ADCS' "Template '$($t.Name)' vulnerable to ESC3 (Enrollment Agent EKU)" }
                        }
                        if ($canEdit) { Add-AuditResult 'FAIL' 'ADCS' "Template '$($t.Name)' vulnerable to ESC4 ($($canEdit.IdentityReference.Value) has $($canEdit.ActiveDirectoryRights))" }
                    }
                }
                foreach ($cfgKey in @(Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration' -ErrorAction SilentlyContinue)) {
                    $ef = Get-RegValSafe "$($cfgKey.PSPath)\PolicyModules\CertificateAuthority_MicrosoftDefault.Policy" 'EditFlags'
                    if ($null -ne $ef -and ([int64]$ef -band 0x40000)) { Add-AuditResult 'FAIL' 'ADCS' "CA '$($cfgKey.PSChildName)' has EDITF_ATTRIBUTESUBJECTALTNAME2 (ESC6)" }
                }
            }
        }
    }

    # 7. Persistence, Backdoors, Services, Shares, Listening Ports, OpenSSH & Local Users
    $accTools = 'sethc.exe', 'utilman.exe', 'osk.exe', 'Magnify.exe', 'Narrator.exe', 'DisplaySwitch.exe', 'AtBroker.exe'
    $cmdHash  = if (Test-Path -LiteralPath (Join-Path $sys32 'cmd.exe')) { Get-FileSha256 (Join-Path $sys32 'cmd.exe') } else { $null }
    $ifeoRoot = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options'
    foreach ($b in $accTools) {
        $bp = Join-Path $sys32 $b
        if ($cmdHash -and (Test-Path -LiteralPath $bp) -and (Get-FileSha256 $bp) -eq $cmdHash) { Add-AuditResult 'FAIL' 'Backdoor' "$b matches cmd.exe hash (Sticky Keys backdoor)" }
        $dbg = Get-RegValSafe "$ifeoRoot\$b" 'Debugger'
        if ($dbg) { Add-AuditResult 'FAIL' 'Backdoor' "IFEO Debugger on $b -> $dbg" }
    }
    $wlShell = Get-RegValSafe $wl 'Shell'
    if ($wlShell -and $wlShell -notmatch '^(?i)explorer\.exe$') { Add-AuditResult 'FAIL' 'Persistence' "Winlogon Shell altered: $wlShell" }
    $appInit = Get-RegValSafe 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows' 'AppInit_DLLs'
    if ($appInit) { Add-AuditResult 'FAIL' 'Persistence' "AppInit_DLLs set: $appInit" }

    $sspOk = @('kerberos', 'msv1_0', 'schannel', 'wdigest', 'tspkg', 'pku2u', 'cloudap', 'negoexts', 'livessp', '""', '')
    foreach ($pair in @(@($LSA, 'Security Packages'), @("$LSA\OSConfig", 'Security Packages'), @($LSA, 'Authentication Packages'))) {
        $vals = @(Get-RegValSafe $pair[0] $pair[1]) | Where-Object { $_ -and ($sspOk -notcontains $_.Trim('"').ToLowerInvariant()) }
        if ($vals.Count -gt 0) { Add-AuditResult 'FAIL' 'Persistence' "Non-standard LSA $($pair[1]): $($vals -join ', ')" }
    }
    $notif = @(Get-RegValSafe $LSA 'Notification Packages') | Where-Object { $_ -and $_ -notin 'scecli', 'rassfm' }
    if ($notif.Count -gt 0) { Add-AuditResult 'FAIL' 'Persistence' "Non-standard LSA Notification Packages: $($notif -join ', ')" }

    if ($isAdmin) {
        foreach ($ht in @(Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree' -Recurse -ErrorAction SilentlyContinue | Where-Object { $_.GetValue('Id', $null) -and -not $_.GetValue('SD', $null) })) {
            Add-AuditResult 'FAIL' 'Persistence' "Hidden scheduled task (Tarrask/missing SD): $($ht.Name -replace '^.*\\Tree', '')"
        }
    }
    foreach ($wc in @(Get-CimInstance -Namespace root\subscription -ClassName CommandLineEventConsumer -ErrorAction SilentlyContinue) + @(Get-CimInstance -Namespace root\subscription -ClassName ActiveScriptEventConsumer -ErrorAction SilentlyContinue)) {
        if ($wc) { Add-AuditResult 'FAIL' 'Persistence' "WMI consumer '$($wc.Name)': $($wc.CommandLineTemplate)" }
    }
    foreach ($rule in @(& $exeNetsh interface portproxy show all 2>$null | Where-Object { $_ -match '^\s*(\d+\.\d+\.\d+\.\d+|\*|[0-9a-f:]+)\s+\d+\s+' })) {
        Add-AuditResult 'FAIL' 'Network' "netsh portproxy active: $($rule.Trim())"
    }

    # Hidden services (registry vs SCM), FailureCommand persistence, unquoted & LOLBin services
    $scmNames = @{}; foreach ($s in @(Get-Service -ErrorAction SilentlyContinue)) { $scmNames[$s.Name.ToLowerInvariant()] = $true }
    foreach ($sk in @(Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services' -ErrorAction SilentlyContinue)) {
        $t = $sk.GetValue('Type', $null); $img = $sk.GetValue('ImagePath', $null)
        if ($null -ne $t -and $img -and ($t -band 0x30) -and -not ($t -band 0xC0) -and -not $scmNames.ContainsKey($sk.PSChildName.ToLowerInvariant())) {
            Add-AuditResult 'FAIL' 'Service' "Hidden service '$($sk.PSChildName)' -> $img"
        }
        $fc = $sk.GetValue('FailureCommand', $null)
        if ($fc -and ($fc -notmatch $engineRx)) {
            $fa = $sk.GetValue('FailureActions', $null); $runsCmd = $false
            if ($fa -is [byte[]] -and $fa.Length -ge 20) {
                $cnt = [BitConverter]::ToInt32($fa, 12); $off = [BitConverter]::ToInt32($fa, 16); if ($off -lt 20 -or $off -ge $fa.Length) { $off = 20 }
                for ($i = 0; $i -lt $cnt -and ($off + 8 * $i + 4) -le $fa.Length; $i++) { if ([BitConverter]::ToInt32($fa, $off + 8 * $i) -eq 3) { $runsCmd = $true } }
            }
            if ($runsCmd) { Add-AuditResult 'FAIL' 'Service' "Service '$($sk.PSChildName)' executes FailureCommand: $fc" }
        }
    }
    foreach ($svc in @(Get-CimInstance -ClassName Win32_Service -ErrorAction SilentlyContinue)) {
        $p = [string]$svc.PathName
        if (-not $p -or ($p -match $engineRx)) { continue }
        if ($p -match '(?i)\\(cmd|powershell|pwsh|mshta|rundll32|regsvr32|wscript|cscript|nc|ncat)\.exe' -and $svc.Name -notmatch '^(?i)(WinDefend|Sense)$') {
            Add-AuditResult 'FAIL' 'Service' "Service '$($svc.Name)' executes shell/LOLBin: $p"
        }
        if (-not $p.StartsWith('"') -and $p -match '^[A-Za-z]:\\[^"]* [^"]*\.exe' -and $p -notmatch "^(?i)$sysRootRx\\") {
            Add-AuditResult 'WARN' 'Service' "Unquoted service path with space: $($svc.Name) -> $p"
        }
    }

    if (Get-Command Get-NetTCPConnection -ErrorAction SilentlyContinue) {
        $listeners = @(Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | Sort-Object LocalPort, LocalAddress, OwningProcess -Unique)
        Add-AuditResult 'INFO' 'Ports' "$($listeners.Count) TCP listening endpoint(s) detected"
        foreach ($l in $listeners) {
            $proc = Get-Process -Id $l.OwningProcess -ErrorAction SilentlyContinue
            $pn = if ($proc) { $proc.ProcessName } else { 'unknown' }
            if ($pn -match '^(?i)(nc|nc64|ncat|netcat|powershell|pwsh|cmd|python|wscript|cscript|mshta)$') {
                Add-AuditResult 'FAIL' 'Ports' "Suspicious listener $pn (PID $($l.OwningProcess)) on $($l.LocalAddress):$($l.LocalPort)"
            }
        }
    }

    if (Get-Command Get-SmbShare -ErrorAction SilentlyContinue) {
        foreach ($sh in @(Get-SmbShare -ErrorAction SilentlyContinue)) {
            $isDef = $sh.Name -match '^(ADMIN\$|IPC\$|[A-Z]\$|print\$|SYSVOL|NETLOGON)$'
            foreach ($ac in @(Get-SmbShareAccess -Name $sh.Name -ErrorAction SilentlyContinue)) {
                if ("$($ac.AccessControlType)" -eq 'Allow' -and "$($ac.AccessRight)" -in 'Full', 'Change' -and
                    $ac.AccountName -match '(?i)^(Everyone|BUILTIN\\Guests|.*\\Guest)$' -and (-not $isDef -or $sh.Name -in 'SYSVOL', 'NETLOGON')) {
                    Add-AuditResult 'FAIL' 'Shares' "Share '$($sh.Name)' grants $($ac.AccountName) $($ac.AccessRight) access"
                }
            }
        }
    }

    if (-not $isDC -and (Get-Command Get-LocalUser -ErrorAction SilentlyContinue)) {
        foreach ($u in @(Get-LocalUser -ErrorAction SilentlyContinue)) {
            $rid = ($u.SID.Value -split '-')[-1]
            if ($rid -eq '501' -and $u.Enabled) { Add-AuditResult 'FAIL' 'Users' "Built-in Guest account '$($u.Name)' is ENABLED" }
            if ($u.Name.EndsWith('$'))          { Add-AuditResult 'FAIL' 'Users' "Hidden `$ local account present: $($u.Name)" }
            if ($u.Enabled -and -not $u.PasswordRequired -and $rid -notin '501', '503', '504') { Add-AuditResult 'FAIL' 'Users' "Enabled user '$($u.Name)' has PasswordRequired = False" }
        }
        try {
            $adms = @(Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction Stop | ForEach-Object { $_.Name })
            Add-AuditResult 'INFO' 'Users' "Administrators (S-1-5-32-544): $($adms -join ', ')"
        } catch {}
    }

    $sshdCfg = Join-Path $env:ProgramData 'ssh\sshd_config'
    if (Test-Path -LiteralPath $sshdCfg) {
        $sshLines = @(Get-Content -LiteralPath $sshdCfg -ErrorAction SilentlyContinue | Where-Object { $_ -match '^\s*[^#\s]' })
        if ($sshLines -match '^\s*PermitEmptyPasswords\s+yes') { Add-AuditResult 'FAIL' 'OpenSSH' "$sshdCfg allows PermitEmptyPasswords" }
        if ($sshLines -match '^\s*StrictModes\s+no')           { Add-AuditResult 'FAIL' 'OpenSSH' "$sshdCfg disables StrictModes" }
        if ($sshLines -match '^\s*AllowUsers\s+\S+,')          { Add-AuditResult 'WARN' 'OpenSSH' "$sshdCfg AllowUsers uses commas (OpenSSH requires spaces)" }
        $admKeys = Join-Path $env:ProgramData 'ssh\administrators_authorized_keys'
        if (Test-Path -LiteralPath $admKeys) {
            $badAcl = @((Get-Acl -LiteralPath $admKeys -ErrorAction SilentlyContinue).Access | Where-Object {
                if ($_.AccessControlType -ne 'Allow') { return $false }
                $sidVal = ''
                try { $sidVal = $_.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value } catch {}
                if ($sidVal) { return ($sidVal -notin 'S-1-5-18', 'S-1-5-32-544') }
                return ($_.IdentityReference.Value -notmatch '^(NT AUTHORITY\\SYSTEM|BUILTIN\\Administrators)$')
            })
            if ($badAcl.Count -gt 0) { Add-AuditResult 'FAIL' 'OpenSSH' "$admKeys allows non-admin access - lock down with icacls" }
            else { Add-AuditResult 'PASS' 'OpenSSH' "$admKeys ACL restricted to SYSTEM and Administrators" }
        }
    }

    Write-Log ("  Server 2022 Audit Totals: PASS=$($script:AuditStats.Pass)  FAIL=$($script:AuditStats.Fail)  WARN=$($script:AuditStats.Warn)  INFO=$($script:AuditStats.Info)") 'Cyan'
}

# ------------------------------------------------------------------ ROLLBACK MODE
if ($Rollback) {
    $rbPath = $Rollback
    if ($Rollback -ieq 'Latest') {
        $latestDir = Get-ChildItem -LiteralPath $backupRoot -Directory -ErrorAction SilentlyContinue | Sort-Object Name -Descending | Select-Object -First 1
        if (-not $latestDir) { Write-Host "[ERROR] No backup folders found under $backupRoot" -ForegroundColor Red; exit 1 }
        $rbPath = $latestDir.FullName
    }
    Write-Host "== Rollback from: $rbPath" -ForegroundColor Cyan
    if (-not (Test-Path -LiteralPath $rbPath)) { Write-Host "[ERROR] Backup folder not found: $rbPath" -ForegroundColor Red; exit 1 }

    $rbFails = 0
    $manifestPath = Join-Path $rbPath 'reg-manifest.json'
    $rbFails += (Invoke-RegManifestRestore -ManifestPath $manifestPath)

    $svcManifest = Join-Path $rbPath 'services-manifest.json'
    if (Test-Path -LiteralPath $svcManifest) {
        $rawSvc = Get-Content -LiteralPath $svcManifest -Raw
        $svcItems = if ($rawSvc -and $rawSvc.Trim()) { @($rawSvc | ConvertFrom-Json | Where-Object { $null -ne $_ }) } else { @() }
        [array]::Reverse($svcItems)
        foreach ($si in $svcItems) {
            try {
                if ($si.OldStartType) { Set-Service -Name $si.Name -StartupType $si.OldStartType -ErrorAction Stop }
                if ($si.OldStatus -eq 'Running') { Start-Service -Name $si.Name -ErrorAction Stop }
                Write-Host "  [RESTORED] service $($si.Name) -> $($si.OldStartType)/$($si.OldStatus)" -ForegroundColor Green
            } catch {
                $rbFails++
                Write-Host "  [FAILED] service $($si.Name): $($_.Exception.Message)" -ForegroundColor Red
            }
        }
    }

    $secBak = Join-Path $rbPath 'secpol-before.inf'
    if ((Test-Path -LiteralPath $secBak) -and -not $isDC) {
        & $exeSecedit /configure /db (Join-Path $rbPath 'undo.sdb') /cfg $secBak /quiet | Out-Null
        if ($LASTEXITCODE -ne 0) { $rbFails++; Write-Host "  [FAILED] security policy restore (exit $LASTEXITCODE)" -ForegroundColor Red }
        else { Write-Host '  [RESTORED] security policy (exit 0)' -ForegroundColor Green }
    }
    $audBak = Join-Path $rbPath 'auditpol-before.csv'
    if (Test-Path -LiteralPath $audBak) {
        & $exeAuditpol /restore /file:$audBak | Out-Null
        if ($LASTEXITCODE -ne 0) { $rbFails++; Write-Host "  [FAILED] audit policy restore (exit $LASTEXITCODE)" -ForegroundColor Red }
        else { Write-Host '  [RESTORED] audit policy (exit 0)' -ForegroundColor Green }
    }
    $fwBak = Join-Path $rbPath 'firewall-before.wfw'
    if (Test-Path -LiteralPath $fwBak) {
        & $exeNetsh advfirewall import $fwBak | Out-Null
        if ($LASTEXITCODE -ne 0) { $rbFails++; Write-Host "  [FAILED] firewall restore (exit $LASTEXITCODE)" -ForegroundColor Red }
        else { Write-Host '  [RESTORED] firewall (exit 0)' -ForegroundColor Green }
    }
    $polBak = Join-Path $rbPath 'local-Registry.pol'
    if (Test-Path -LiteralPath $polBak) {
        try {
            Copy-Item -LiteralPath $polBak -Destination (Join-Path $sys32 'GroupPolicy\Machine\Registry.pol') -Force -ErrorAction Stop
            Write-Host '  [RESTORED] local GroupPolicy Registry.pol' -ForegroundColor Green
        } catch { $rbFails++; Write-Host "  [FAILED] local GroupPolicy Registry.pol: $($_.Exception.Message)" -ForegroundColor Red }
    }
    $gptBak = Join-Path $rbPath 'local-gpt.ini'
    if (Test-Path -LiteralPath $gptBak) {
        try {
            Copy-Item -LiteralPath $gptBak -Destination (Join-Path $sys32 'GroupPolicy\gpt.ini') -Force -ErrorAction Stop
            Write-Host '  [RESTORED] local GroupPolicy gpt.ini' -ForegroundColor Green
        } catch { $rbFails++; Write-Host "  [FAILED] local GroupPolicy gpt.ini: $($_.Exception.Message)" -ForegroundColor Red }
    }
    $adManifest = Join-Path $rbPath 'ad-manifest.json'
    if (Test-Path -LiteralPath $adManifest) {
        Write-Host "  [NOTE] Domain-wide AD changes were recorded in $adManifest (and any GPO backup in gpo-backups). Review and restore AD/GPO manually via Restore-GPO / Set-ADObject if needed." -ForegroundColor Yellow
    }
    & $exeGpupdate /force | Out-Null
    if ($rbFails -gt 0) {
        Write-Host "Rollback finished with $rbFails failure(s). Review errors above." -ForegroundColor Red
        exit 1
    }
    Write-Host 'Rollback finished cleanly (0 failures). Reboot if LSA/kernel/feature settings were reverted.' -ForegroundColor Cyan
    exit 0
}

# ------------------------------------------------------------------ OFFLINE README LOAD & BANNER
$script:ReadmeData = Find-ScenarioReadme -ExplicitPath $ReadmePath -DisableAutoDiscovery:$NoReadme
if ($Apply -and $script:ReadmeData.status -ne 'README_OK') {
    Write-Host "[ERROR] Apply requires a verified scenario README (README_OK). Current status: $($script:ReadmeData.status)."
    exit 1
}
Register-ProtectedServicesFromReadme -ReadmeObj $script:ReadmeData -ExtraCritical $CriticalService

if ($ReadmePath -and -not $ParseReadmeOnly -and $script:ReadmeData.status -in 'README_MISSING', 'README_ERROR') {
    Write-Host "[ERROR] Selected README: $($script:ReadmeData.status). Copy a supported file to a local disk."
    exit 1
}
if ($ParseReadmeOnly) {
    $contract = ConvertTo-ReadmeContractObject -ReadmeObj $script:ReadmeData
    if ($ReadmeJson) {
        try { [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false) } catch {}
        Write-Output ($contract | ConvertTo-Json -Depth 5)
    } else {
        Write-Host ("README_STATUS: {0}" -f $contract.Status) -ForegroundColor Cyan
        Write-Host ("README_SOURCE: {0}" -f $(if ($contract.Path) { $contract.Path } else { '(none)' }))
        if ($contract.You) { Write-Host ("README_YOU: {0}" -f $contract.You) }
        Write-Host ("README_ADMINS ({0}): {1}" -f $contract.AuthorizedAdmins.Count, ($contract.AuthorizedAdmins -join ', '))
        Write-Host ("README_USERS ({0}): {1}" -f $contract.AuthorizedUsers.Count, ($contract.AuthorizedUsers -join ', '))
        Write-Host ("README_SERVICES ({0}): {1}" -f $contract.CriticalServices.Count, $(if ($contract.CriticalServices.Count) { $contract.CriticalServices -join ', ' } else { 'none found' }))
        Write-Host ("README_SERVICE_NAMES: {0}" -f ($contract.ServiceNames -join ', '))
        Write-Host ("README_FIREWALL_KEYWORDS: {0}" -f ($contract.FirewallKeywords -join ', '))
        Write-Host ("README_PASSWORDS_REDACTED: {0}" -f $contract.PasswordLinesRedacted)
        foreach ($n in @($contract.Notes)) { Write-Host ("  [NOTE] {0}" -f $n) -ForegroundColor Yellow }
    }
    if ($contract.Status -in 'README_MISSING', 'README_ERROR') { exit 1 } else { exit 0 }
}

$modeLabel = if ($AuditOnly) { 'AUDIT ONLY (read-only)' } elseif ($dryRun) { 'AUDIT + DRY-RUN PREVIEW (pass -Apply to enforce)' } else { 'APPLY MODE' }
Write-Log "Windows Server 2022 Defense v$ScriptVersion  [$modeLabel]" 'Cyan'
Write-Log "Profile: $resolvedProfile   DomainJoined: $inDomain   RDP Session: $isRdpSess   AllowDomainChanges: $([bool]$AllowDomainChanges)   OS: $($osInfo.Caption) (build $buildNum)   User: $meName"
if ($productType -ne 1 -and $buildNum -ne 20348) {
    Write-Log "  [INFO] Tuned for Windows Server 2022 (build 20348); running on build $buildNum." 'Yellow'
}

if ($isAdmin -and -not $NoLog) {
    try {
        Ensure-LockedDir -Path $baseDir
        Ensure-LockedDir -Path $reportRoot
        $script:LogFile = Join-Path $reportRoot "server2022-$stamp.log"
        $script:LogLines | ForEach-Object { Add-Content -LiteralPath $script:LogFile -Value $_ -Encoding UTF8 }
    } catch {}
}

if (-not $SkipAudit) { Invoke-Server2022Audit }
if ($AuditOnly) {
    if ($script:LogFile) { Write-Log "Report saved (ACL-locked): $script:LogFile" 'Cyan' }
    if ($script:AuditStats.Fail -gt 0) { exit 10 } else { exit 0 }
}

# ------------------------------------------------------------------ BACKUP (APPLY MODE - FAIL CLOSED)
Write-Step 'Backup current server configuration (ACL-locked to SYSTEM + Administrators)'
if (-not $dryRun) {
    try {
        Ensure-LockedDir -Path $backupRoot
        Ensure-LockedDir -Path $backupDir
        $script:LogFile = Join-Path $backupDir 'server2022-harden.log'
        $script:LogLines | ForEach-Object { Add-Content -LiteralPath $script:LogFile -Value $_ -Encoding UTF8 }
        Save-JsonManifest -FileName 'reg-manifest.json' -Items $script:RegHistory
        Save-JsonManifest -FileName 'services-manifest.json' -Items $script:ServiceHistory

        $secOut = Join-Path $backupDir 'secpol-before.inf'
        & $exeSecedit /export /cfg $secOut /quiet | Out-Null
        if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $secOut) -or (Get-Item -LiteralPath $secOut).Length -le 0) {
            throw "secedit /export backup failed (exit $LASTEXITCODE)"
        }
        $audOut = Join-Path $backupDir 'auditpol-before.csv'
        & $exeAuditpol /backup /file:$audOut | Out-Null
        if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $audOut) -or (Get-Item -LiteralPath $audOut).Length -le 0) {
            throw "auditpol /backup failed (exit $LASTEXITCODE)"
        }
        $fwOut = Join-Path $backupDir 'firewall-before.wfw'
        & $exeNetsh advfirewall export $fwOut | Out-Null
        if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $fwOut) -or (Get-Item -LiteralPath $fwOut).Length -le 0) {
            throw "netsh advfirewall export failed (exit $LASTEXITCODE)"
        }
        $lpolSrc = Join-Path $sys32 'GroupPolicy\Machine\Registry.pol'
        $lgptSrc = Join-Path $sys32 'GroupPolicy\gpt.ini'
        if (Test-Path -LiteralPath $lpolSrc) { Copy-Item -LiteralPath $lpolSrc -Destination (Join-Path $backupDir 'local-Registry.pol') -Force -ErrorAction Stop }
        if (Test-Path -LiteralPath $lgptSrc) { Copy-Item -LiteralPath $lgptSrc -Destination (Join-Path $backupDir 'local-gpt.ini') -Force -ErrorAction Stop }
        Write-Log "  Backup verified (restricted ACL): $backupDir" 'Green'
        Write-Log "  Rollback command: .\Windows-Server-2022.ps1 -Rollback Latest" 'DarkGray'
    } catch {
        Write-Log "  [ERROR] Pre-change backup failed - aborting -Apply before modifying any system settings: $($_.Exception.Message)" 'Red'
        exit 1
    }
} else {
    Write-Log "  [DRY-RUN] would create and verify ACL-locked backup at $backupDir" 'Yellow'
}

# ------------------------------------------------------------------ 1. ACCOUNT POLICY & SURGICAL USER RIGHTS
Write-Step 'Account policy (password, lockout) & surgical user rights'
if ($isDC) {
    if ($GpoScope -eq 'DefaultPoliciesOnly' -and $AllowDomainChanges) {
        try {
            Import-Module ActiveDirectory -ErrorAction Stop
            Import-Module GroupPolicy -ErrorAction Stop
            $domObj = Get-ADDomain -ErrorAction Stop
            $pdc    = $domObj.PDCEmulator
            $ddp    = '{31B2F340-016D-11D2-945F-00C04FB984F9}'
            if (-not $dryRun) {
                $gpoBak = Join-Path $backupDir 'gpo-backups'
                New-Item -ItemType Directory -Path $gpoBak -Force | Out-Null
                Backup-GPO -Guid $ddp.Trim('{}') -Path $gpoBak -Server $pdc -ErrorAction Stop | Out-Null
            }
            $gpoDN  = "CN=$ddp,CN=Policies,CN=System,$($domObj.DistinguishedName)"
            $gpoAD  = Get-ADObject -Identity $gpoDN -Server $pdc -Properties versionNumber -ErrorAction Stop
            $gpoDir = "\\$pdc\SYSVOL\$($domObj.DNSRoot)\Policies\$ddp"
            $tmpl   = Join-Path $gpoDir 'MACHINE\Microsoft\Windows NT\SecEdit\GptTmpl.inf'
            $gptIni = Join-Path $gpoDir 'GPT.INI'
            if (-not (Test-Path -LiteralPath $tmpl)) { throw "Default Domain Policy template not found at $tmpl" }

            $want = [ordered]@{
                'System Access'   = [ordered]@{ MinimumPasswordAge = 1; MaximumPasswordAge = 60; MinimumPasswordLength = 14; PasswordComplexity = 1; PasswordHistorySize = 24; ClearTextPassword = 0; LockoutBadCount = 10; ResetLockoutCount = 30; LockoutDuration = 30 }
                'Kerberos Policy' = [ordered]@{ MaxTicketAge = 10; MaxRenewAge = 7; MaxServiceAge = 600; MaxClockSkew = 5; TicketValidateClient = 1 }
            }
            $lines = New-Object System.Collections.Generic.List[string]
            ([IO.File]::ReadAllText($tmpl) -split "`r?`n") | ForEach-Object { $lines.Add($_) }
            $changed = @()
            foreach ($sec in $want.Keys) {
                $hdr = -1; for ($i = 0; $i -lt $lines.Count; $i++) { if ($lines[$i].Trim() -ieq "[$sec]") { $hdr = $i; break } }
                if ($hdr -lt 0) { $lines.Add("[$sec]"); $hdr = $lines.Count - 1 }
                $end = $lines.Count; for ($i = $hdr + 1; $i -lt $lines.Count; $i++) { if ($lines[$i].Trim().StartsWith('[')) { $end = $i; break } }
                foreach ($k in $want[$sec].Keys) {
                    $v = $want[$sec][$k]; $found = $false
                    for ($i = $hdr + 1; $i -lt $end; $i++) {
                        if ($lines[$i] -match "^\s*$k\s*=\s*(.*)$") {
                            $found = $true
                            if ($Matches[1].Trim() -ne "$v") { $changed += "$k $($Matches[1].Trim()) -> $v"; $lines[$i] = "$k = $v" }
                            break
                        }
                    }
                    if (-not $found) { $lines.Insert($end, "$k = $v"); $end++; $changed += "$k (not set) -> $v" }
                }
            }
            if ($changed.Count -eq 0) { Write-Log "  [OK] Default Domain Policy on PDC ($pdc) already meets baseline" 'Green' }
            elseif ($dryRun) { foreach ($c in $changed) { Write-Log "  [DRY-RUN] would update Default Domain Policy on $pdc : $c" 'Yellow' } }
            else {
                [IO.File]::WriteAllText($tmpl, ($lines -join "`r`n"), [Text.Encoding]::Unicode)
                $ini = [IO.File]::ReadAllText($gptIni)
                $fileVer = if ($ini -match '(?im)^\s*Version\s*=\s*(\d+)') { [uint32]$Matches[1] } else { [uint32]0 }
                $curVer  = [uint32][Math]::Max([int64]$fileVer, [int64]$gpoAD.versionNumber)
                $compLo  = ($curVer -band 0x0000FFFF) + 1; if ($compLo -gt 0xFFFF) { $compLo = 1 }
                $newVer  = [uint32](($curVer -band 0xFFFF0000) -bor $compLo)
                if ($ini -match '(?im)^\s*Version\s*=') { $ini = [regex]::Replace($ini, '(?im)^(\s*Version\s*=\s*)\d+', "`${1}$newVer") } else { $ini = $ini.TrimEnd() + "`r`nVersion=$newVer`r`n" }
                [IO.File]::WriteAllText($gptIni, $ini, [Text.Encoding]::ASCII)
                Set-ADObject -Identity $gpoDN -Server $pdc -Replace @{ versionNumber = [int]$newVer } -ErrorAction Stop
                foreach ($c in $changed) { Write-Log "  [SET] Default Domain Policy ($pdc): $c" 'Green' }
            }
        } catch { $script:FailCount++; Write-Log "  [FAILED] Default Domain Policy update: $($_.Exception.Message)" 'Red' }
    } else {
        Write-Log '  [SKIP-AD] Domain Controller detected: skipping Default Domain Policy edit (requires both -AllowDomainChanges and -GpoScope DefaultPoliciesOnly).' 'Yellow'
    }
} elseif ($isAdmin) {
    $tmpSec = Join-Path $env:TEMP "ws22-secpol-$stamp.inf"
    $curRights = @{}
    try {
        & $exeSecedit /export /cfg $tmpSec /areas USER_RIGHTS /quiet | Out-Null
        if (Test-Path -LiteralPath $tmpSec) {
            $inPr = $false
            foreach ($line in Get-Content -LiteralPath $tmpSec) {
                if ($line -match '^\s*\[(.+)\]\s*$') { $inPr = ($Matches[1] -ieq 'Privilege Rights'); continue }
                if ($inPr -and $line -match '^\s*([^=]+?)\s*=\s*(.*)$') { $curRights[$Matches[1].Trim()] = $Matches[2].Trim() }
            }
        }
    } finally { if (Test-Path -LiteralPath $tmpSec) { Remove-Item -LiteralPath $tmpSec -Force -ErrorAction SilentlyContinue } }

    $rightsDiff = Build-HardenedUserRights -CurrentRights $curRights
    $prLines = @(); foreach ($rk in $rightsDiff.Keys) { $prLines += ("$rk = $($rightsDiff[$rk])").TrimEnd() }
    $infLines = @(
        '[Unicode]', 'Unicode=yes', '[Version]', 'signature="$CHICAGO$"', 'Revision=1',
        '[System Access]',
        'MinimumPasswordAge = 1', 'MaximumPasswordAge = 60', 'MinimumPasswordLength = 14',
        'PasswordComplexity = 1', 'PasswordHistorySize = 24', 'ClearTextPassword = 0',
        'LockoutBadCount = 10', 'LockoutDuration = 30', 'ResetLockoutCount = 30',
        'EnableGuestAccount = 0', 'LSAAnonymousNameLookup = 0'
    )
    if ($prLines.Count -gt 0) { $infLines += '[Privilege Rights]'; $infLines += $prLines }
    Invoke-Action 'apply Server 2022 password/lockout policy and surgical user rights (secedit)' {
        $infPath = Join-Path $backupDir 'hardened.inf'; $dbPath = Join-Path $backupDir 'hardened.sdb'
        $infLines | Set-Content -LiteralPath $infPath -Encoding Unicode
        $areas = if ($prLines.Count -gt 0) { 'SECURITYPOLICY', 'USER_RIGHTS' } else { 'SECURITYPOLICY' }
        $out = & $exeSecedit /configure /db $dbPath /cfg $infPath /areas @areas /quiet 2>&1
        if ($LASTEXITCODE -ne 0) { throw "secedit exit $LASTEXITCODE : $out" }
    }
}

# ------------------------------------------------------------------ 2. GRANULAR CIS SERVER 2022 AUDIT POLICY
Write-Step 'CIS Server 2022 granular audit policy & event logs'
Set-HardenedReg 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'SCENoApplyLegacyAuditPolicy' 1
Set-HardenedReg 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit' 'ProcessCreationIncludeCmdLine_Enabled' 1
Set-HardenedReg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' 'EnableScriptBlockLogging' 1
Set-HardenedReg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging' 'EnableModuleLogging' 1
Set-HardenedReg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging\ModuleNames' '*' '*' 'String'

$cisAudit = @(
    @{ Guid = '{0CCE923F-69AE-11D9-BED3-505054503030}'; S = 'enable';  F = 'enable';  Name = 'Credential Validation' }
    @{ Guid = '{0CCE9242-69AE-11D9-BED3-505054503030}'; S = 'enable';  F = 'enable';  Name = 'Kerberos Authentication Service' }
    @{ Guid = '{0CCE9240-69AE-11D9-BED3-505054503030}'; S = 'enable';  F = 'enable';  Name = 'Kerberos Service Ticket Operations' }
    @{ Guid = '{0CCE9235-69AE-11D9-BED3-505054503030}'; S = 'enable';  F = 'enable';  Name = 'User Account Management' }
    @{ Guid = '{0CCE9237-69AE-11D9-BED3-505054503030}'; S = 'enable';  F = 'enable';  Name = 'Security Group Management' }
    @{ Guid = '{0CCE9236-69AE-11D9-BED3-505054503030}'; S = 'enable';  F = 'disable'; Name = 'Computer Account Management' }
    @{ Guid = '{0CCE923A-69AE-11D9-BED3-505054503030}'; S = 'enable';  F = 'enable';  Name = 'Other Account Management Events' }
    @{ Guid = '{0CCE922B-69AE-11D9-BED3-505054503030}'; S = 'enable';  F = 'enable';  Name = 'Process Creation' }
    @{ Guid = '{0CCE9215-69AE-11D9-BED3-505054503030}'; S = 'enable';  F = 'enable';  Name = 'Logon' }
    @{ Guid = '{0CCE9216-69AE-11D9-BED3-505054503030}'; S = 'enable';  F = 'disable'; Name = 'Logoff' }
    @{ Guid = '{0CCE9217-69AE-11D9-BED3-505054503030}'; S = 'enable';  F = 'enable';  Name = 'Account Lockout' }
    @{ Guid = '{0CCE921B-69AE-11D9-BED3-505054503030}'; S = 'enable';  F = 'disable'; Name = 'Special Logon' }
    @{ Guid = '{0CCE921C-69AE-11D9-BED3-505054503030}'; S = 'enable';  F = 'enable';  Name = 'Other Logon/Logoff Events' }
    @{ Guid = '{0CCE9243-69AE-11D9-BED3-505054503030}'; S = 'enable';  F = 'enable';  Name = 'Group Membership' }
    @{ Guid = '{0CCE9224-69AE-11D9-BED3-505054503030}'; S = 'enable';  F = 'enable';  Name = 'File Share' }
    @{ Guid = '{0CCE9244-69AE-11D9-BED3-505054503030}'; S = 'disable'; F = 'enable';  Name = 'Detailed File Share (Failure)' }
    @{ Guid = '{0CCE9245-69AE-11D9-BED3-505054503030}'; S = 'enable';  F = 'enable';  Name = 'Removable Storage' }
    @{ Guid = '{0CCE922F-69AE-11D9-BED3-505054503030}'; S = 'enable';  F = 'enable';  Name = 'Audit Policy Change' }
    @{ Guid = '{0CCE9230-69AE-11D9-BED3-505054503030}'; S = 'enable';  F = 'disable'; Name = 'Authentication Policy Change' }
    @{ Guid = '{0CCE9231-69AE-11D9-BED3-505054503030}'; S = 'enable';  F = 'disable'; Name = 'Authorization Policy Change' }
    @{ Guid = '{0CCE9232-69AE-11D9-BED3-505054503030}'; S = 'enable';  F = 'enable';  Name = 'MPSSVC Rule-Level Policy Change' }
    @{ Guid = '{0CCE9228-69AE-11D9-BED3-505054503030}'; S = 'enable';  F = 'enable';  Name = 'Sensitive Privilege Use' }
    @{ Guid = '{0CCE9210-69AE-11D9-BED3-505054503030}'; S = 'enable';  F = 'disable'; Name = 'Security State Change' }
    @{ Guid = '{0CCE9211-69AE-11D9-BED3-505054503030}'; S = 'enable';  F = 'disable'; Name = 'Security System Extension' }
    @{ Guid = '{0CCE9212-69AE-11D9-BED3-505054503030}'; S = 'enable';  F = 'enable';  Name = 'System Integrity' }
    @{ Guid = '{0CCE9214-69AE-11D9-BED3-505054503030}'; S = 'enable';  F = 'enable';  Name = 'Other System Events' }
    @{ Guid = '{0CCE9248-69AE-11D9-BED3-505054503030}'; S = 'enable';  F = 'enable';  Name = 'PNP Activity' }
)
if ($isDC) {
    $cisAudit += @(
        @{ Guid = '{0CCE923B-69AE-11D9-BED3-505054503030}'; S = 'enable'; F = 'enable'; Name = 'Directory Service Access' }
        @{ Guid = '{0CCE923C-69AE-11D9-BED3-505054503030}'; S = 'enable'; F = 'enable'; Name = 'Directory Service Changes' }
    )
}
Invoke-Action "configure $($cisAudit.Count) CIS Server 2022 audit subcategories" {
    foreach ($a in $cisAudit) {
        & $exeAuditpol /set /subcategory:$($a.Guid) /success:$($a.S) /failure:$($a.F) | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "auditpol failed on $($a.Name) (exit $LASTEXITCODE)" }
    }
}
$elRoot = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog'
Set-HardenedReg "$elRoot\Security"    'MaxSize' 196608
Set-HardenedReg "$elRoot\Application" 'MaxSize' 65536
Set-HardenedReg "$elRoot\System"      'MaxSize' 65536
Set-HardenedReg "$elRoot\Setup"       'MaxSize' 32768
Invoke-Action 'set PowerShell Operational log size to 64 MB' {
    & $exeWevtutil sl 'Microsoft-Windows-PowerShell/Operational' /ms:67108864 | Out-Null
}

# ------------------------------------------------------------------ 3. SERVER LSA, UAC, KERNEL, IE ESC, WINRM & AD
Write-Step 'Server 2022 security options (LSA, UAC, PrintNightmare, IE ESC, WinRM, Netlogon)'
$LSA = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
$LS  = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'
$LW  = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters'
$SYS = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'

Set-HardenedReg $LSA 'RestrictAnonymousSAM' 1
Set-HardenedReg $LSA 'RestrictAnonymous' 1
Set-HardenedReg $LSA 'EveryoneIncludesAnonymous' 0
Set-HardenedReg $LSA 'NoLMHash' 1
Set-HardenedReg $LSA 'LimitBlankPasswordUse' 1
Set-HardenedReg $LSA 'DisableDomainCreds' 1
Set-HardenedReg $LSA 'ForceGuest' 0
Set-HardenedReg $LSA 'RunAsPPL' 1
Set-HardenedReg "$LSA\MSV1_0" 'allownullsessionfallback' 0
Set-HardenedReg 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' 'UseLogonCredential' 0
Set-HardenedReg "$SYS\CredSSP\Parameters" 'AllowEncryptionOracle' 0
Set-HardenedReg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CredentialsDelegation' 'AllowProtectedCreds' 1

$curDra = Get-RegValSafe $LSA 'DisableRestrictedAdmin'
if ($BlockRestrictedAdmin -or ($curDra -eq 0 -and -not $AllowRestrictedAdmin)) { Set-HardenedReg $LSA 'DisableRestrictedAdmin' 1 }
if ($strictAuthOn) {
    Set-HardenedReg $LSA 'LmCompatibilityLevel' 5
    Set-HardenedReg "$LSA\MSV1_0" 'NTLMMinClientSec' 537395200
    Set-HardenedReg "$LSA\MSV1_0" 'NTLMMinServerSec' 537395200
}
if ($EnforceKerberosAesOnly) {
    Set-HardenedReg 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Kerberos\Parameters' 'SupportedEncryptionTypes' 2147483640
}

$wl = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
Remove-HardenedReg -Path $wl -Name 'DefaultPassword' -Sensitive
if ([string](Get-RegValSafe $wl 'AutoAdminLogon') -eq '1') { Set-HardenedReg $wl 'AutoAdminLogon' '0' 'String' }
Set-HardenedReg $wl 'AllocateCDRoms' '1' 'String'
Set-HardenedReg $wl 'SCRemoveOption' '1' 'String'

# Installer & Attachment Zone across HKLM + all loaded user hives
Set-HardenedReg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer' 'AlwaysInstallElevated' 0
Set-HardenedReg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer' 'EnableUserControl' 0
Set-HardenedReg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer' 'SafeForScripting' 0
Set-HardenedReg 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Attachments' 'SaveZoneInformation' 2
foreach ($uh in Get-LoadedUserHives) {
    Set-HardenedReg "$uh\SOFTWARE\Policies\Microsoft\Windows\Installer" 'AlwaysInstallElevated' 0
    Set-HardenedReg "$uh\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Attachments" 'SaveZoneInformation' 2
}

# Strict Server UAC (auto-deny standard user elevation)
Set-HardenedReg $SYS 'EnableLUA' 1
Set-HardenedReg $SYS 'ConsentPromptBehaviorAdmin' 2
Set-HardenedReg $SYS 'ConsentPromptBehaviorUser' 0
Set-HardenedReg $SYS 'PromptOnSecureDesktop' 1
Set-HardenedReg $SYS 'EnableInstallerDetection' 1
Set-HardenedReg $SYS 'EnableSecureUIAPaths' 1
Set-HardenedReg $SYS 'EnableVirtualization' 1
Set-HardenedReg $SYS 'DisableCAD' 0
Set-HardenedReg $SYS 'DontDisplayLastUserName' 1
Set-HardenedReg $SYS 'InactivityTimeoutSecs' 900
Set-HardenedReg $SYS 'ShutdownWithoutLogon' 0
Set-HardenedReg $SYS 'DisableAutomaticRestartSignOn' 1
if ($inDomain -or $EnforceStrictWorkgroupUac -or $isLab) {
    Set-HardenedReg $SYS 'FilterAdministratorToken' 1
    if (-not $isDC) { Set-HardenedReg $SYS 'LocalAccountTokenFilterPolicy' 0 }
}

# Server Kernel, DLL hijacking, Name Resolution, PrintNightmare, AutoPlay, IE ESC, WinRM, Hardened UNC
Set-HardenedReg 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' 'SafeDllSearchMode' 1
Set-HardenedReg 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' 'CWDIllegalInDllSearch' 2
Set-HardenedReg 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' 'ProtectionMode' 1
Set-HardenedReg 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\kernel' 'DisableExceptionChainValidation' 0
Set-HardenedReg 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\kernel' 'ObCaseInsensitive' 1
Set-HardenedReg 'HKLM:\SYSTEM\CurrentControlSet\Policies\EarlyLaunch' 'DriverLoadPolicy' 3
Set-HardenedReg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' 'EnableMulticast' 0
Set-HardenedReg 'HKLM:\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters' 'EnableMDNS' 0
Set-HardenedReg 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\WinHttp' 'DisableWpad' 1
Set-HardenedReg 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters' 'DisableIPSourceRouting' 2
Set-HardenedReg 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters' 'DisableIPSourceRouting' 2
Set-HardenedReg 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters' 'EnableICMPRedirect' 0
Set-HardenedReg 'HKLM:\SYSTEM\CurrentControlSet\Services\NetBT\Parameters' 'NoNameReleaseOnDemand' 1
Set-HardenedReg 'HKLM:\SYSTEM\CurrentControlSet\Control\Print\Providers\LanMan Print Services\Servers' 'AddPrinterDrivers' 1
Set-HardenedReg 'HKLM:\SYSTEM\CurrentControlSet\Control\Print' 'RpcAuthnLevelPrivacyEnabled' 1
Set-HardenedReg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint' 'RestrictDriverInstallationToAdministrators' 1
Set-HardenedReg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint' 'NoWarningNoElevationOnInstall' 0
Set-HardenedReg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint' 'UpdatePromptSettings' 0
Set-HardenedReg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers' 'DisableWebPnPDownload' 1
Set-HardenedReg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers' 'DisableHTTPPrinting' 1
Set-HardenedReg 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' 'NoDriveTypeAutoRun' 255
Set-HardenedReg 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' 'NoAutorun' 1
Set-HardenedReg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Explorer' 'NoAutoplayfornonVolume' 1
Set-HardenedReg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System' 'EnableSmartScreen' 1
Set-HardenedReg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System' 'ShellSmartScreenLevel' 'Block' 'String'
Set-HardenedReg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System' 'DontDisplayNetworkSelectionUI' 1
Set-HardenedReg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System' 'DontEnumerateConnectedUsers' 1
Set-HardenedReg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System' 'BlockDomainPicturePassword' 1
Set-HardenedReg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System' 'AllowDomainPINLogon' 0
Set-HardenedReg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Network Connections' 'NC_AllowNetBridge_NLA' 0
Set-HardenedReg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Network Connections' 'NC_ShowSharedAccessUI' 0
Set-HardenedReg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Network Connections' 'NC_StdDomainUserSetLocation' 1
Set-HardenedReg 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters' 'RequireSignOrSeal' 1
Set-HardenedReg 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters' 'SealSecureChannel' 1
Set-HardenedReg 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters' 'SignSecureChannel' 1
Set-HardenedReg 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters' 'RequireStrongKey' 1
Set-HardenedReg 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters' 'DisablePasswordChange' 0
Set-HardenedReg 'HKLM:\SYSTEM\CurrentControlSet\Services\LDAP' 'LDAPClientIntegrity' 1

# IE Enhanced Security Configuration (Windows Server)
foreach ($escId in '{A509B1A7-37EF-4b3f-8CFC-4F3A74704073}', '{A509B1A8-37EF-4b3f-8CFC-4F3A74704073}') {
    $escKey = "HKLM:\SOFTWARE\Microsoft\Active Setup\Installed Components\$escId"
    if (Test-Path -LiteralPath $escKey) { Set-HardenedReg $escKey 'IsInstalled' 1 }
}

foreach ($side in 'Service', 'Client') {
    Set-HardenedReg "HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\$side" 'AllowBasic' 0
    Set-HardenedReg "HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\$side" 'AllowUnencryptedTraffic' 0
}
Set-HardenedReg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Client' 'AllowDigest' 0
Set-HardenedReg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service' 'DisableRunAs' 1

$hpKey = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\NetworkProvider\HardenedPaths'
foreach ($share in '\\*\SYSVOL', '\\*\NETLOGON') {
    Set-HardenedReg $hpKey $share 'RequireMutualAuthentication=1, RequireIntegrity=1, RequirePrivacy=1' 'String'
}
if ((Get-RegValSafe 'Registry::HKEY_CLASSES_ROOT\Microsoft.PowerShellScript.1\Shell' '') -eq '0') {
    Set-HardenedReg 'Registry::HKEY_CLASSES_ROOT\Microsoft.PowerShellScript.1\Shell' '' 'Open' 'String'
}

if ($DisableNetBios) {
    $safeNb = $true
    if ($isDC) {
        $myIps  = @(Get-NetIPAddress -ErrorAction SilentlyContinue | ForEach-Object { $_.IPAddress })
        $dnsSrv = @(Get-DnsClientServerAddress -ErrorAction SilentlyContinue | ForEach-Object { $_.ServerAddresses } | Select-Object -Unique)
        if (-not @($dnsSrv | Where-Object { $_ -match '^(127\.|::1$)' -or $myIps -contains $_ }).Count) { $safeNb = $false; Write-Log '  [WARN] Skipping NetBIOS disable: DC DNS does not point to itself.' 'Yellow' }
    }
    if ($safeNb) {
        Invoke-Action 'disable NetBIOS over TCP/IP via CIM' {
            foreach ($nic in @(Get-CimInstance -ClassName Win32_NetworkAdapterConfiguration -Filter 'IPEnabled = TRUE' -ErrorAction Stop)) {
                if ($nic.TcpipNetbiosOptions -ne 2) {
                    $res = Invoke-CimMethod -InputObject $nic -MethodName SetTcpipNetbios -Arguments @{ TcpipNetbiosOptions = [uint32]2 } -ErrorAction Stop
                    if ($res.ReturnValue -notin 0, 1) { throw "Adapter $($nic.Description) returned $($res.ReturnValue)" }
                }
            }
        }
    }
}

# Member Server vs Domain Controller specific hardening
if (-not $isDC) {
    Set-HardenedReg $LS 'NullSessionPipes' ([string[]]@()) 'MultiString'
    Set-HardenedReg $LSA 'RestrictRemoteSAM' 'O:BAG:BAD:(A;;RC;;;BA)' 'String'
} else {
    if ($strictAuthOn) {
        Set-HardenedReg 'HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters' 'LDAPServerIntegrity' 2
        Set-HardenedReg 'HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters' 'LdapEnforceChannelBinding' 2
    }
    Set-HardenedReg 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters' 'RefusePasswordChange' 0
    Set-HardenedReg 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters' 'FullSecureChannelProtection' 1
    Set-HardenedReg $LSA 'SubmitControl' 0
    Remove-HardenedReg $LSA 'DsrmAdminLogonBehavior'
    Remove-HardenedReg 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters' 'VulnerableChannelAllowList'

    if (-not $AllowDomainChanges) {
        Write-Log '  [SKIP-AD] Domain-wide AD changes (dsHeuristics, MachineAccountQuota, Pre-Win2000 group, SYSVOL/NETLOGON shares) skipped by default; pass -AllowDomainChanges to apply.' 'Yellow'
    } else {
        Import-Module ActiveDirectory -ErrorAction SilentlyContinue
        if (Get-Command Get-ADDomain -ErrorAction SilentlyContinue) {
            $domObj = Get-ADDomain -ErrorAction SilentlyContinue
            if ($domObj) {
                $dsPath = "CN=Directory Service,CN=Windows NT,CN=Services,$((Get-ADRootDSE).configurationNamingContext)"
                $dsh = (Get-ADObject $dsPath -Properties dsHeuristics -ErrorAction SilentlyContinue).dsHeuristics
                if ($dsh -and $dsh.Length -ge 7 -and $dsh[6] -eq '2') {
                    $newDsh = $dsh.Substring(0, 6) + '0' + $dsh.Substring(7)
                    $script:AdHistory.Add([pscustomobject]@{ Kind = 'ADObject'; Identity = $dsPath; Attribute = 'dsHeuristics'; OldValue = $dsh })
                    Save-JsonManifest -FileName 'ad-manifest.json' -Items $script:AdHistory
                    Invoke-Action "clear anonymous LDAP flag in dsHeuristics ('$dsh')" {
                        if ($newDsh -match '^0+$') { Set-ADObject $dsPath -Clear dsHeuristics -ErrorAction Stop }
                        else { Set-ADObject $dsPath -Replace @{ dsHeuristics = $newDsh } -ErrorAction Stop }
                    }
                }
                $maq = (Get-ADObject $domObj.DistinguishedName -Properties 'ms-DS-MachineAccountQuota' -ErrorAction SilentlyContinue).'ms-DS-MachineAccountQuota'
                if ($maq -gt 0) {
                    $script:AdHistory.Add([pscustomobject]@{ Kind = 'ADDomain'; Identity = $domObj.DistinguishedName; Attribute = 'ms-DS-MachineAccountQuota'; OldValue = $maq })
                    Save-JsonManifest -FileName 'ad-manifest.json' -Items $script:AdHistory
                    Invoke-Action "set ms-DS-MachineAccountQuota $maq -> 0" { Set-ADDomain -Identity $domObj -Replace @{ 'ms-DS-MachineAccountQuota' = 0 } -ErrorAction Stop }
                }
                $pw2k = Get-ADGroup -Identity 'S-1-5-32-554' -Properties member -ErrorAction SilentlyContinue
                if ($pw2k) {
                    foreach ($m in @($pw2k.member | Where-Object { $_ -match '^CN=(S-1-1-0|S-1-5-7),' })) {
                        $m2 = $m
                        $script:AdHistory.Add([pscustomobject]@{ Kind = 'ADGroupMember'; Identity = 'S-1-5-32-554'; RemovedMember = $m2 })
                        Save-JsonManifest -FileName 'ad-manifest.json' -Items $script:AdHistory
                        Invoke-Action "remove Everyone/Anonymous ($m2) from Pre-Windows 2000 Compatible Access" { Set-ADGroup -Identity $pw2k -Remove @{ member = $m2 } -ErrorAction Stop }
                    }
                }
            }
        }
        foreach ($shn in 'SYSVOL', 'NETLOGON') {
            foreach ($a in @(Get-SmbShareAccess -Name $shn -ErrorAction SilentlyContinue | Where-Object { $_.AccountName -match '^Everyone$' -and "$($_.AccessControlType)" -eq 'Allow' -and "$($_.AccessRight)" -in 'Full', 'Change' })) {
                $sh2 = $shn
                $script:AdHistory.Add([pscustomobject]@{ Kind = 'SmbShareAccess'; Share = $sh2; Account = 'Everyone'; OldRight = [string]$a.AccessRight })
                Save-JsonManifest -FileName 'ad-manifest.json' -Items $script:AdHistory
                Invoke-Action "lock $sh2 share permission for Everyone -> Read" {
                    Revoke-SmbShareAccess -Name $sh2 -AccountName Everyone -Force -ErrorAction Stop | Out-Null
                    Grant-SmbShareAccess  -Name $sh2 -AccountName Everyone -AccessRight Read -Force -ErrorAction Stop | Out-Null
                }
            }
        }
    }
}

# ------------------------------------------------------------------ 4. SERVER SCHANNEL TLS 1.2/1.3 (OPT-IN)
if ($EnforceTls12Plus) {
    Write-Step 'Server 2022 SCHANNEL TLS 1.2/1.3 & .NET strong crypto'
    $sch = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL'
    foreach ($proto in 'Multi-Protocol Unified Hello', 'PCT 1.0', 'SSL 2.0', 'SSL 3.0', 'TLS 1.0', 'TLS 1.1') {
        foreach ($side in 'Client', 'Server') { Set-HardenedReg "$sch\Protocols\$proto\$side" 'Enabled' 0; Set-HardenedReg "$sch\Protocols\$proto\$side" 'DisabledByDefault' 1 }
    }
    foreach ($side in 'Client', 'Server') {
        Set-HardenedReg "$sch\Protocols\TLS 1.2\$side" 'Enabled' 1; Set-HardenedReg "$sch\Protocols\TLS 1.2\$side" 'DisabledByDefault' 0
        if ($buildNum -ge 20348) { Set-HardenedReg "$sch\Protocols\TLS 1.3\$side" 'Enabled' 1; Set-HardenedReg "$sch\Protocols\TLS 1.3\$side" 'DisabledByDefault' 0 }
    }
    foreach ($weakCipher in 'DES 56/56', 'NULL', 'RC2 40/128', 'RC2 56/128', 'RC2 128/128', 'RC4 40/128', 'RC4 56/128', 'RC4 64/128', 'RC4 128/128', 'Triple DES 168') {
        Set-HardenedReg "$sch\Ciphers\$weakCipher" 'Enabled' 0
    }
    foreach ($strongCipher in 'AES 128/128', 'AES 256/256') { Set-HardenedReg "$sch\Ciphers\$strongCipher" 'Enabled' -1 }
    Set-HardenedReg "$sch\Hashes\MD5" 'Enabled' 0
    Set-HardenedReg "$sch\KeyExchangeAlgorithms\Diffie-Hellman" 'ServerMinKeyBitLength' 2048
    foreach ($netKey in @('HKLM:\SOFTWARE\Microsoft\.NETFramework\v2.0.50727', 'HKLM:\SOFTWARE\Wow6432Node\Microsoft\.NETFramework\v2.0.50727', 'HKLM:\SOFTWARE\Microsoft\.NETFramework\v4.0.30319', 'HKLM:\SOFTWARE\Wow6432Node\Microsoft\.NETFramework\v4.0.30319')) {
        Set-HardenedReg $netKey 'SchUseStrongCrypto' 1
        Set-HardenedReg $netKey 'SystemDefaultTlsVersions' 1
    }
}

# ------------------------------------------------------------------ 5. SERVER ROLES: SMB, RDP, IIS & DNS
Write-Step 'Server roles hardening (SMB, RDP, IIS, DNS)'
Set-HardenedReg $LS 'EnableSecuritySignature' 1
Set-HardenedReg $LS 'RestrictNullSessAccess' 1
Set-HardenedReg $LS 'EnableForcedLogOff' 1
Set-HardenedReg $LS 'autodisconnect' 15
Set-HardenedReg $LS 'NullSessionShares' ([string[]]@()) 'MultiString'
Set-HardenedReg $LS 'DisableCompression' 1
Set-HardenedReg $LW 'EnableSecuritySignature' 1
Set-HardenedReg $LW 'EnablePlainTextPassword' 0
Set-HardenedReg $LW 'AllowInsecureGuestAuth' 0
Set-HardenedReg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\LanmanWorkstation' 'AllowInsecureGuestAuth' 0
if ($strictAuthOn) {
    Set-HardenedReg $LS 'RequireSecuritySignature' 1
    Set-HardenedReg $LW 'RequireSecuritySignature' 1
    if (Get-Command Set-SmbClientConfiguration -ErrorAction SilentlyContinue) {
        Invoke-Action 'require SMB client signing' { Set-SmbClientConfiguration -RequireSecuritySignature $true -Force -ErrorAction Stop }
    }
}
if (Get-Command Set-SmbServerConfiguration -ErrorAction SilentlyContinue) {
    $smbArgs = @{ EnableSMB1Protocol = $false; EnableSecuritySignature = $true; Force = $true; ErrorAction = 'Stop' }
    if ($strictAuthOn) { $smbArgs['RequireSecuritySignature'] = $true }
    if ($EnableSmbEncryption) { $smbArgs['EncryptData'] = $true; if ($AllowUnencryptedSmbFallback) { $smbArgs['RejectUnencryptedAccess'] = $false } }
    Invoke-Action "harden SMB server (SMB1=off, requireSign=$strictAuthOn, encrypt=$([bool]$EnableSmbEncryption))" { Set-SmbServerConfiguration @smbArgs }
}
if ((Get-RegValSafe 'HKLM:\SYSTEM\CurrentControlSet\Services\mrxsmb20' 'Start') -eq 4) { Set-HardenedReg 'HKLM:\SYSTEM\CurrentControlSet\Services\mrxsmb20' 'Start' 2 }

$ts  = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
$tsp = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'
Set-HardenedReg "$ts\WinStations\RDP-Tcp" 'UserAuthentication' 1
Set-HardenedReg "$ts\WinStations\RDP-Tcp" 'SecurityLayer' 2
Set-HardenedReg "$ts\WinStations\RDP-Tcp" 'MinEncryptionLevel' 3
Set-HardenedReg $tsp 'UserAuthentication' 1
Set-HardenedReg $tsp 'SecurityLayer' 2
Set-HardenedReg $tsp 'MinEncryptionLevel' 3
Set-HardenedReg $tsp 'DisablePasswordSaving' 1
Set-HardenedReg $tsp 'fPromptForPassword' 1
Set-HardenedReg $tsp 'fDisableCdm' 1
Set-HardenedReg $tsp 'fEncryptRPCTraffic' 1
Set-HardenedReg $tsp 'fAllowToGetHelp' 0
Set-HardenedReg $tsp 'fAllowUnsolicited' 0
Set-HardenedReg 'HKLM:\SYSTEM\CurrentControlSet\Control\Remote Assistance' 'fAllowToGetHelp' 0

# IIS safe hardening (only when W3SVC installed)
if (Get-Service -Name W3SVC -ErrorAction SilentlyContinue) {
    Import-Module WebAdministration -ErrorAction SilentlyContinue
    if (Get-Command Set-WebConfigurationProperty -ErrorAction SilentlyContinue) {
        foreach ($site in @(Get-ChildItem IIS:\Sites -ErrorAction SilentlyContinue)) {
            $ps = "IIS:\Sites\$($site.Name)"; $sn = $site.Name
            if ($site.Bindings.Collection | Where-Object { $_.protocol -like 'http*' }) {
                if (Get-IisVal (Get-WebConfigurationProperty -Filter /system.webServer/directoryBrowse -Name enabled -PSPath $ps -ErrorAction SilentlyContinue)) {
                    Invoke-Action "IIS site '$sn': disable directory browsing" { Set-WebConfigurationProperty -Filter /system.webServer/directoryBrowse -Name enabled -Value $false -PSPath $ps -ErrorAction Stop }
                }
                if ([string](Get-IisVal (Get-WebConfigurationProperty -Filter /system.webServer/httpErrors -Name errorMode -PSPath $ps -ErrorAction SilentlyContinue)) -match '^Detailed') {
                    Invoke-Action "IIS site '$sn': custom error pages" { Set-WebConfigurationProperty -Filter /system.webServer/httpErrors -Name errorMode -Value 'Custom' -PSPath $ps -ErrorAction Stop }
                }
            }
            if (-not $site.logFile.enabled) { Invoke-Action "IIS site '$sn': enable logging" { Set-ItemProperty $ps -Name logFile.enabled -Value $true -ErrorAction Stop } }
        }
        $rsh = Get-IisVal (Get-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Filter 'system.webServer/security/requestFiltering' -Name removeServerHeader -ErrorAction SilentlyContinue)
        if ($null -ne $rsh -and -not $rsh) { Invoke-Action 'IIS: hide Server version header' { Set-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Filter 'system.webServer/security/requestFiltering' -Name removeServerHeader -Value $true -ErrorAction Stop } }
        $xpb = Get-WebConfiguration -PSPath 'MACHINE/WEBROOT/APPHOST' -Filter "system.webServer/httpProtocol/customHeaders/add[@name='X-Powered-By']" -ErrorAction SilentlyContinue
        if ($xpb) { Invoke-Action 'IIS: remove X-Powered-By header' { Remove-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Filter 'system.webServer/httpProtocol/customHeaders' -Name '.' -AtElement @{ name = 'X-Powered-By' } -ErrorAction Stop } }
    }
}

# DNS Server safe hardening (only when DNS installed)
if (Get-Service -Name DNS -ErrorAction SilentlyContinue) {
    if (Get-Command Set-DnsServerPrimaryZone -ErrorAction SilentlyContinue) {
        foreach ($z in @(Get-DnsServerZone -ErrorAction SilentlyContinue | Where-Object { -not $_.IsAutoCreated -and $_.ZoneName -ne 'TrustAnchors' -and $_.ZoneType -eq 'Primary' })) {
            $zn = $z.ZoneName
            if ($z.SecureSecondaries -eq 'TransferAnyServer') { Invoke-Action "DNS zone '$zn': restrict zone transfers to NS" { Set-DnsServerPrimaryZone -Name $zn -SecureSecondaries TransferToZoneNameServer -ErrorAction Stop } }
            if ($z.IsDsIntegrated -and $z.DynamicUpdate -eq 'NonsecureAndSecure') { Invoke-Action "DNS zone '$zn': require secure dynamic updates" { Set-DnsServerPrimaryZone -Name $zn -DynamicUpdate Secure -ErrorAction Stop } }
        }
        $c = Get-DnsServerCache -ErrorAction SilentlyContinue
        if ($c -and -not $c.EnablePollutionProtection) { Invoke-Action 'DNS: enable cache pollution protection' { Set-DnsServerCache -PollutionProtection $true -ErrorAction Stop } }
        $gq = Get-DnsServerGlobalQueryBlockList -ErrorAction SilentlyContinue
        if ($gq -and -not $gq.Enable) { Invoke-Action 'DNS: enable global query block list (wpad/isatap)' { Set-DnsServerGlobalQueryBlockList -Enable $true -ErrorAction Stop } }
    }
    Set-HardenedReg 'HKLM:\SYSTEM\CurrentControlSet\Services\DNS\Parameters' 'TcpReceivePacketSize' 65280
}

# ------------------------------------------------------------------ 6. BACKDOOR CLEANUP, FIREWALL & DEFENDER
Write-Step 'Sign-in screen backdoors, Firewall & Microsoft Defender'
$accTools   = 'sethc.exe', 'utilman.exe', 'osk.exe', 'Magnify.exe', 'Narrator.exe', 'DisplaySwitch.exe', 'AtBroker.exe', 'EaseOfAccessDialog.exe'
$noDebugger = $accTools + @('cmd.exe', 'powershell.exe', 'powershell_ise.exe', 'pwsh.exe', 'regedit.exe', 'mmc.exe', 'msconfig.exe', 'eventvwr.exe', 'explorer.exe',
                            'MsMpEng.exe', 'MpCmdRun.exe', 'SecurityHealthService.exe', 'taskmgr.exe', 'ServerManager.exe', 'sc.exe', 'net.exe', 'net1.exe', 'netsh.exe')
$ifeoRoot   = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options'
foreach ($k in @(Get-ChildItem -LiteralPath $ifeoRoot -ErrorAction SilentlyContinue)) {
    $dbg = $k.GetValue('Debugger', $null)
    if ($dbg -and ($noDebugger -contains $k.PSChildName) -and -not ($k.PSChildName -ieq 'taskmgr.exe' -and $dbg -match '(?i)procexp(64)?\.exe')) {
        Remove-HardenedReg "$ifeoRoot\$($k.PSChildName)" 'Debugger'
    }
}
foreach ($nk in 'HKLM:\SOFTWARE\Microsoft\NetSh', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\NetSh') {
    $k = Get-Item -LiteralPath $nk -ErrorAction SilentlyContinue
    if (-not $k) { continue }
    foreach ($n in $k.GetValueNames()) {
        $v = [Environment]::ExpandEnvironmentVariables([string]$k.GetValue($n)).Trim('"')
        $plain = $v -notmatch '\\'
        $f = if ($plain) { Join-Path $sys32 $v } else { $v }
        $inSys = $f -match "^(?i)$sysRootRx\\(System32|SysWOW64)\\[^\\]+$"
        if ($plain -and -not (Test-Path -LiteralPath $f)) { continue }
        $sigSt = Get-FileSigStatus $f
        if ($inSys -and ($sigSt -in 'Valid', 'Unknown')) { continue }
        Remove-HardenedReg $nk $n
    }
}
$refHash = @{}
foreach ($r in 'System32\cmd.exe', 'SysWOW64\cmd.exe', 'System32\WindowsPowerShell\v1.0\powershell.exe', 'explorer.exe', 'System32\taskmgr.exe') {
    $rp = Join-Path $sysRoot $r; if (Test-Path -LiteralPath $rp) { $rh = Get-FileSha256 $rp; if ($rh) { $refHash[$rh] = $r } }
}
foreach ($b in $accTools) {
    $bp = Join-Path $sys32 $b; if (-not (Test-Path -LiteralPath $bp)) { continue }
    $h = Get-FileSha256 $bp; $sig = Get-FileSigStatus $bp
    if (($h -and $refHash.ContainsKey($h)) -or ($sig -notin 'Valid', 'Unknown', 'Missing')) {
        $bp2 = $bp; $b2 = $b
        Invoke-Action "restore tampered accessibility binary $b2 via sfc" { & $exeSfc "/scanfile=$bp2" | Out-Null }
    }
}

# Firewall repair & enable
$mpsKey = 'HKLM:\SYSTEM\CurrentControlSet\Services\MpsSvc'
$dep    = @(Get-RegValSafe $mpsKey 'DependOnService') | Where-Object { $_ }
if (@($dep | Where-Object { $_ -notin 'mpsdrv', 'bfe', 'nsi' }).Count -gt 0) {
    $keep = @($dep | Where-Object { $_ -in 'mpsdrv', 'bfe', 'nsi' }); foreach ($need in 'mpsdrv', 'bfe') { if ($keep -notcontains $need) { $keep += $need } }
    Set-HardenedReg $mpsKey 'DependOnService' ([string[]]$keep) 'MultiString'
}
foreach ($pair in @(@('MpsSvc', 'NT Authority\LocalService'), @('BFE', 'NT AUTHORITY\LocalService'))) {
    $sk = "HKLM:\SYSTEM\CurrentControlSet\Services\$($pair[0])"
    $on = Get-RegValSafe $sk 'ObjectName'
    if ($on -and ($on -replace '^(?i)NT AUTHORITY\\', '') -ine ($pair[1] -replace '^(?i)NT AUTHORITY\\', '')) { Set-HardenedReg $sk 'ObjectName' $pair[1] 'String' }
}
foreach ($fs in 'BFE', 'MpsSvc') {
    $svc = Get-Service -Name $fs -ErrorAction SilentlyContinue
    if ($svc -and ($svc.StartType -ne 'Automatic' -or $svc.Status -ne 'Running')) {
        $fs2 = $fs; Invoke-Action "ensure $fs2 is Automatic and Running" { Set-Service -Name $fs2 -StartupType Automatic -ErrorAction Stop; Start-Service -Name $fs2 -ErrorAction Stop }
    }
}
if (Get-Command Set-NetFirewallProfile -ErrorAction SilentlyContinue) {
    Invoke-Action 'enable Domain/Private/Public firewall profiles (Block inbound, Allow outbound, log blocked only)' {
        Set-NetFirewallProfile -Profile Domain, Private, Public -Enabled True -DefaultInboundAction Block -DefaultOutboundAction Allow -LogBlocked True -LogAllowed False -LogMaxSizeKilobytes 16384 -ErrorAction Stop
    }
}
foreach ($pp in 'DomainProfile', 'PrivateProfile', 'PublicProfile') {
    $pkPath = "HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\$pp"
    if ($null -ne (Get-RegValSafe $pkPath 'EnableFirewall'))   { Set-HardenedReg $pkPath 'EnableFirewall' 1 }
    if ((Get-RegValSafe $pkPath 'DefaultInboundAction') -eq 0) { Set-HardenedReg $pkPath 'DefaultInboundAction' 1 }
}

# Microsoft Defender (Server feature check + settings + safe ASR)
if (Get-Command Get-WindowsFeature -ErrorAction SilentlyContinue) {
    $wdFeat = Get-WindowsFeature -Name Windows-Defender -ErrorAction SilentlyContinue
    if ($wdFeat -and -not $wdFeat.Installed -and [string]$wdFeat.InstallState -ne 'Removed') {
        Invoke-Action 'install Windows-Defender server feature (reboot required)' { $r = Install-WindowsFeature -Name Windows-Defender -ErrorAction Stop; if (-not $r.Success) { throw "Exit $($r.ExitCode)" } }
    }
}
$dp = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender'
Remove-HardenedReg $dp 'DisableAntiSpyware'
Remove-HardenedReg $dp 'DisableAntiVirus'
foreach ($n in 'DisableRealtimeMonitoring', 'DisableBehaviorMonitoring', 'DisableOnAccessProtection', 'DisableScanOnRealtimeEnable', 'DisableIOAVProtection', 'DisableScriptScanning') { Remove-HardenedReg "$dp\Real-Time Protection" $n }
$tsda = Get-Item -LiteralPath "$dp\Threats\ThreatSeverityDefaultAction" -ErrorAction SilentlyContinue
if ($tsda) { foreach ($lvl in $tsda.GetValueNames()) { if ([string]$tsda.GetValue($lvl) -in '6', '9') { Remove-HardenedReg "$dp\Threats\ThreatSeverityDefaultAction" $lvl } } }
Set-HardenedReg 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment' 'MP_FORCE_USE_SANDBOX' '1' 'String'

if (Get-Command Set-MpPreference -ErrorAction SilentlyContinue) {
    $wdSvc = Get-Service -Name WinDefend -ErrorAction SilentlyContinue
    if ($wdSvc -and $wdSvc.Status -ne 'Running' -and -not $dryRun) { Invoke-Action 'start WinDefend service' { Start-Service -Name WinDefend -ErrorAction Stop } }
    $defReady = $dryRun
    for ($i = 0; $i -lt 15 -and -not $defReady; $i++) { $st = Get-MpComputerStatus -ErrorAction SilentlyContinue; if ($st -and $st.AMServiceEnabled) { $defReady = $true } else { Start-Sleep -Seconds 2 } }
    if ($defReady) {
        $mpp = Get-MpPreference -ErrorAction SilentlyContinue
        foreach ($lv in 'Severe', 'High', 'Moderate', 'Low') {
            if ($mpp -and $mpp."${lv}ThreatDefaultAction" -in 6, 9) { $splat = @{ "${lv}ThreatDefaultAction" = 'Quarantine'; ErrorAction = 'Stop' }; Invoke-Action "Defender $lv default action -> Quarantine" { Set-MpPreference @splat } }
        }
        Invoke-Action 'enable Defender real-time, behavior, IOAV, script scanning, Block-at-First-Sight & PUA' {
            Set-MpPreference -DisableRealtimeMonitoring $false -DisableBehaviorMonitoring $false -DisableIOAVProtection $false -DisableScriptScanning $false -DisableBlockAtFirstSeen $false -PUAProtection Enabled -ErrorAction Stop
        }
        Remove-HardenedReg "$dp\Spynet" 'SpynetReporting'
        if ($EnableDefenderCloudSamples) { Invoke-Action 'enable MAPS Advanced + SendSafeSamples' { Set-MpPreference -MAPSReporting Advanced -SubmitSamplesConsent SendSafeSamples -ErrorAction Stop } }
        else { Invoke-Action 'enable MAPS Basic + NeverSend (DLP-safe server default)' { Set-MpPreference -MAPSReporting Basic -SubmitSamplesConsent NeverSend -ErrorAction Stop } }
        if ($NetworkProtection -ne 'Skip') { Invoke-Action "set Defender Network Protection to $NetworkProtection" { Set-MpPreference -EnableNetworkProtection $NetworkProtection -ErrorAction Stop } }

        # Server-focused low-friction ASR rules (LSASS, obfuscated scripts, JS/VBS downloaders, WMI persistence, USB, vulnerable drivers)
        $asrIds = @(
            '9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2', 'be9ba2d9-53ea-4cdc-84e5-9b1eeee46550',
            '5beb7efe-fd9a-4556-801d-275e5ffc04cc', 'd3e037e1-3eb8-44c8-a917-57927947596d',
            'e6db77e5-3df2-4cf1-b95a-636979351e5b', 'b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4',
            '56a863a9-875e-4185-98a7-b882c64b5ce5'
        )
        Invoke-Action "enable $($asrIds.Count) Server ASR rules in Block mode" {
            Add-MpPreference -AttackSurfaceReductionRules_Ids $asrIds -AttackSurfaceReductionRules_Actions (@('Enabled') * $asrIds.Count) -ErrorAction Stop
        }
        $ex = Get-MpPreference -ErrorAction SilentlyContinue
        if ($ex) {
            foreach ($e in @($ex.ExclusionExtension) | Where-Object { $_ -and $_.TrimStart('.') -match '^(?i)(exe|dll|ps1|psm1|bat|cmd|vbs|vbe|js|jse|wsf|hta|scr|com|msi|sys|cpl|lnk|jar)$' }) {
                $e2 = $e; Invoke-Action "remove dangerous Defender extension exclusion '$e2'" { Remove-MpPreference -ExclusionExtension $e2 -ErrorAction Stop }
            }
            foreach ($x in @($ex.ExclusionPath) | Where-Object { $_ -match '^[A-Za-z]:\\?$' }) {
                $x2 = $x; Invoke-Action "remove whole-drive Defender exclusion '$x2'" { Remove-MpPreference -ExclusionPath $x2 -ErrorAction Stop }
            }
            foreach ($kind in 'ExclusionPath', 'ExclusionProcess') {
                foreach ($x in @($ex.$kind) | Where-Object { $_ -and $_ -match '^[A-Za-z]:\\[^*?]+\.(exe|dll|ps1|bat|cmd|vbs|js|scr|sys|com|hta)$' -and $_ -notmatch $engineRx }) {
                    $xe = [Environment]::ExpandEnvironmentVariables($x)
                    if ((Get-FileSigStatus $xe) -notin 'Valid', 'Unknown', 'Missing') {
                        $x2 = $x; $k2 = $kind; Invoke-Action "remove Defender $k2 for existing unsigned file '$x2'" { $sp = @{ $k2 = $x2; ErrorAction = 'Stop' }; Remove-MpPreference @sp }
                    }
                }
            }
        }
    }
}

# ------------------------------------------------------------------ 7. SERVER UPDATES, FEATURES, SERVICES, BOOT & ACCOUNTS
Write-Step 'Server Updates, risky Server features/services, boot options & accounts'
$wu = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate'
Set-HardenedReg "$wu\AU" 'NoAutoUpdate' 0
# Default AUOptions=3 (download & notify) on servers to prevent unplanned reboots; pass -AllowAutoRebootUpdates for 4
Set-HardenedReg "$wu\AU" 'AUOptions' $(if ($AllowAutoRebootUpdates) { 4 } else { 3 })
Remove-HardenedReg $wu 'DisableWindowsUpdateAccess'
Remove-HardenedReg $wu 'DoNotConnectToWindowsUpdateInternetLocations'
Remove-HardenedReg $wu 'SetDisableUXWUAccess'
foreach ($pv in 'PauseUpdatesExpiryTime', 'PauseFeatureUpdatesEndTime', 'PauseQualityUpdatesEndTime') { Remove-HardenedReg 'HKLM:\SOFTWARE\Microsoft\WindowsUpdate\UX\Settings' $pv }
foreach ($svc in 'wuauserv', 'UsoSvc', 'BITS') {
    $s = Get-Service -Name $svc -ErrorAction SilentlyContinue
    if ($s -and $s.StartType -eq 'Disabled') { Set-HardenedService -Name $svc -StartupType Manual -Label 'Windows Update dependency' }
}

if (-not $SkipFeatures -and $isAdmin) {
    if (Get-Command Uninstall-WindowsFeature -ErrorAction SilentlyContinue) {
        foreach ($sf in 'FS-SMB1', 'PowerShell-V2', 'Telnet-Client', 'TFTP-Client', 'Simple-TCPIP') {
            if ($script:ProtectedFeatures.Contains($sf)) { Write-Log "  [PROTECTED] Kept Server feature $sf (listed in README / -CriticalService)" 'Cyan'; continue }
            $ft = Get-WindowsFeature -Name $sf -ErrorAction SilentlyContinue
            if ($ft -and $ft.Installed) { $sf2 = $sf; Invoke-Action "uninstall Server feature $sf2" { Uninstall-WindowsFeature -Name $sf2 -ErrorAction Stop | Out-Null } }
        }
    } elseif (Get-Command Disable-WindowsOptionalFeature -ErrorAction SilentlyContinue) {
        foreach ($f in 'SMB1Protocol', 'MicrosoftWindowsPowerShellV2Root', 'MicrosoftWindowsPowerShellV2', 'TelnetClient', 'TFTP') {
            $feat = Get-WindowsOptionalFeature -Online -FeatureName $f -ErrorAction SilentlyContinue
            if ($feat -and $feat.State -eq 'Enabled') { $f2 = $f; Invoke-Action "disable feature $f2" { Disable-WindowsOptionalFeature -Online -FeatureName $f2 -NoRestart -ErrorAction Stop | Out-Null } }
        }
    }
}

if (-not $KeepServices) {
    $offServices = [ordered]@{
        'RemoteRegistry' = 'Remote Registry'
        'SSDPSRV'        = 'SSDP Discovery'
        'upnphost'       = 'UPnP Device Host'
        'simptcp'        = 'Simple TCP/IP Services'
        'WebClient'      = 'WebClient (WebDAV NTLM coercion)'
    }
    if ($isDC) {
        $sharedPrinters = @(Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Control\Print\Printers' -ErrorAction SilentlyContinue | Where-Object { ([int]$_.GetValue('Attributes', 0) -band 0x8) -ne 0 })
        if ($sharedPrinters.Count -eq 0) { $offServices['Spooler'] = 'Print Spooler (DC with no shared printers)' }
    }
    foreach ($n in @($offServices.Keys)) {
        Set-HardenedService -Name $n -StartupType Disabled -Stop -Label $offServices[$n]
    }
}

if ($isAdmin) {
    $bcd = & $exeBcdedit /enum '{current}' 2>$null
    foreach ($bk in 'debug', 'bootdebug', 'testsigning', 'nointegritychecks') {
        if ($bcd | Select-String -Pattern "^\s*$bk\s+Yes") {
            $bk2 = $bk; Invoke-Action "disable risky boot option $bk2" { & $exeBcdedit /set '{current}' $bk2 off | Out-Null; if ($LASTEXITCODE -ne 0) { throw "bcdedit exit $LASTEXITCODE" } }
        }
    }
}
if ($EnableExploitProtection -and (Get-Command Set-ProcessMitigation -ErrorAction SilentlyContinue)) {
    Invoke-Action 'enable Server Exploit Protection (DEP, CFG, SEHOP, BottomUp, HighEntropy ASLR)' {
        Set-ProcessMitigation -System -Enable DEP, CFG, SEHOP, BottomUp, HighEntropy -ErrorAction Stop
    }
}

if (-not $isDC -and (Get-Command Get-LocalUser -ErrorAction SilentlyContinue)) {
    $guest = Get-LocalUser -ErrorAction SilentlyContinue | Where-Object { $_.SID.Value -like '*-501' }
    if ($guest -and $guest.Enabled) { Invoke-Action "disable local Guest account '$($guest.Name)'" { Disable-LocalUser -SID $guest.SID -ErrorAction Stop } }
    if (-not $SkipUserFlags) {
        $svcAccts = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
        foreach ($sn in @(Get-CimInstance -ClassName Win32_Service -ErrorAction SilentlyContinue | ForEach-Object { $_.StartName })) { if ($sn) { [void]$svcAccts.Add(($sn -split '\\')[-1].TrimStart('.\')) } }
        foreach ($tp in @(Get-ScheduledTask -ErrorAction SilentlyContinue | ForEach-Object { $_.Principal.UserId })) { if ($tp) { [void]$svcAccts.Add(($tp -split '\\')[-1]) } }
        foreach ($u in @(Get-LocalUser -ErrorAction SilentlyContinue | Where-Object { $_.Enabled -and $_.SID.Value -notmatch '-(500|501|503|504)$' -and $_.Name -notmatch $engineUserRx })) {
            if ($svcAccts.Contains($u.Name)) { Write-Log "  [REVIEW] Local account '$($u.Name)' runs a service/task - left untouched." 'Yellow'; continue }
            if (-not $u.PasswordRequired) { $un = $u.Name; Invoke-Action "require password for '$un'" { & $exeNet user "$un" /passwordreq:yes | Out-Null; if ($LASTEXITCODE -ne 0) { throw "net user exit $LASTEXITCODE" } } }
        }
    }
} elseif ($isDC) {
    if (-not $AllowDomainChanges) {
        Write-Log '  [SKIP-AD] Active Directory account flag updates skipped by default; pass -AllowDomainChanges to apply.' 'Yellow'
    } else {
        Import-Module ActiveDirectory -ErrorAction SilentlyContinue
        if (Get-Command Get-ADUser -ErrorAction SilentlyContinue) {
            $g = Get-ADUser -Filter * -Properties Enabled -ErrorAction SilentlyContinue | Where-Object { $_.SID.Value -like '*-501' }
            if ($g -and $g.Enabled) { Invoke-Action 'disable AD Guest account' { Disable-ADAccount -Identity $g -ErrorAction Stop } }
            if (-not $SkipUserFlags) {
                $youName = if ($script:ReadmeData) { $script:ReadmeData.you } else { $null }
                foreach ($u in @(Get-ADUser -Filter * -Properties DoesNotRequirePreAuth, AllowReversiblePasswordEncryption, TrustedForDelegation, userAccountControl, ObjectClass -ErrorAction SilentlyContinue)) {
                    if ($u.SamAccountName -eq 'krbtgt' -or $u.SamAccountName -like '*$' -or $u.ObjectClass -eq 'msDS-GroupManagedServiceAccount' -or
                        $u.SamAccountName -match $engineUserRx -or $u.SID.Value -match '-(500|501|502|503|504)$' -or
                        ($youName -and $u.SamAccountName -ieq $youName)) { continue }
                    if ($u.DoesNotRequirePreAuth)                  { Invoke-Action "AD $($u.SamAccountName): require Kerberos pre-auth" { Set-ADAccountControl $u -DoesNotRequirePreAuth $false -ErrorAction Stop } }
                    if ($u.AllowReversiblePasswordEncryption)      { Invoke-Action "AD $($u.SamAccountName): disable reversible encryption" { Set-ADUser $u -AllowReversiblePasswordEncryption $false -ErrorAction Stop } }
                    if ($u.TrustedForDelegation)                   { Invoke-Action "AD $($u.SamAccountName): disable unconstrained delegation" { Set-ADAccountControl $u -TrustedForDelegation $false -ErrorAction Stop } }
                    if ([int]$u.userAccountControl -band 0x200000) { Invoke-Action "AD $($u.SamAccountName): disable DES-only Kerberos" { Set-ADAccountControl $u -UseDESKeyOnly $false -ErrorAction Stop } }
                }
            }
        }
    }
}

# ------------------------------------------------------------------ 8. LOCAL GPO RECONCILIATION & FINISH
if ($GpoScope -ne 'None') {
    $lpol = Join-Path $sys32 'GroupPolicy\Machine\Registry.pol'
    if (Test-Path -LiteralPath $lpol) {
        Write-Step 'Local Group Policy (Registry.pol) reconciliation'
        $lch = @(Repair-PolFile -PolPath $lpol)
        foreach ($c in $lch) { Write-Log "  $(if ($dryRun) { '[DRY-RUN] would fix' } else { '[FIXED]' }) local Registry.pol: $c" $(if ($dryRun) { 'Yellow' } else { 'Green' }) }
        if ($lch.Count -gt 0 -and -not $dryRun) {
            $lgi = Join-Path $sys32 'GroupPolicy\gpt.ini'
            if (Test-Path -LiteralPath $lgi) {
                $t = [IO.File]::ReadAllText($lgi)
                if ($t -match '(?im)^\s*Version\s*=\s*(\d+)') {
                    $curVer = [uint32]$Matches[1]; $compLo = ($curVer -band 0x0000FFFF) + 1; if ($compLo -gt 0xFFFF) { $compLo = 1 }
                    $newVer = [uint32](($curVer -band 0xFFFF0000) -bor $compLo)
                    $t = [regex]::Replace($t, '(?im)^(\s*Version\s*=\s*)\d+', "`${1}$newVer")
                } else { $t = $t.TrimEnd() + "`r`nVersion=1`r`n" }
                [IO.File]::WriteAllText($lgi, $t, [Text.Encoding]::ASCII)
            }
        }
    }
}

Write-Step 'Finish'
if (-not $dryRun) {
    Save-JsonManifest -FileName 'reg-manifest.json' -Items $script:RegHistory
    Save-JsonManifest -FileName 'services-manifest.json' -Items $script:ServiceHistory
    if ($script:AdHistory.Count -gt 0) { Save-JsonManifest -FileName 'ad-manifest.json' -Items $script:AdHistory }
    Invoke-Action 'refresh Group Policy (gpupdate /force)' { & $exeGpupdate /force | Out-Null }
    Write-Log "Summary: $script:ChangeCount change(s) applied, $script:FailCount failure(s)." $(if ($script:FailCount -eq 0) { 'Green' } else { 'Yellow' })
    Write-Log "Rollback: .\Windows-Server-2022.ps1 -Rollback Latest" 'Cyan'
    if ($script:FailCount -gt 0) { exit 1 } else { exit 0 }
} else {
    Write-Log 'DRY RUN complete: 0 changes were made. Review output above, then re-run with -Apply.' 'Cyan'
    if ($script:LogFile) { Write-Log "Log saved: $script:LogFile" 'DarkGray' }
    exit 0
}
