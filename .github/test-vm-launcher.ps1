$ErrorActionPreference = 'Stop'
$os = Get-CimInstance Win32_OperatingSystem
if ($os.BuildNumber -ne '20348' -or $os.ProductType -notin 2,3) { throw 'Requires Server 2022 build 20348' }
if ($PSVersionTable.PSVersion.ToString() -notlike '5.1.*' -or $PSVersionTable.PSEdition -ne 'Desktop') {
    throw 'Requires inbox Windows PowerShell 5.1'
}
$repo = Split-Path -Parent $PSScriptRoot
$guest = Join-Path $env:RUNNER_TEMP ('VM & Core (offline)! ' + [guid]::NewGuid())
Expand-Archive -LiteralPath (Join-Path $repo 'download\Windows-Server-2022-VM.zip') -DestinationPath $guest
$names = 'START-HERE.cmd', 'VM-GUIDE.txt', 'Windows-Server-2022.ps1'
if (Compare-Object $names @(Get-ChildItem -LiteralPath $guest -Force | ForEach-Object Name)) { throw 'Unexpected ZIP inventory' }
foreach ($name in $names) {
    if ((Get-FileHash -LiteralPath (Join-Path $guest $name)).Hash -ne (Get-FileHash -LiteralPath (Join-Path $repo $name)).Hash) {
        throw "Packaged bytes differ for $name"
    }
}
$launcher = Join-Path $guest 'START-HERE.cmd'
$batch = [IO.File]::ReadAllText($launcher)
if ($batch -notmatch '\r\n' -or $batch -match '(?<!\r)\n|\r(?!\n)') { throw 'Invalid batch line endings' }

function Invoke-Launcher([string]$Arguments, [int[]]$Expected, [string[]]$Markers, [switch]$Wow64) {
    $info = New-Object Diagnostics.ProcessStartInfo
    $system = if ($Wow64) { 'SysWOW64' } else { 'System32' }
    $info.FileName = Join-Path $env:SystemRoot "$system\cmd.exe"
    $info.Arguments = '/d /v:off /s /c ""' + $launcher + '" ' + $Arguments + '"'
    $info.WorkingDirectory = $env:SystemRoot
    $info.UseShellExecute = $false
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    $proc = [Diagnostics.Process]::Start($info)
    $stdout = $proc.StandardOutput.ReadToEndAsync()
    $stderr = $proc.StandardError.ReadToEndAsync()
    if (-not $proc.WaitForExit(180000)) { throw 'Launcher timed out' }
    $output = $stdout.Result + $stderr.Result
    $code = $proc.ExitCode
    $proc.Dispose()
    if ($code -notin $Expected) { throw "Unexpected exit $code for $($Arguments.Split(' ')[0]); expected $Expected" }
    if ($output.Contains('SYNTHETIC_REDACTION_SENTINEL')) { throw 'Synthetic marker leaked' }
    foreach ($marker in $Markers) {
        if ($output -notmatch [regex]::Escape($marker)) { throw "Missing output marker $marker" }
    }
    return $output
}

function Get-SecuritySample {
    $base = "HKLM:\SYSTEM\CurrentControlSet\Services"
    $firewall = @(Get-NetFirewallProfile -PolicyStore PersistentStore | Sort-Object Name |
        Select-Object Name, Enabled, DefaultInboundAction, DefaultOutboundAction)
    $services = foreach ($service in 'EventLog','MpsSvc','WinDefend','RemoteRegistry') {
        (Get-ItemProperty -LiteralPath "$base\$service").Start
    }
    $admin = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System').EnableLUA
    $audit = & "$env:SystemRoot\System32\auditpol.exe" /get /category:* /r
    if ($LASTEXITCODE) { throw 'Could not snapshot audit policy' }
    [ordered]@{ Firewall=$firewall; Services=$services; Uac=$admin; AuditPolicy=$audit } | ConvertTo-Json -Depth 4
}

$before = Get-SecuritySample
$scenario = Join-Path $guest 'README (fictional) & offline!.txt'
[IO.File]::WriteAllLines($scenario, @('[admins]', 'fixture.admin (you)', 'password: SYNTHETIC_REDACTION_SENTINEL',
    '[users]', 'fixture.user', '[services]', 'OpenSSH'))
$selected = '"' + $scenario + '"'
$null = Invoke-Launcher 'native' 0 @('Windows Event Log service','Firewall profile state') -Wow64
$parsed = @('README_STATUS: README_OK','fixture.admin','fixture.user','README_SERVICE_NAMES: sshd','README_PASSWORDS_REDACTED: 1')
$null = Invoke-Launcher "parse $selected" 0 $parsed
$null = Invoke-Launcher 'parse' 0 $parsed
$audit = Invoke-Launcher "audit $selected" @(0,10) @('Server 2022 Audit Totals:', 'fixture.admin')
if ($audit -match 'Totals: PASS=\d+\s+FAIL=[1-9]' -and $audit -notmatch '\[COMPLETE\] Audit finished with findings') {
    throw 'Audit findings lost at launcher boundary'
}
$null = Invoke-Launcher "preview $selected" 0 @('DRY RUN complete: 0 changes were made','AllowDomainChanges: False')
$null = Invoke-Launcher 'parse "C:\missing-synthetic-scenario.txt"' 3 @('README_MISSING','[ERROR]')
$null = Invoke-Launcher 'audit unexpected surplus' 2 @('Usage:')
$null = Invoke-Launcher 'invalid' 2 @('Usage:')
$companion = Join-Path $guest 'Windows-Server-2022.ps1'
Rename-Item -LiteralPath $companion -NewName 'original.ps1'
$null = Invoke-Launcher 'audit' 3 @('Windows Event Log service','[PARTIAL]')
[IO.File]::WriteAllText($companion, 'throw "Unexpected companion executed"')
$null = Invoke-Launcher 'preview' 3 @('Firewall profile state','SHA-256 verification failed')
if ((Get-SecuritySample) -cne $before) { throw 'Sampled security settings changed' }
Write-Host 'PASS: extracted ZIP parity, CRLF, native x86, discovery, explicit parse, redaction, audit, preview, errors, integrity, and sampled security settings.'
exit 0
