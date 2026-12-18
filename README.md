# Windows Server 2022 Defense (`Windows-Server-2022.ps1`)

Single-file, zero-dependency **Windows Server 2022–only** security audit, real-environment hardening, and rollback script.

- **Zero setup / no other downloads required:** runs directly on built-in Windows PowerShell 5.1 on a brand-new Windows Server 2022 host (Desktop Experience or Server Core; Domain Controller, Member Server, or Standalone Server).
- **No Git, Python, PowerShell 7, Sysinternals, or external modules required** (uses `ActiveDirectory`, `GroupPolicy`, `DnsServer`, `DhcpServer`, `WebAdministration`, and `ServerManager` only when those built-in server roles are already installed).
- **Server-only scope:** blocks accidental execution on Windows 10/11 workstations (`ProductType -eq 1`) unless `-Force` is explicitly passed, and omits all consumer/workstation items (no Store/Appx removal, no desktop browser/Office policies).
- **Safe by default:** running with no flags executes a **read-only audit + dry-run preview** and makes **zero system changes**.

---

## Run on a Brand-New Windows Server 2022 Computer

Open **Windows PowerShell** (regular for read-only audit/dry-run, or **Run as Administrator** for full audit / `-Apply` / `-Rollback`) and run:

### 1. Download once (built-in PowerShell + TLS 1.2) and run Audit + Dry-Run Preview (0 changes)

```powershell
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
Invoke-WebRequest -UseBasicParsing -Uri 'https://raw.githubusercontent.com/jyu6058-eng/windows-server-2022-neon/main/Windows-Server-2022.ps1' -OutFile "$env:TEMP\Windows-Server-2022.ps1"
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$env:TEMP\Windows-Server-2022.ps1"
```

*(Works identically on Server Core, Desktop Experience, and clean Server 2022 installs without `curl.exe` or Git. Uses file download + `-File` instead of `irm | iex` to avoid Defender AMSI fileless-cradle false positives.)*

### 2. Optional: verify SHA-256 before running

```powershell
(Get-FileHash "$env:TEMP\Windows-Server-2022.ps1" -Algorithm SHA256).Hash
```

Expected SHA-256 (`v1.0.0`):

```text
59DE5F7C9EDC9D33695407DE5D242DB72084D520950AEBA7A2512C38FA9CDE08
```

### 3. Common Modes (after downloading to `$env:TEMP\Windows-Server-2022.ps1`)

```powershell
# Read-only Server 2022 audit only (0 changes; exits 1 if FAIL findings exist, 0 if clean)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$env:TEMP\Windows-Server-2022.ps1" -AuditOnly

# Apply safe real-environment Server 2022 baseline (Administrator required; creates ACL-locked backup first)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$env:TEMP\Windows-Server-2022.ps1" -Apply

# Strict hardening (verify legacy SMB/NTLM/TLS compatibility and critical workloads first)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$env:TEMP\Windows-Server-2022.ps1" -Apply -EnforceStrictAuth -EnforceTls12Plus -EnableExploitProtection -NetworkProtection Enabled

# Roll back the most recent -Apply run (restores registry manifest, secpol, auditpol, firewall, and local GPO)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$env:TEMP\Windows-Server-2022.ps1" -Rollback Latest
```

---

## What Is Covered (Windows Server 2022 Only)

### Read-Only Server Audit (`-AuditOnly` or default run)
- **Server Roles & Risky Server Features:** `Get-WindowsFeature` inventory, `Windows-Defender` server feature state, and checks for `FS-SMB1`, `PowerShell-V2`, `Telnet-Client`, `TFTP-Client`, `Simple-TCPIP`, `SNMP-Service`, `Web-DAV-Publishing`, `Web-Basic-Auth`, `ADCS-Web-Enrollment` (ESC8), `NFS-Server`, `WINS`, `MSMQ`.
- **Active Directory & Domain Controller Checks (auto-detected on DCs):** AS-REP roastable accounts, `PasswordNotRequired`, reversible encryption, DES-only Kerberos, unconstrained delegation, hidden `PrimaryGroupID`, `SIDHistory`, Kerberoastable admins, RBCD, `dsHeuristics` chars 7 & 16, `ms-DS-MachineAccountQuota`, Zerologon (`FullSecureChannelProtection`), `DsrmAdminLogonBehavior`, LDAP signing & channel binding, SID-based DCSync ACE audit, MS14-025 GPP `cpassword` scan (redacted), and **AD CS ESC1 / ESC2 / ESC3 / ESC4 / ESC6** checks.
- **IIS & FTP:** directory browsing, detailed errors, site logging, `LocalSystem` app pools, Basic auth over plain HTTP, Write+Script handlers, suspicious `web.config` settings, native global modules, anonymous FTP, and FTP SSL enforcement.
- **DNS & DHCP Servers:** open zone transfers, insecure dynamic updates, cache pollution protection, Global Query Block List, SIGRed (`TcpReceivePacketSize`), `ServerLevelPluginDll`, DHCP audit logging, and DNS Name Protection.
- **Persistence & Host Integrity:** Sticky Keys / accessibility backdoors, IFEO debuggers, LSA/Security Packages/SSP, Tarrask hidden scheduled tasks, WMI event subscriptions, `netsh portproxy`, hidden services, `FailureCommand`, unquoted/LOLBin service paths, listening TCP endpoints, SMB shares (`SYSVOL`/`NETLOGON`), OpenSSH `sshd_config` + SID-based `administrators_authorized_keys` ACL audit, and local `Administrators` (`S-1-5-32-544`) membership.

### Safe Real-Environment Hardening (`-Apply`)
- **ACL-Locked Backups & Rollback:** saves `secpol-before.inf`, `auditpol-before.csv`, `firewall-before.wfw`, `local-Registry.pol`, `local-gpt.ini`, and `reg-manifest.json` (exact prior key existence, `RegistryValueKind`, and value) under `%ProgramData%\WindowsServer2022Defense\Backups\<timestamp>` restricted strictly to `SYSTEM` (`S-1-5-18`) and `Administrators` (`S-1-5-32-544`).
- **Workload-Safe Privileges & Accounts:** surgically strips broad principals (`Everyone`, `Users`, `Authenticated Users`, `Guests`, `Anonymous`) from user rights while preserving SQL Server, IIS AppPool, JVM, and service SIDs (`SeLockMemoryPrivilege`, `SeManageVolumePrivilege`, etc.). Skips service/scheduled-task accounts when checking local user flags and never deletes accounts or resets passwords automatically.
- **Remote Admin & DC Safeguards:** skips combining `LocalAccountTokenFilterPolicy = 0` + `FilterAdministratorToken = 1` on standalone workgroup servers by default; targets the PDC Emulator's `Default Domain Policy` with `Backup-GPO` first; leaves `DisableRestrictedAdmin` untouched unless explicitly set to `0` or `-BlockRestrictedAdmin` is passed; sets `AUOptions = 3` (download & notify) on servers by default to prevent unplanned reboots.
- **Hostile-Image & Locale Safety:** pure 7-bit ASCII (zero PS 5.1 BOM/codepage issues), resolves all native tools from `%SystemRoot%\System32\`, uses SIDs and `auditpol` subcategory GUIDs instead of localized strings, uses `.NET` SHA-256 and fail-safe signature checks, and reconciles local `Registry.pol` (including `**del.` / `**delvals.`).

---

## Key Parameters

| Parameter | Purpose |
|---|---|
| *(none)* | Full Server 2022 audit + dry-run preview (**0 changes**) |
| `-AuditOnly` | Read-only audit only (**0 changes**) |
| `-Apply` | Enforce Server 2022 baseline after creating an ACL-locked backup |
| `-Rollback Latest` (or path) | Revert registry manifest, secpol, auditpol, firewall, and local GPO from backup |
| `-Profile Auto\|MemberServer\|DomainController\|LabCyberPatriot` | Override automatic server role detection (default `Auto`) |
| `-EnforceStrictAuth` | Enforce NTLMv2-only (`LmCompatibilityLevel=5`), required SMB server/client signing, and LDAP signing |
| `-EnforceStrictWorkgroupUac` | Also apply `LocalAccountTokenFilterPolicy=0` + `FilterAdministratorToken=1` on standalone workgroup servers |
| `-EnableSmbEncryption` | Require SMB3 encryption (add `-AllowUnencryptedSmbFallback` to avoid dropping legacy SMB2/Samba clients) |
| `-EnforceTls12Plus` | Disable SSL 2.0/3.0, TLS 1.0/1.1, RC4/DES/3DES/MD5 and enable TLS 1.2/1.3 in SCHANNEL |
| `-EnforceKerberosAesOnly` | Restrict Kerberos encryption types to AES128/AES256 only |
| `-NetworkProtection AuditMode\|Enabled\|Skip` | Control Defender Network Protection mode (default `AuditMode`) |
| `-EnableExploitProtection` | Enable system DEP, CFG, SEHOP, BottomUp, and HighEntropy ASLR |
| `-BlockRestrictedAdmin` / `-AllowRestrictedAdmin` | Explicitly control `DisableRestrictedAdmin` (default leaves it untouched unless already `0`) |
| `-DisableNetBios` | Disable NetBIOS over TCP/IP (auto-checks DC self-DNS before applying) |
| `-AllowAutoRebootUpdates` | Switch server Windows Update policy from `AUOptions=3` to `4` |
| `-EnableDefenderCloudSamples` | Allow Defender cloud sample submission (default is DLP-safe `NeverSend`) |
| `-GpoScope LocalOnly\|DefaultPoliciesOnly\|None` | Control local `Registry.pol` reconciliation and PDC Default Domain Policy updates (default `LocalOnly`) |
| `-KeepServices` / `-SkipFeatures` / `-SkipUserFlags` | Skip disabling risky services, uninstalling legacy features, or adjusting account flags |
| `-SkipAudit` / `-Force` / `-NoLog` / `-RevealSecrets` | Skip audit before dry-run/apply, override workstation guard, disable report file, or unmask redacted audit secrets |

---

## Pre-Apply Checklist

Before running `-Apply` on a real server or competition image:
1. Review the read-only `-AuditOnly` and dry-run preview output first.
2. Confirm which server roles and services must stay online (RDP, WinRM, IIS, DNS, DHCP, AD DS, SMB, SQL).
3. Test `-Apply` and `-Rollback Latest` in a disposable Windows Server 2022 VM snapshot before deploying to production.
