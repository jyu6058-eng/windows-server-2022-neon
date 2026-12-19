# Windows Server 2022 Defense (`Windows-Server-2022.ps1` v1.1.1)

Single-file, zero-dependency **Windows Server 2022-only** security audit, offline competition/deployment README parser, real-environment hardening, and fail-closed rollback script.

- **Zero setup / no other downloads required:** runs directly on built-in Windows PowerShell 5.1 on a brand-new Windows Server 2022 host (Desktop Experience or Server Core; Domain Controller, Member Server, or Standalone Server).
- **100% offline at runtime:** zero network requests, zero `irm | iex`, zero remote fetches, and automatic rejection of UNC (`\\...`) and remote `http(s)://` `.url` shortcuts.
- **Server-only scope:** blocks accidental execution on Windows 10/11 workstations (`ProductType -eq 1`) unless `-Force` is explicitly passed, and omits all consumer/workstation items.
- **Safe by default:** default execution runs a **read-only audit + dry-run preview (0 changes)**; Active Directory / domain-wide mutations are **OFF by default** unless `-AllowDomainChanges` is explicitly passed; `-Apply` aborts before touching any setting if pre-change backup verification fails.

---

## Run on a Brand-New Windows Server 2022 Computer

Open **Windows PowerShell** (regular for read-only audit/README parsing/dry-run, or **Run as Administrator** for full audit / `-Apply` / `-Rollback`) and run:

### 1. Download once (built-in PowerShell + TLS 1.2) and run Audit + Dry-Run Preview (0 changes)

```powershell
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
Invoke-WebRequest -UseBasicParsing -Uri 'https://raw.githubusercontent.com/jyu6058-eng/windows-server-2022-neon/main/Windows-Server-2022.ps1' -OutFile "$env:TEMP\Windows-Server-2022.ps1"
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$env:TEMP\Windows-Server-2022.ps1"
```

### 2. Optional: verify SHA-256 before running

```powershell
(Get-FileHash "$env:TEMP\Windows-Server-2022.ps1" -Algorithm SHA256).Hash
```

Expected SHA-256 (`v1.1.1`):

```text
0348AF6150C158DC701B53FBAEE9D9CA90CD32FCE7728505A9D15BFD0934E86E
```

### 3. Common Modes (after downloading to `$env:TEMP\Windows-Server-2022.ps1`)

```powershell
# Parse a local competition/deployment README only (human summary or machine-readable JSON)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$env:TEMP\Windows-Server-2022.ps1" -ParseReadmeOnly -ReadmePath C:\Users\Administrator\Desktop\README.html
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$env:TEMP\Windows-Server-2022.ps1" -ParseReadmeOnly -ReadmePath C:\Users\Administrator\Desktop\README.html -ReadmeJson

# Read-only Server 2022 audit (auto-discovers local README unless -NoReadme is passed; 0 changes)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$env:TEMP\Windows-Server-2022.ps1" -AuditOnly

# Apply safe local Windows Server 2022 baseline (README critical services are automatically protected)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$env:TEMP\Windows-Server-2022.ps1" -Apply

# Apply local + explicit domain-wide DC hardening (only after staging and verifying backups)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$env:TEMP\Windows-Server-2022.ps1" -Apply -AllowDomainChanges -GpoScope DefaultPoliciesOnly -EnforceStrictAuth -EnforceTls12Plus

# Roll back the most recent -Apply run (restores registry, services, secpol, auditpol, firewall, and local GPO)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$env:TEMP\Windows-Server-2022.ps1" -Rollback Latest
```

---

## Offline README Discovery & Parsing

- **Bounded local-only discovery:** automatically checks Desktop, Public Desktop, user Desktops, Documents, `C:\aeacus`, `C:\CyberPatriot`, and the script folder (max 32 files, 2 MiB file limit, skips symlinks/reparse points) for `.html`, `.htm`, `.txt`, `.md`, and local `file:///` `.url` shortcuts.
- **Web-only `.url` and UNC rejection:** never launches shortcuts, never opens a browser, and never fetches remote URLs or UNC shares. If a web-only `https://...` `.url` shortcut is found, it fails closed (`README_ERROR` / `README_REMOTE_URL`) and tells the operator to save the page as local HTML in their browser (`Ctrl+S`) and re-run with `-ReadmePath <saved.html>`.
- **Aligned team CLI & JSON contract:** supports `-ReadmePath`, `-NoReadme`, `-ParseReadmeOnly`, `-ReadmeJson`, `-ExportReadmeJson`, `-CriticalService`, and `-AllowDomainChanges`. Emits aligned status codes (`README_OK`, `README_PARTIAL`, `README_AMBIGUOUS`, `README_CONFLICT`, `README_MISSING`, `README_SKIPPED`, `README_ERROR`) and JSON keys (`Status`, `Path`, `Candidates`, `AuthorizedAdmins`, `AuthorizedUsers`, `CriticalServices`, `ServiceNames`, `FirewallKeywords`, `PasswordLinesRedacted`, `Notes`, `You`, `ProtectedFeatures`, `UnrecognizedServices`, `StatusFlags`, `SchemaVersion`).
- **CyberPatriot / Real-World Traps Handled:** recognizes plain, markdown, and bracketed (`[admins]`/`[users]`/`[services]`) section headers, ignores umbrella `"Authorized Administrators and Users"` headings, preserves domain-qualified (`DOMAIN\user`), UPN, and Unicode usernames, strips parenthetical & multi-line comments while preserving `(you)`, redacts split-line (`Password:\n<value>`) and inline (`password:`/`pass:`/`pwd:`) credentials across all sections without ever emitting secrets or password markers, extracts required services from prose while ignoring negated statements (`DNS is not required`), treats incomplete account lists as unknown, flags possible renamed users (`mr.stevenson` <-> `stanley.stevenson`), protects scoring-engine accounts (`magistrate`, `aeacus`, `cyberpatriot`, `ccsclient`) and DC system accounts (`krbtgt`, RID `500-504`, computer accounts, gMSAs), fails closed on conflicting/ambiguous READMEs, emits strict PowerShell 5.1 JSON arrays, and never auto-deletes users or resets passwords.

---

## Key Parameters

| Parameter | Purpose |
|---|---|
| *(none)* | Full Server 2022 audit (with local README check) + dry-run preview (**0 changes**) |
| `-AuditOnly` | Read-only Server 2022 & README audit only (**0 changes**) |
| `-ParseReadmeOnly` | Parse README only and exit (`-ReadmeJson` prints pure JSON to stdout) |
| `-ReadmePath <path>` | Explicit local README path (`.html`, `.htm`, `.txt`, `.md`, or local `file:///` `.url`) |
| `-NoReadme` | Disable automatic local README discovery (`README_SKIPPED`) |
| `-CriticalService <names>` | Additional critical services/features to protect during `-Apply` |
| `-ExportReadmeJson <path>` | Save parsed README JSON contract to a file |
| `-Apply` | Enforce safe **local** Server 2022 baseline after verified ACL-locked backup |
| `-AllowDomainChanges` | Explicit opt-in required before modifying Active Directory, Default Domain Policy, or `SYSVOL`/`NETLOGON` share permissions on a DC |
| `-Rollback Latest` (or path) | Revert registry manifest, services, secpol, auditpol, firewall, and local GPO (exits non-zero if any restore step fails) |
| `-Profile Auto\|MemberServer\|DomainController\|LabCyberPatriot` | Override automatic server role detection (default `Auto`) |
| `-EnforceStrictAuth` / `-EnforceTls12Plus` / `-EnableSmbEncryption` | Opt-in strict NTLMv2/SMB/LDAP signing, SCHANNEL TLS 1.2/1.3, and SMB3 encryption (add `-AllowUnencryptedSmbFallback` if legacy SMB2 clients exist) |
| `-GpoScope LocalOnly\|DefaultPoliciesOnly\|None` | Control local `Registry.pol` reconciliation and PDC Default Domain Policy updates (PDC edits also require `-AllowDomainChanges`) |
| `-NetworkProtection AuditMode\|Enabled\|Skip` | Control Defender Network Protection mode (default `AuditMode`) |
| `-KeepServices` / `-SkipFeatures` / `-SkipUserFlags` / `-SkipAudit` / `-Force` / `-NoLog` | Fine-grained operational overrides |

---

## Pre-Apply Checklist

1. Run `-AuditOnly` and the default dry-run preview first, and inspect `README_ADMINS`, `README_USERS`, `README_SERVICES`, and any `README_CONFLICT`/`README_AMBIGUOUS`/`README_PARTIAL` warnings.
2. Confirm critical server roles and services (`AD DS`, `DNS`, `DHCP`, `IIS`, `FTP`, `RDP`, `OpenSSH`, `SMB`, `SQL`, `WinRM`, `Spooler`) before running `-Apply`.
3. Test `-Apply` and `-Rollback Latest` in a disposable Windows Server 2022 VM snapshot before deploying to production.
