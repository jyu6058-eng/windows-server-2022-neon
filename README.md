# Windows Server 2022 Defense

Open [Windows-Server-2022-VM.zip](download/Windows-Server-2022-VM.zip?raw=true) and download the ZIP. Extract all three files to a local folder inside the guest, such as C:\ServerAudit. Double-click **START-HERE.cmd** for native diagnostics followed by a read-only PowerShell audit. It pauses when finished. VMware Tools, internet access and administrator rights are optional for inspection. On Server Core use Command Prompt.

~~~cmd
cd /d C:\ServerAudit
.\START-HERE.cmd native
.\START-HERE.cmd audit
.\START-HERE.cmd parse "C:\Scenario Files\Instructions.html"
.\START-HERE.cmd preview "C:\Scenario Files\Instructions.html"
~~~

From PowerShell use `Set-Location -LiteralPath C:\ServerAudit` followed by the same launcher commands. See [the VM guide](VM-GUIDE.txt) for exit codes, explicit administration and recovery.

The original launcher adapts the idea of a staged local run with operator feedback from the [Troy-hosted script instructions](https://github.com/Dudcom/Windows-Script-and-Resources-TroyHS/blob/4f2849824d473d23de2d2c8f5872403a47799e54/Troy-High-School-windows-harden-script--main/random%20scripts%20plz%20read%20through/Windows-10-Hardening-script.cmd#L21-L42) and the idea of a [native service inspection](https://github.com/Dudcom/Windows-Script-and-Resources-TroyHS/blob/4f2849824d473d23de2d2c8f5872403a47799e54/Troy-High-School-windows-harden-script--main/random%20scripts%20plz%20read%20through/Windows-10-Hardening-script.cmd#L962-L963). Here each native stage is a read-only Server 2022 query. The launcher then checks the companion against its pinned SHA-256 before starting Windows PowerShell.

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
| `-KeepServices` / `-SkipFeatures` / `-SkipUserFlags` / `-SkipAudit` / `-NoLog` | Fine-grained operational overrides |

---

## Pre-Apply Checklist

1. Run `-AuditOnly` and the default dry-run preview first, and inspect `README_ADMINS`, `README_USERS`, `README_SERVICES`, and any `README_CONFLICT`/`README_AMBIGUOUS`/`README_PARTIAL` warnings.
2. Confirm critical server roles and services (`AD DS`, `DNS`, `DHCP`, `IIS`, `FTP`, `RDP`, `OpenSSH`, `SMB`, `SQL`, `WinRM`, `Spooler`) before running `-Apply`.
3. Test `-Apply` and `-Rollback Latest` in a disposable Windows Server 2022 VM snapshot before deploying to production.
