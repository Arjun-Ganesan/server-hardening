# Windows Server version

`Invoke-WindowsServerLabHardening.ps1` + `server.config.json` are the Server version of the Windows 11 script. They work the same way (Audit first, then Apply; reports go to `C:\ProgramData\WindowsServerHardeningLab\Runs\...`) and reuse `modules\Lab.AdvancedAudit.psm1`. The Windows 11 files are unchanged.

## Before running

1. Take a VM snapshot and answer the forensics questions first.
2. Edit `server.config.json` from the README. The script refuses to run while `CHANGEME` names are still in it.
   - `Administrators` / `Users`: exact usernames from the README. On a DC, administrators are put in **Domain Admins**.
   - `RequiredServiceNames`: every critical service. Use the service names, for example:
     `DNS`, `W3SVC` (IIS), `FTPSVC` (FTP), `TermService` (RDP), `WinRM`, `DHCPServer`, `Spooler`.
     Anything listed here is never disabled, is restarted if it's stopped, and its feature is never removed.
   - `RemoteDesktopUsers`: only if RDP is critical (`TermService` must be listed too).
   - `RemoveFeatureNames`: names from `Get-WindowsFeature`. Take out `Web-Server` / `Web-Ftp-Server` if IIS or FTP is critical. The script will also refuse a conflicting combination.
   - `AllowedShareNames`: shares the README needs. SYSVOL, NETLOGON and the `$` admin shares are always kept.
   - `ReadOnlyShareNames`: shares from `AllowedShareNames` that "everyone can read but only administrators can change" (for example `Handbook`). The script sets the share to Everyone = Read / Administrators = Full and the folder to Users = Read & execute only.
3. Run as an authorized admin at the VM console in **Windows PowerShell 5.1 as Administrator**.

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Invoke-WindowsServerLabHardening.ps1 -Mode Audit
# read review-files.txt, changes.json and warnings.json in the printed report folder, then:
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Invoke-WindowsServerLabHardening.ps1 -Mode Apply
```

Optional flags are the same as the Windows 11 script: `-RotatePasswords -UpdateDefender -InstallSecurityUpdates -QuickScan -AdvancedAudit`. `-UpdateApps` needs winget, which Server usually doesn't have.

## What it does differently on Server

| Area | Domain Controller | Standalone / member server |
| --- | --- | --- |
| Users | AD users: disable unauthorized, enable authorized, clear *password never expires / not required / reversible encryption / no Kerberos pre-auth / DES only / delegation* flags, report SPN (Kerberoastable) accounts | Local users (same as Windows 11) |
| Groups | Domain/Enterprise/Schema Admins + Administrators keep only README admins; Account/Server/Print/Backup Operators, DnsAdmins, GPCO emptied of users; Guests; Remote Desktop Users follows the profile. Nested groups are reported, not removed | Local groups |
| Password/lockout | `Set-ADDefaultDomainPasswordPolicy` **and** the Default Domain Policy GPO (so gpupdate doesn't undo it) | secedit (local) |
| Security options / user rights | Written to the Default Domain Controllers Policy GPO too; removes Everyone + Pre-Windows 2000 from "Access this computer from the network"; denies Guests | secedit (local) |
| DC hardening | Zerologon (`FullSecureChannelProtection`), LDAP signing + channel binding, secure-channel signing/sealing, strong keys, unconstrained delegation removed from non-DC computers | - |
| DNS (if installed) | Secure-only dynamic updates, zone transfers off, SIGRed fix, DNS restart | same |
| IIS / FTP (only if critical) | Directory browsing off, anonymous FTP off | same |
| Roles/features | `Uninstall-WindowsFeature`, skipped if it would also remove a protected/required feature or service | same |
| RDP / WinRM | If critical: kept on with NLA + TLS + high encryption and firewall rules left open. Otherwise disabled | same |
| Other | IE Enhanced Security Configuration on, SMB1 off, SMB signing + encryption, firewall, auditing (extra DS/Kerberos audits on a DC), Defender, file/webshell scan of `C:\inetpub`, accessibility-backdoor report, `gpupdate /force` | same |

It does **not** automatically: delete files or apps, remove unknown GPOs, remove nested groups, require FTP SSL (that needs a certificate), or restart the server. Those are listed in `warnings.json` to check by hand.

## Added after the Round 2 answer key

| Answer-key item | What the script does now |
| --- | --- |
| Handbook SMB share permissions | `ReadOnlyShareNames`: share = Everyone Read / Administrators Full; folder = Users Read & execute, files inside reset to inherit |
| Everyone may not access this computer from the network | Already set by the local policy step; now re-checked after applying, and reported as a failure if Everyone is still there |
| Windows Defender does not exclude .exe | Removes Defender exclusions for executable/script extensions, whole drives, Windows/Users/Temp/Downloads/web folders and shell processes; other exclusions are reported |
| Removed HFS / TeamViewer (leftovers) | Disables custom inbound firewall allow rules for programs that no longer exist or are unwanted tools; reports every other custom allow rule (`review-firewall-rules.json`) |
| Unknown listening ports (HFS on 8080, netcat) | `review-listeners.json` + a warning for every port opened by a non-Windows program |
| WinRM / "no centralized management tools" | `WinRM` added to `DisableServiceNames` in the config |
| SMB 1.x | Disabled through SMB settings; `FS-SMB1` was taken out of `RemoveFeatureNames` because removing the feature hung for an hour |
| Media, SharpHound archive, password text file, ASPX web shell, Hashcat/HFS/Pinball | The file scan (now on by default; `-SkipFileScan` turns it off) walks every fixed drive except Windows system folders and writes **`review-files.txt`**, highest priority first: likely web shells (dangerous code or scripts in an `uploads` folder), hacking/remote-access tools and games by name (including folders and zip contents, such as SharpHound/BloodHound data), plain-text files mentioning passwords, media files, archives and programs/scripts in unusual places. Nothing is deleted automatically. |

## Added for the State Round (domain controller)

`server.config.json` is filled in for the State Round Windows Server 2022 README (afa.internal domain controller + DNS; Wireshark and WinMerge authorized; hhogan's weak password reset).

New checks for what a departing contractor/attacker leaves on a DC:

| Check | What happens |
| --- | --- |
| LDAP signing / channel binding | **Not changed.** Requiring them stopped DNS from loading its zones on the State Round DC |
| DNS client on the DC | Warns if the DC does not use itself for DNS (SYSVOL and Group Policy break) |
| Services that others depend on | Never disabled (Remote Registry is needed by DFS Namespace, which serves SYSVOL) |
| DNS zone transfers / notify | Every primary zone: transfers off, notify off, secure-only updates. Secondary/stub/forwarder zones and DNS forwarders are reported |
| DCSync (replication) rights | Removed from any domain account that is not a default holder (domain root) |
| Explicit permissions for user accounts on the domain root or AdminSDHolder | Removed |
| Pre-Windows 2000 Compatible Access containing Everyone / Anonymous | Removed |
| Weak fine-grained password policies | Raised to the domain standard |
| SID history, resource-based delegation on the DC | Cleared; other delegation, nested admin groups and adminCount leftovers reported |
| Extra GPOs, domain trusts, passwords in AD user descriptions | Reported (GPO HTML reports saved in the report folder) |
| Windows folder | Second scan for tool-named files, media, AD database/hash copies, unsigned programs in Windows/System32/SysWOW64/Globalization, and scripts in SYSVOL |
| Role removal | Each removal times out after 10 minutes instead of hanging |

Authorized programs (`ProtectedApplicationPatterns`) are now matched against every folder in a path, so files inside `C:\Program Files\Wireshark` are not flagged.
