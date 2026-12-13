# CyberPatriot Windows Server 2022 competition guide

Work top to bottom. Tick each box. Refresh the Scoring Report often.
All commands go in **PowerShell run as Administrator** unless a step says otherwise.

## Contents
0. Five-hour plan
1. Start (README, config, scoring)
2. Forensics questions
3. Run the script
4. If the script will not run
5. Users and groups
6. Passwords, lockout, audit, user rights, security options
7. Defender, firewall, updates
8. Services and features
9. Server roles
10. Software, files, backdoors
11. Browsers and other settings
12. Stuck? Hunting for the last points
13. Something broke: recovery
14. How the script works
15. Final checks
16. Quirks and things that can break (**read before Apply**)
17. What the script does not fully cover
18. Linux images (not covered by the script)

---

## 0. Five-hour plan

| Time | Do |
|---|---|
| 0:00 - 0:20 | Read README twice, fill config, open Scoring Report |
| 0:20 - 1:00 | Forensics questions |
| 1:00 - 1:30 | Script: Audit, read it, then Apply |
| 1:30 - 3:00 | Users, groups, prohibited software and files, backdoors |
| 3:00 - 4:00 | Server roles the README lists, updates |
| 4:00 - 4:45 | Section 12 (hunting) |
| 4:45 - 5:00 | Final checks |

Rules of thumb:
- One change, then watch the score for 1 to 2 minutes when you are unsure about it.
- A **penalty** means you broke something or removed something allowed. Undo it first.
- Do not spend more than 10 minutes on one item. Note it and come back.
- Updates take a long time. **Start Windows Update early** (section 7) and keep working.

## 1. Start

- [ ] Do not restart or change anything yet.
- [ ] Read the **README** on the desktop twice. Then fill in this table on paper.

| Write down | Answer |
|---|---|
| Authorized administrators | |
| Authorized users | |
| Your own login name (never delete or rename it) | |
| Users to CREATE, and their groups | |
| Groups to create | |
| Critical services (web, FTP, DNS, AD, shares, RDP...) | |
| Required software (and "keep it updated") | |
| Prohibited things named in the README | |
| Special rules (password length, max age, banner text) | |

The README always wins over this guide.

- [ ] Open the **Scoring Report**.
- [ ] Find out what the machine is:

```powershell
(Get-CimInstance Win32_OperatingSystem).ProductType
```

`2` = Domain Controller (users are in `dsa.msc`, policies in `gpmc.msc`). `3` = member server (`lusrmgr.msc`, `secpol.msc`). `1` = Windows 10/11.

- [ ] If the image allows VM snapshots, take one. Ask your coach if you are not sure it is allowed.

### Fill in the config

First get the kit into `C:\cp` (Google Drive or USB steps at the top of section 3). Then open `C:\cp\CPConfig.psd1` in Notepad. Example:

```powershell
@{
  AuthorizedAdmins = 'alice','bob'
  AuthorizedUsers  = 'carol','dave'
  CriticalServices = 'DNS','web'
  CriticalSoftware = 'Firefox','Notepad++'
  AllowRDP         = $false
  IsFTPRequired    = $false
  IsWebRequired    = $true
  NewPassword      = 'Ch00se-A-Str0ng-One!'
  ExtraBadSoftware = @()
  ExtraBadFileNames = @()
}
```

- Put **your own name** in the admin list.
- Admins go only in `AuthorizedAdmins`. Standard users go only in `AuthorizedUsers`.
- `CriticalServices` accepts service names or the words `web`, `ftp`, `rdp`, `ssh`, `print`, `snmp`, `webdav`.
- Also set `AllowRDP`, `IsFTPRequired`, `IsWebRequired` to `$true` when the README needs them.
- **An empty or wrong config can make the script disable a service you are scored on.**

## 2. Forensics questions (before fixing anything)

They are worth a lot and your fixes can destroy the evidence.

- [ ] Open every `Forensics Question N.txt` on the desktop.
- [ ] Read the answer format example. Type after `ANSWER:` exactly that way. Save.
- [ ] Check the score after each one.

### Shortcut: let the script collect the facts

Forensics questions ask you to find things on the machine, such as "What is this user's SID?" or "Where is the hidden file?" Running the script in **Audit** mode changes no settings and saves a text file of facts you can search: users, SIDs, groups, events, PowerShell history, tasks, shares, hosts file, hidden files and installed programs.

1. Put `CPHarden.ps1` and `CPConfig.psd1` in `C:\cp`. Click Start, type `PowerShell`, right-click it and choose **Run as administrator**.
2. Go to the folder, then run Audit:

```powershell
cd C:\cp
```

```powershell
powershell -ExecutionPolicy Bypass -File .\CPHarden.ps1 -Mode Audit -OutDir C:\cp\audit
```

3. Open the file:

```powershell
notepad C:\cp\audit\forensics-dump.txt
```

4. Press **Ctrl+F** and search for a word from the question, such as a username or file name.

It does not answer the questions for you and can miss things. On a Domain Controller it does not list domain users or groups: use `Get-ADUser -Filter *` and `Get-ADGroupMember`. If it is not in the file, use the commands below.

### Commands for finding answers yourself

| Question | Command |
|---|---|
| Hash of a file | `Get-FileHash 'C:\path\file' -Algorithm SHA256` (or `MD5`, `SHA1`) |
| Find a file by name | `Get-ChildItem C:\ -Recurse -Force -Filter *name* -ErrorAction SilentlyContinue` |
| Find text inside files | `Get-ChildItem C:\Users -Recurse -File -Force -EA 0 \| Select-String 'word' -List \| Select Path` |
| Recently changed files | `Get-ChildItem C:\Users -Recurse -File -Force -EA 0 \| ? LastWriteTime -gt (Get-Date).AddDays(-7)` |
| SID of a user (member server) | `Get-LocalUser name \| Select Name,SID` |
| SID of a user (DC) | `Get-ADUser name \| Select Name,SID` |
| All properties of a domain user | `Get-ADUser name -Properties *` |
| Who is in a group | `Get-LocalGroupMember Administrators` / `Get-ADGroupMember 'Domain Admins'` |
| Which program is on a port | `Get-NetTCPConnection -State Listen \| Select LocalPort,OwningProcess`, then `Get-Process -Id N \| Select Name,Path` |
| Decode Base64 | `[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('text'))` |
| Decode Base64 (UTF-16, from `powershell -enc`) | `[Text.Encoding]::Unicode.GetString([Convert]::FromBase64String('text'))` |
| Decode hex | `-join ('48656c6c6f' -split '(..)' -ne '' \| % { [char][Convert]::ToByte($_,16) })` |
| Decode binary | `-join ('01001000 01101001' -split ' ' \| % { [char][Convert]::ToByte($_,2) })` |
| URL encoding | `[uri]::UnescapeDataString('a%20b')` |
| Hidden stream in a file | `Get-Item 'C:\file' -Stream *` then `Get-Content 'C:\file' -Stream name` |
| Shared folders | `Get-SmbShare` |
| Event log search | `Get-WinEvent -FilterHashtable @{LogName='Security';Id=4720} \| Format-List` |

ROT13 and layered codes: CyberChef (gchq.github.io/CyberChef) has a "Magic" button. Decode one layer at a time.

Event IDs: 4624 logon, 4625 failed logon, 4720 user created, 4726 user deleted, 4728/4732 added to group, 4698 scheduled task created, 7045 service installed, 1102 log cleared.

Other places: browser history and downloads, Recycle Bin, `C:\inetpub\logs\LogFiles` (web logs), a picture's Properties > Details.

## 3. Run the script

The script needs `CPHarden.ps1` and `CPConfig.psd1` side by side, in `C:\cp` (not in Downloads).

**Getting the kit into the VM from Google Drive** (upload `USB-KIT.zip` to Drive before the day; bring the USB copy as a backup):

- [ ] In the VM, open a private browser window, sign in to Google Drive, download `USB-KIT.zip`, then close the window so you are not left signed in.
- [ ] Open PowerShell with **Run as administrator** and run these one at a time:

```powershell
Expand-Archive "$env:USERPROFILE\Downloads\USB-KIT.zip" C:\cp -Force
```
```powershell
Get-ChildItem C:\cp | Unblock-File
```
```powershell
cd C:\cp
```

Using the USB instead: copy the files into `C:\cp`, then run the last two commands. After unzipping you can delete the zip in Downloads (the script lists any `.zip` or `.ps1` in user folders as suspicious).

- [ ] Fill in `C:\cp\CPConfig.psd1` from the README (section 1), then:
```powershell
powershell -ExecutionPolicy Bypass -File .\CPHarden.ps1 -Mode Audit -OutDir C:\cp\audit
```

- [ ] Open `C:\cp\audit\report.md` in Notepad. `FAIL` = setting Apply would change. `FLAG` = you decide. `REVIEW` = information.
- [ ] **Read section 16 first** (two minutes). It lists what can cost you points.
- [ ] **Forensics finished?** Then run Apply and type `YES` after checking the KEEPING list it prints:

```powershell
powershell -ExecutionPolicy Bypass -File .\CPHarden.ps1 -Mode Apply -Step -NoPrompt -OutDir C:\cp\apply
```

`-Step` stops before every section. Check the score (give it 1-2 minutes), then press **Enter** to run the next section, **s** to skip it, or **q** to stop. If points drop, the section you just ran caused it: open `C:\cp\apply\step-log.txt` to see what it changed.

**Reverting a section.** With `-Step`, after each section that changed something the script asks: **Enter** keeps the changes, **u** reverts that section. To revert one later:

```powershell
powershell -ExecutionPolicy Bypass -File .\CPHarden.ps1 -Revert -OutDir C:\cp\apply
```

Pick a number from the list, `all` (newest first), or `q`. Use the same `-OutDir` as the Apply run (`C:\cp\cleanup` for the cleanup run). Restart afterwards if the section touched features, TLS or SMB.

- **It puts back:** registry, password, lockout, audit and user-rights policy, services, users and group membership, shares, scheduled tasks, startup entries, quarantined files, firewall settings, SMB, Defender settings, event log sizes, removed Windows features, DNS settings, the hosts file and IIS configuration.
- **It cannot put back:** deleted users, changed passwords, uninstalled software and Store apps, killed processes, installed Windows updates, AD Recycle Bin. For those use the VM snapshot.
- The hosts file and IIS configuration are restored as whole files, so reverting an early section also drops later edits to those files. Revert the newest section first when in doubt.
- **The revert has not been tested on a real machine.** Keep the snapshot.

- [ ] Wait 2 minutes. Check the score and penalties. Check the critical services still work.
- [ ] Now the cleanup questions (delete users, remove software, move files). Read each one; Enter means No:

```powershell
powershell -ExecutionPolicy Bypass -File .\CPHarden.ps1 -Mode Apply -Step -ResetPasswords -OutDir C:\cp\cleanup
```

This run goes through **every** section again, so press **s** on any section you skipped or had to undo the first time.

`-ResetPasswords` sets `NewPassword` on other accounts and asks for each one. Leave it off if the README forbids changing passwords. Write the new password down.

- [ ] Restart once near the end (not before forensics), then check the score again.

Add `-SkipFileScan` if the file search is too slow.

**Honest status:** Audit mode has run on Windows 11 and on a Server 2022 member server. **Apply mode has never finished a full run.** One test on a slow home VM got through users, password and audit policy, user rights, registry, Defender and firewall, then the VM froze during the SMB/features part (cause unknown: the VM or the script). The Domain Controller part has never run, and IIS/FTP have only run in Audit. **Take a snapshot before Apply**, watch the score after it, and if the machine freezes or the score drops, revert and use the manual checklists.

## 4. If the script will not run

| Problem | Fix |
|---|---|
| "running scripts is disabled" | Use the `powershell -ExecutionPolicy Bypass -File ...` form above, or `Set-ExecutionPolicy -Scope Process Bypass` |
| "Run this from an ELEVATED PowerShell" | Right-click PowerShell > Run as administrator |
| Red errors but it keeps going | Normal for items the machine does not have. Read the end of the report |
| A line says "... crashed" | Only that section failed. Do that section by hand below |
| It hangs on the file scan | Ctrl+C, run again with `-SkipFileScan` |
| Antivirus blocks it | Do not turn protection off. Do the steps by hand |
| Cannot copy files onto the image | Do everything by hand, sections 5 to 11 |

Do all of sections 5 to 11 anyway. The script does not do everything.

## 5. Users and groups

### Member server: `lusrmgr.msc`
### Domain Controller: `dsa.msc` (turn on View > Advanced Features, check every folder)

- [ ] List users: `Get-LocalUser` (DC: `Get-ADUser -Filter * | Select Name,SamAccountName,Enabled`)
- [ ] Delete or disable users not in the README (forensics first).
  - `Remove-LocalUser name` / `Remove-ADUser name`
- [ ] Create users the README asks for.
  - `New-LocalUser name -Password (Read-Host -AsSecureString)`
  - `New-ADUser -Name name -SamAccountName name -AccountPassword (Read-Host -AsSecureString) -Enabled $true`
- [ ] Create groups the README asks for and add the members.
  - `New-LocalGroup sales; Add-LocalGroupMember sales alice`
  - `New-ADGroup sales -GroupScope Global; Add-ADGroupMember sales alice`
- [ ] Administrators group holds only README admins.
- [ ] DC: check **Domain Admins, Enterprise Admins, Schema Admins, Administrators, Account Operators, Backup Operators, Server Operators, Print Operators, DnsAdmins, Group Policy Creator Owners**. Look for nested groups:
  - `Get-ADGroupMember 'Domain Admins' -Recursive`
  - Leave the built-in Administrator and the default nested groups.
- [ ] Member server: check **Backup Operators, Power Users, Remote Desktop Users, Remote Management Users, Hyper-V Administrators, Event Log Readers, Network Configuration Operators**.
- [ ] Guest disabled. DefaultAccount disabled. Built-in Administrator disabled only if it is not you and the README allows it.
- [ ] Never delete or disable: yourself, `krbtgt` settings, computer accounts ending in `$`.
- [ ] Every user: "Password never expires" off, "Password not required" off, "Reversible encryption" off, "Do not require Kerberos preauthentication" off, "User cannot change password" off.
  - `net user name /passwordreq:yes`
  - `Set-LocalUser name -PasswordNeverExpires $false`
- [ ] Change weak passwords for other users (12+ characters, upper, lower, number, symbol).
- [ ] Check user descriptions for passwords written in them.
- [ ] DC: look for a user with a logon script or an odd "Member Of".

## 6. Policies

Member server: `secpol.msc`. Domain Controller: `gpmc.msc` > edit **Default Domain Policy** (passwords) and **Default Domain Controllers Policy** (rights, options, audit), then `gpupdate /force`.

DC first: `New-Item C:\gpo-backup -ItemType Directory -Force; Backup-GPO -All -Path C:\gpo-backup`

### 6.1 Password and lockout
- [ ] History **24**
- [ ] Maximum age **90** days (or README)
- [ ] Minimum age **1** day
- [ ] Minimum length **12** (or README)
- [ ] Complexity **Enabled**
- [ ] Reversible encryption **Disabled**
- [ ] Lockout threshold **5**, duration **30**, reset **30**
- [ ] Allow Administrator account lockout **Enabled** (if listed)

Command (member server): `net accounts /minpwlen:12 /maxpwage:90 /minpwage:1 /uniquepw:24 /lockoutthreshold:5 /lockoutduration:30 /lockoutwindow:30`

DC: also check `Get-ADFineGrainedPasswordPolicy -Filter *` for a planted weak policy.

### 6.2 Audit policy
- [ ] `auditpol /set /category:* /success:enable /failure:enable`
- [ ] "Audit: Force audit policy subcategory settings" = Enabled

### 6.3 User rights (Local Policies > User Rights Assignment)

| Right | Member server | Domain Controller |
|---|---|---|
| Access this computer from the network | Administrators, Users | Administrators, Authenticated Users, Enterprise Domain Controllers |
| Allow log on locally | Administrators, Users | Administrators |
| Allow log on through Remote Desktop | Administrators, Remote Desktop Users | Administrators |
| Act as part of the operating system / Create a token / Trusted caller / Lock pages | nobody | nobody |
| Debug programs, Take ownership, Firmware values | Administrators | Administrators |
| Back up, Restore | Administrators, Backup Operators | leave defaults |
| Load drivers, Manage security log, Force remote shutdown | Administrators | leave defaults |
| Deny network / local / RDP log on | includes Guests | includes Guests |

Remove **Everyone, Guests, ANONYMOUS** from every "allow" right. Keep LOCAL SERVICE, NETWORK SERVICE, SERVICE and `NT SERVICE\...`. Look for a planted "Deny ... Users".

### 6.4 Security options
- [ ] Accounts: Guest status Disabled; blank passwords console only Enabled
- [ ] Interactive logon: Ctrl+Alt+Del required (setting "Do not require" = Disabled)
- [ ] Interactive logon: Don't display last signed-in = Enabled
- [ ] Interactive logon: inactivity limit 900 seconds; message title and text set; cached logons 4
- [ ] Network client: sign (always) Enabled; unencrypted password Disabled
- [ ] Network server: sign (always) Enabled
- [ ] Network access: anonymous SID/name translation Disabled; no anonymous SAM enumeration (both) Enabled; Everyone applies to anonymous Disabled; no stored credentials Enabled
- [ ] Network security: no LM hash Enabled; LAN Manager level = NTLMv2 only, refuse LM and NTLM; NTLM minimum security = NTLMv2 + 128-bit (both)
- [ ] Shutdown without logon Disabled
- [ ] UAC: all on; admins "prompt for consent on secure desktop"; standard users "prompt for credentials"; built-in Administrator approval mode Enabled
- [ ] DC: LDAP signing Require; channel binding Always; server operators schedule tasks Disabled; refuse machine password change Disabled; vulnerable Netlogon channel connections Not Defined

### 6.5 DC: planted Group Policies
- [ ] `Get-GPO -All | Sort ModificationTime -Descending`. Open each one's **Settings** tab. Look for firewall off, Defender off, extra admins, startup or logon scripts.

## 7. Defender, firewall, updates

- [ ] Install Defender if missing: `Install-WindowsFeature Windows-Defender` (restart later)
- [ ] Windows Security: real-time, cloud, sample submission, **Tamper Protection** all on (Tamper is by hand only)
- [ ] Remove exclusions: `Get-MpPreference | fl Exclusion*`
- [ ] `gpedit.msc` > Windows Components > Microsoft Defender Antivirus: "Turn off" = Not configured
- [ ] `Update-MpSignature; Start-MpScan -ScanType QuickScan; Get-MpThreatDetection`
- [ ] Firewall on for Domain, Private, Public; inbound Block, outbound Allow
  - `Set-NetFirewallProfile -All -Enabled True -DefaultInboundAction Block -DefaultOutboundAction Allow`
- [ ] `wf.msc`: disable odd inbound rules (programs in Users or Temp, ports 4444, 1337, 31337). On a DC leave AD DS, DNS, Kerberos, Netlogon, DFS rules.
- [ ] Server Manager > Local Server > **IE Enhanced Security Configuration** On for both
- [ ] Windows Update: automatic updates on, then **install all updates** (`sconfig` option 6, or Settings). Start early.
- [ ] SmartScreen on (App & browser control)

## 8. Services and features

`services.msc`. Stop and set **Disabled** unless the README needs it:

- [ ] Remote Registry, Telnet, SNMP, SNMP Trap
- [ ] SSDP Discovery, UPnP Device Host
- [ ] Microsoft FTP Service, World Wide Web Publishing
- [ ] Remote Desktop (keep if README needs it)
- [ ] Routing and Remote Access, Internet Connection Sharing
- [ ] Print Spooler (always on a DC unless it is a print server)
- [ ] Xbox services, Simple TCP/IP, WebClient, Media Player sharing, Fax
- [ ] OpenSSH Server, TeamViewer, AnyDesk, VNC
- [ ] Unknown service running from `C:\Users`, Temp or ProgramData: investigate

Keep running: Windows Defender, Firewall, Event Log, Windows Update.
**Never disable on a DC:** NTDS, DNS, Kdc, Netlogon, DFSR, W32Time, ADWS, IsmServ.
Keep WinRM on servers unless the README says otherwise.

Features (Server Manager > Remove Roles and Features):
- [ ] SMB 1.0, Telnet Client, TFTP Client, PowerShell 2.0, SNMP, Simple TCP/IP
- [ ] `Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force`
- [ ] Roles the README does not need (check carefully before removing any role)

## 9. Server roles (harden what the README needs; do not remove it)

### Active Directory
- [ ] Enable AD Recycle Bin (dsac.exe)
- [ ] Only DCs trusted for delegation: `Get-ADComputer -Filter 'TrustedForDelegation -eq $true'`; check users too
- [ ] Scripts in `C:\Windows\SYSVOL\domain\scripts` and each policy's Scripts folder
- [ ] Machine account quota 0 (optional)
- [ ] `dcdiag /q` shows nothing

### DNS (`dnsmgmt.msc`)
- [ ] Each zone: dynamic updates **Secure only**; zone transfers off (unless a secondary is listed)
- [ ] Look for odd records pointing real websites at strange addresses
- [ ] Check forwarders

### IIS web (`inetmgr`)
- [ ] Directory browsing off (server and each site)
- [ ] Remove X-Powered-By header
- [ ] Basic authentication off (unless needed with HTTPS)
- [ ] Logging on
- [ ] App pools run as ApplicationPoolIdentity, not LocalSystem
- [ ] Web shells in `C:\inetpub\wwwroot` (strange .aspx/.asp/.php)
- [ ] Users and Everyone have no write access to the site folder
- [ ] WebDAV off

### FTP
- [ ] Anonymous authentication off
- [ ] Authorization rules: no anonymous or all-users write
- [ ] Require SSL (if a certificate exists), user isolation, logging
- [ ] Look through the FTP root folder for prohibited files

### File shares (`fsmgmt.msc`)
- [ ] Remove shares the README does not mention (not ADMIN$, C$, IPC$, NETLOGON, SYSVOL)
- [ ] No Everyone Full/Change on share or NTFS permissions

### DHCP (`dhcpmgmt.msc`)
- [ ] Audit logging on; scope options 003 (router) and 006 (DNS) correct; reservations expected

### Remote Desktop (if required)
- [ ] Network Level Authentication on; only correct users in Remote Desktop Users

### SSL/TLS (servers)
- [ ] SSL 2.0, 3.0, TLS 1.0, 1.1 disabled under `HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols` (script does this)

## 10. Software, files, backdoors

### Software (`appwiz.cpl`, sort by Installed On)
- [ ] Hacking: Wireshark, Npcap, Nmap, Cain, John, Hashcat, Ophcrack, Metasploit, keyloggers, Cheat Engine
- [ ] Games: Steam, Epic, Minecraft, Roblox, Solitaire
- [ ] File sharing: uTorrent, BitTorrent, qBittorrent, Vuze, FrostWire
- [ ] Remote control: TeamViewer, AnyDesk, VNC, RustDesk
- [ ] Media servers or web servers you did not expect (Jellyfin, Plex, HFS, XAMPP)
- [ ] Update required software (browser, Notepad++, 7-Zip, etc.)

### Files (Explorer > View > Hidden items and File name extensions)
- [ ] `Get-ChildItem C:\Users -Recurse -Force -Include *.mp3,*.mp4,*.wav,*.avi,*.mkv,*.mov,*.torrent -EA 0`
- [ ] Password lists, credit card or SSN files, packet captures
- [ ] Portable tools in Downloads, Desktop, Public, Temp, `C:\` (nc.exe, mimikatz)
- [ ] Look in odd folders on `C:\` and other drives
- [ ] Empty Recycle Bin **after** forensics

### Backdoors
- [ ] Task Scheduler (`taskschd.msc`): check the Actions of every non-Microsoft task
- [ ] Startup: Task Manager > Startup, `shell:startup`, `shell:common startup`
- [ ] Run keys: `Get-CimInstance Win32_StartupCommand | fl Name,Command,Location`
- [ ] Services: `Get-CimInstance Win32_Service | ? PathName -match 'Users|Temp|ProgramData|nc\.exe|powershell' | fl Name,PathName`
- [ ] Listening ports: `netstat -abno`
- [ ] Sticky keys: `Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options' | ? { $_.GetValue('Debugger') }`; `sfc /scannow`
- [ ] Hosts file: `notepad C:\Windows\System32\drivers\etc\hosts`
- [ ] WMI persistence: `Get-CimInstance -Namespace root\subscription -ClassName __EventConsumer` (SCM Event Log Consumer is normal)
- [ ] PowerShell profiles: `$PROFILE | fl *` and check those files
- [ ] Red flags: `-enc`, `-WindowStyle Hidden`, nc, mshta, .vbs/.bat/.ps1 in Public or Temp

## 11. Browsers and other settings
- [ ] Edge/Chrome/Firefox: updated, SmartScreen or Safe Browsing on, pop-ups blocked, no saved passwords, no odd extensions or homepage
- [ ] AutoPlay off; screen saver 10 minutes with password
- [ ] LLMNR off; NetBIOS over TCP/IP off (not on a DC unless safe)
- [ ] WDigest off
- [ ] PowerShell script block and module logging on
- [ ] PrintNightmare: Point and Print shows warnings; only admins install drivers
- [ ] Remote Assistance off
- [ ] Do **not** turn on BitLocker

## 12. Hunting for the last points
1. Read the README again, line by line. Each sentence may be a scored item.
2. Re-check users and every group, including nested groups.
3. Sort installed programs by date; anything added recently is suspect.
4. Check other user profiles' Desktop, Documents, Downloads, Music.
5. Run Audit again and read every FLAG and REVIEW.
6. Check updates for Windows **and** third-party programs.
7. Re-check scheduled tasks, shares, and startup items.
8. Run a full Defender scan.
9. DC: read every GPO.
10. Check README services are set to Automatic and running.

## 13. Something broke

| Symptom | Fix |
|---|---|
| Score dropped after Apply | Look at penalties. Start the named service or restore the user. See `report.md` FIXED lines |
| Undo one section of the script | `powershell -ExecutionPolicy Bypass -File .\CPHarden.ps1 -Revert -OutDir C:\cp\apply` |
| `-Revert` fails or finds nothing (registry and services only) | `powershell -ExecutionPolicy Bypass -File .\CPHarden.ps1 -Undo C:\cp\apply\undo.csv` |
| A needed service is off | `Set-Service NAME -StartupType Automatic; Start-Service NAME` |
| FTP or web feature was removed | Server Manager > Add Roles and Features |
| Restore password/rights policy | `secedit /configure /db C:\cp\r.sdb /cfg C:\cp\apply\backup-secpol.inf` |
| Restore audit policy | `auditpol /restore /file:C:\cp\apply\backup-auditpol.csv` |
| Shares or old clients cannot connect | `Set-SmbServerConfiguration -EncryptData $false -RejectUnencryptedAccess $false -Force` |
| Website or RDP fails after restart | Set `Enabled` to 1 for TLS 1.0/1.1 under SCHANNEL, restart |
| Scoring report stops updating | Check internet, firewall outbound = Allow, then undo TLS changes |
| Locked out after Remote Desktop change | Use the VM console window |
| DC logons fail after GPO edit | `Restore-GPO -Name 'Default Domain Controllers Policy' -Path C:\gpo-backup` |

`-Revert` (section 3) is the main way back. `-Undo` restores only registry values and service start types.

## 14. How the script works

- **Audit** (default) checks and reports. It does not change system settings; it only writes reports in the output folder.
- **Apply** first backs up security policy, audit policy, registry areas and service states, then fixes settings. You type `YES` to start.
- `-NoPrompt`: safe fixes only, no cleanup questions.
- Without `-NoPrompt`: asks y/N before deleting users, removing software or shares, moving files. Default is No. Files are moved to `C:\CPQuarantine`.
- **Without asking**, Apply changes: password, lockout, audit and rights policy; many registry settings; old TLS; Defender settings and exclusions; firewall profiles; SMB; unneeded features (including IIS FTP if not required); risky services; debugger hijacks; some account flags; disables Guest.
- Output: `report.md` (to do list), `results.csv`, `transcript.txt`, `forensics-dump.txt`, `installed-software.csv`, `candidate-files.csv` (not with `-SkipFileScan`).
- Switches: `-Mode Audit|Apply`, `-NoPrompt`, `-ResetPasswords`, `-SkipFileScan`, `-OutDir`, `-ConfigPath`, `-Undo`, `-Revert`.

**It does not:** answer forensics, read the README, update programs, turn on Tamper Protection, create groups, fix DHCP settings, edit Group Policy objects (so a GPO can override it on a DC), or recognise every bad program.

## 15. Final checks
- [ ] Every README service works (`nslookup` your domain, open the website, connect to FTP or the share)
- [ ] You can still log in and open an admin PowerShell
- [ ] No penalties on the Scoring Report
- [ ] Forensics files saved
- [ ] All users and admins match the README
- [ ] Restarted if updates or features needed it, then checked the score again

## 16. Quirks and things that can break

### Before you run Apply
- **Apply has never finished a full run.** One test on a slow VM froze during the Features/SMB section (cause unknown). The DC part has never run; IIS and FTP have only run in Audit. The portable-tool, deny-rights, module-logging and unpause fixes have only been tested with fake data.
- **If it freezes:** wait 5 minutes, then revert the snapshot. Run again with `-Step` and press **s** on that section.
- **Use a new `-OutDir` for every Apply run.** Reusing one overwrites `undo.csv` and the backups, so you lose the original values.
- **Re-unzipping overwrites `CPConfig.psd1`.** Save your filled-in copy somewhere else first.
- **Empty or misspelled names in the config:** no user add, delete or admin questions, or the wrong ones. Check the KEEPING and user lists before typing `YES`.

### What Apply changes without asking (even with `-NoPrompt`)
| Change | What can break | Fix |
|---|---|---|
| Turns off RDP if `AllowRDP` is false | Remote Desktop stops | Set `AllowRDP = $true` before running |
| Disables services not in `CriticalServices` (web, FTP, SSH, Print Spooler, Bluetooth and more) | A README service stops | List it in the config; or `Set-Service NAME -StartupType Automatic; Start-Service NAME` |
| Removes the IIS FTP feature (unless FTP is required), Telnet, SNMP, SMB1, OpenSSH Server | A needed feature is gone | Server Manager > Add Roles and Features |
| SMB encryption and signing required | Old clients cannot open shares | Section 13 |
| Turns off TLS 1.0 and 1.1 (after restart) | Old website, FTP or RDP clients fail | Section 13 |
| Password, lockout and banner values are fixed (12 characters, 90 days, "Authorized Use Only") | README asks for different values | Set the README values again **after** Apply |
| Removes all Defender exclusions | A README-required exclusion is gone | Add it back in Windows Security |
| Firewall blocks inbound unless a rule allows it | A service with no rule is unreachable | Add an allow rule for its port |
| Removes "Deny log on" entries for normal groups and README users | README wanted one of them | Add it back in `secpol.msc` |

### Cleanup questions (without `-NoPrompt`)
- **Never say y to anything named CyberPatriot, CCS or VMware** (services, tasks, startup entries, firewall rules, files). That is the scoring client and the VM tools.
- It asks about **every** non-Microsoft scheduled task and startup entry, including harmless ones. Read the command first.
- **Deleting a user cannot be undone.** Forensics first.
- "Move ALL media files" moves every one, including any the README allows. It only prints the first 40, so check `candidate-files.csv` for the rest.
- Saying y to "Revoke Everyone" leaves **Authenticated Users with Read only**. If the README needs write access, grant it again.
- To keep a share but fix its permissions, answer **n** to "Remove share", then answer the revoke question.
- An uninstall may open a window you must click through, and can say FIXED even if it failed. Check `appwiz.cpl`.
- Portable tools are matched by name. A README-allowed tool (for example PsExec or ProcDump) can show up.
- **Restore a quarantined file:** it is in `C:\CPQuarantine` with 7 extra characters in front of its name. Its old path is in `candidate-files.csv`.

### Reading the results
- **FIXED means "tried".** Some services, features, users and uninstalls report FIXED even when the change failed. Check anything that matters.
- A new or created user needs `NewPassword` to be 12+ characters and complex, or creation and reset fail.
- A user right that **nobody** holds can print a red `Compare-Object` error and still show PASS. Check it in `secpol.msc`.
- Unwanted-software flags match parts of names (for example `abel` also matches "Label"). Check before removing.
- **WinSCP, browsers, Notepad++, LibreOffice:** update them. Do not remove them unless the README says so.
- The report lists only the first 150 files and cleanup asks about the first 120 non-media files. The full list is `candidate-files.csv`.
- `forensics-dump.txt` is limited: on a DC it does **not** list domain users or groups (use `Get-ADUser` and `Get-ADGroupMember`), and it only checks the first 5000 files for hidden streams.
- The tool search adds about a minute or more. `-SkipFileScan` skips it too.
- A Group Policy can override settings the script made. On a DC, check `gpmc.msc`, then `gpupdate /force`.
- `-Undo` restores registry values and service startup types only. Use `-Revert` for the rest.
- `-Revert` reads settings before and after each section. That makes Apply slower, and anything else that changes during a section (Windows Update, you editing by hand) is recorded as part of it.
- A line starting `FAILED` during a revert means that item is still changed: fix it by hand or use the snapshot.

## 17. What the script does not fully cover

Do these by hand.

- [ ] **Update programs** (browser, Notepad++, WinSCP, LibreOffice and anything the README names).
- [ ] **Passwords written inside files** (the script only matches file names):

```powershell
Get-ChildItem C:\Users,C:\inetpub,C:\ProgramData -Recurse -File -Force -Include *.txt,*.csv,*.ini,*.config,*.ps1,*.bat -EA 0 | Select-String -Pattern 'password|passwd|pwd' -List | Select-Object Path
```

- [ ] **Share and folder permissions** (the script only catches "Everyone"):

```powershell
Get-SmbShare | ForEach-Object { "--- $($_.Name) $($_.Path)"; Get-SmbShareAccess $_.Name | Format-Table AccountName,AccessRight; if ($_.Path) { icacls $_.Path } }
```

- [ ] **Netcat or other backdoors** that are renamed: check listening ports, tasks, services and Run keys (section 10).
- [ ] Tamper Protection, DC Group Policy settings, DNS records, DHCP options, IIS request filtering, FTP authorization rules.
- [ ] Creating the groups the README asks for.
- [ ] Forensics answers. The script only collects evidence.
- [ ] The `README.pdf` in the study files is a Cisco router cheat sheet. It is **not** the competition README; read the one on the image.

## 18. Linux images (not covered by the script)

The practice answer keys also had Linux Mint 21 and Debian 12 images. `CPHarden.ps1` is Windows only. These commands are general and **untested**. Do forensics first.

| Task | Command |
|---|---|
| Firewall | `sudo apt install ufw; sudo ufw enable` |
| Updates | `sudo apt update && sudo apt upgrade` (also turn on automatic and security updates) |
| Remove tools and games | `sudo apt purge nmap ophcrack ettercap-common freeciv*` |
| Stop unneeded servers | `sudo systemctl disable --now apache2 vsftpd` |
| SSH | In `/etc/ssh/sshd_config`: `PermitRootLogin no`, `PermitEmptyPasswords no`, then `sudo systemctl restart ssh` |
| Password age | In `/etc/login.defs`: `PASS_MIN_DAYS 1`, `PASS_MAX_DAYS 90` |
| Password length | `sudo apt install libpam-pwquality`, then `minlen = 12` in `/etc/security/pwquality.conf` |
| Delete / create user | `sudo deluser name` / `sudo adduser name` |
| Admin rights | `sudo usermod -aG sudo name` / `sudo gpasswd -d name sudo` |
| Change password | `sudo passwd name`; force change at next login: `sudo chage -d 0 name` |
| Media files | `sudo find /home -iname '*.mp3'` |
| Guest login (LightDM) | `allow-guest=false` under `[Seat:*]` in `/etc/lightdm/lightdm.conf` |
| Browser | Update it and block pop-ups |
