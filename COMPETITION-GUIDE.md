# CyberPatriot Windows competition guide (Server 2022, Windows 10 and 11)

Written so you can follow it even if you have never done this before. Work from top to bottom and tick each box. Refresh the Scoring Report often.
All commands go in **PowerShell run as Administrator** unless a step says otherwise.

## Contents
0. How to use this guide (basics: how to open things)
1. Start: README, scoring report, getting the files, config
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
13. Something broke
14. How the script works
15. Final checks
16. Quirks and things that can break (**read before Apply**)
17. What the script does not fully cover
18. Linux images (not covered by the script)

---

## 0. How to use this guide

### Words used here

| Word | Meaning |
|---|---|
| VM | The practice computer running inside a window. **All work happens inside it**, never on the school PC itself |
| Host | The real school PC the VM runs on. Change nothing on it |
| README | A file on the VM's desktop that says who is allowed and what must keep working |
| Scoring Report | A file on the VM's desktop that shows your points and penalties |
| Snapshot | A saved copy of the VM that you can go back to |
| DC | Domain Controller: a server that holds the accounts for a whole network |
| Member server | A server that is not a DC. Its accounts are on the computer itself |
| GPO | Group Policy Object: a bundle of settings a DC pushes out |

### How to open an administrator PowerShell
1. Click the **Start** button (bottom left of the VM).
2. Type `powershell`.
3. Right-click **Windows PowerShell** and choose **Run as administrator**.
4. If Windows asks "Do you want to allow this app to make changes?", click **Yes**.
5. The window title must start with **Administrator:**. If it does not, close it and do steps 1 to 4 again.

### How to type a command
- Copy one grey box at a time, right-click inside PowerShell to paste, then press **Enter**.
- Words like `bob`, `alice`, `sales`, `corp.local` or `C:\path\file` are **examples**. Replace them with the real name from your README before pressing Enter.
- Red text means the command did not work. Read the first red line.

### How to open a tool with the Run box
Hold the **Windows key** and press **R**, type the name, press **Enter**. If you are using the VM in a window and Windows+R opens something on the school PC instead, click Start and type the name.

| Type this | Opens |
|---|---|
| `lusrmgr.msc` | Local Users and Groups (member server only) |
| `dsa.msc` | Active Directory Users and Computers (DC) |
| `secpol.msc` | Local Security Policy |
| `gpedit.msc` | Local Group Policy Editor |
| `gpmc.msc` | Group Policy Management (DC) |
| `services.msc` | Services |
| `taskschd.msc` | Task Scheduler |
| `wf.msc` | Firewall with Advanced Security |
| `fsmgmt.msc` | Shared Folders |
| `appwiz.cpl` | Programs and Features (uninstall) |
| `servermanager` | Server Manager |

### The order that matters
1. README first, so you do not remove something that is allowed.
2. Forensics second, because fixing things can erase the answers.
3. Fixes last.

### Quick wins first
These are common on images of any level, and all of them scored on a practice image.
- [ ] Remove users who are not in the README, including ones with odd characters in the name (5.2)
- [ ] Take users out of groups they should not be in, such as Remote Management Users (5.6)
- [ ] Firewall on for all three profiles (7.6)
- [ ] Update the README's required programs, such as Firefox (10.2)
- [ ] Uninstall programs that are not for work, **even if they look harmless**, unless the README lists them (a map or globe viewer was worth the most) (10.1)
- [ ] Password maximum age and account lockout (6.1, 6.2)
- [ ] Audit policy changes and file share access (6.3)
- [ ] Require CTRL+ALT+DEL, no LM hashes, no plaintext passwords, RDP network-level authentication (6.5; the script does these)
- [ ] Remove Windows features and services nobody needs, such as Net.Tcp Port Sharing (8)

Then work through the rest of the guide. A higher-level image has the same basics plus more hidden ones.

### After the script: your checklist
The script does **not** finish the job. After Apply and Cleanup, go down this list.

**Forensics (do these BEFORE Apply or Cleanup)**
The script only **collects clues**. It does not answer the questions. Audit and Apply save `forensics-dump.txt` in the run's output folder (`-Cleanup` does not make one). Open it, changing `audit` to your run's folder:

```powershell
notepad C:\cp\audit\forensics-dump.txt
```

- [ ] Every forensics question answered and saved (section 2 shows how)

**Then by hand**
- [ ] Users, admins and every group match the README (5)
- [ ] Create the groups and users the README asks for (5.3, 5.4)
- [ ] Password, lockout, audit, user rights and security options (6)
- [ ] Defender, firewall and Windows Update (7)
- [ ] Services and old features (8)
- [ ] Server settings for README roles: DC Group Policy, DNS records, DHCP, IIS, FTP, shares, Remote Desktop (9)
- [ ] Uninstall bad programs (10.1)
- [ ] Update programs: browser, Notepad++, WinSCP, LibreOffice and anything the README names (10.2)
- [ ] Prohibited files (10.3)
- [ ] Passwords saved inside files (command in 17)
- [ ] Share and folder permissions (command in 17)
- [ ] Renamed backdoors: listening ports, tasks, services, Run keys (10.4)
- [ ] Browser and Windows settings (11)
- [ ] Turn on Tamper Protection (7.2)

**To finish**
- [ ] Points still missing: section 12
- [ ] Final checks: section 15

### If you also use the two checklist PDFs
Their script (`Harden.ps1`) is **not** the script in this kit. Do not run its commands, and do not skip the steps they mark as done by the script. Use `CPHarden.ps1`.

### Five-hour plan

| Time | Do |
|---|---|
| 0:00 - 0:20 | Read the README twice, fill in the config, open the Scoring Report |
| 0:20 - 1:00 | Forensics questions |
| 1:00 - 1:30 | Script: Audit, read it, then Apply |
| 1:30 - 3:00 | Users, groups, prohibited software and files, backdoors |
| 3:00 - 4:00 | Server roles the README lists, updates |
| 4:00 - 4:45 | Section 12 (hunting) |
| 4:45 - 5:00 | Final checks |

Rules of thumb:
- When unsure about a change, make only that one, then watch the Scoring Report for 1 to 2 minutes.
- A **penalty** means you broke something or removed something allowed. Undo that first.
- Do not spend more than 10 minutes on one item. Write it down and come back.
- Updates take a long time. **Start Windows Update early** (section 7) and keep working.

## 1. Start

### 1.1 Read the README
- [ ] Do not restart or change anything yet.
- [ ] Double-click **README** on the VM's desktop. Read all of it twice.
- [ ] Fill in this table on paper.

| Write down | Answer |
|---|---|
| Authorized administrators | |
| Authorized users | |
| Your own login name (never delete or rename it) | |
| Users to CREATE, and their groups | |
| Groups to create | |
| Critical services (web, FTP, DNS, AD, file shares, RDP...) | |
| Required software, which one must be the **default**, and "keep it updated" (never remove these or their files) | |
| Prohibited things named in the README | |
| Special rules (password length, maximum age, banner text) | |

The README always wins over this guide.

### 1.2 Open the Scoring Report
- [ ] Double-click **Scoring Report** (or "CyberPatriot Scoring Report") on the desktop.
- [ ] Note the starting score. Keep it open and refresh it (F5) after changes. It can take 1 to 2 minutes to update.

### 1.3 Find out what kind of machine it is
- [ ] Open an administrator PowerShell (section 0) and run:

```powershell
(Get-CimInstance Win32_OperatingSystem).ProductType
```

| You see | It is | Users are in | Policies are in |
|---|---|---|---|
| `2` | Domain Controller | `dsa.msc` | `gpmc.msc` |
| `3` | Member or standalone server | `lusrmgr.msc` | `secpol.msc` |
| `1` | Windows 10 or 11 | `lusrmgr.msc` | `secpol.msc` |

### On Windows 10 or 11, read this
The click paths in this guide are written for Server 2022. Users, policies, services, files and backdoors work the same way. Use this table where they differ. Skip the Domain Controller parts.

| Guide says | On Windows 10 or 11 do this |
|---|---|
| Server Manager, `Get-WindowsFeature`, `Install-WindowsFeature` (7.1, 8.3, section 9) | These do not exist. Use the commands under this table |
| Server roles (section 9) | Only 9.3 to 9.5 and 9.7 apply, and only if the README lists a website, FTP, shares or Remote Desktop |
| Windows Update (7.8) | Windows 11: Settings > Windows Update. Windows 10: Settings > Update & Security |
| Optional features (8.4) | Windows 11: Settings > System > Optional features. Windows 10: Settings > Apps > Optional features |
| Remote Desktop (9.7) | Settings > System > Remote Desktop |
| Uninstall programs (10.1) | `appwiz.cpl`, and also Settings > Apps > Installed apps |
| IE Enhanced Security (7.9) | Not there. Skip it |
| `lusrmgr.msc`, `secpol.msc`, `gpedit.msc` | Missing on Home editions. Use the typed commands |

Remove old features (instead of 8.3): press Windows+R, type `optionalfeatures`, and untick SMB 1.0, Telnet Client, TFTP Client, Windows PowerShell 2.0 and Simple TCPIP services. Or type:

```powershell
Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol,TelnetClient,TFTP,MicrosoftWindowsPowerShellV2Root -NoRestart
```

An "unknown feature" error means this version of Windows does not have it.

On Windows 10 or 11, File Explorer's hidden items switch is **View > Show > Hidden items** (11) or **View > Hidden items** (10).

- [ ] If the VM software allows snapshots, take one now (VMware: **VM > Snapshot > Take Snapshot**). Ask your coach if you are not sure it is allowed.

### 1.4 Get the files into C:\cp
The files are at `github.com/samh131313/cp-kit`.

1. In the VM, open **Edge**. In the address bar type `github.com/samh131313/cp-kit` and press Enter.
2. Click the green **Code** button, then **Download ZIP**. It saves `cp-kit-main.zip` in Downloads.
3. In an administrator PowerShell, run these one at a time:

```powershell
Expand-Archive "$env:USERPROFILE\Downloads\cp-kit-main.zip" C:\cp-download -Force
```

```powershell
New-Item C:\cp -ItemType Directory -Force
```

```powershell
Copy-Item C:\cp-download\cp-kit-main\* C:\cp -Force
```

```powershell
Get-ChildItem C:\cp | Unblock-File
```

4. Check the four files are there:

```powershell
Get-ChildItem C:\cp
```

You should see `COMPETITION-GUIDE.html`, `COMPETITION-GUIDE.md`, `CPConfig.psd1` and `CPHarden.ps1`.

**From Google Drive instead** (upload `USB-KIT.zip` to Drive before the day, and bring a USB copy as a backup):

1. In the VM, open a private browser window and sign in to Google Drive.
2. Download `USB-KIT.zip`, then close the window so you are not left signed in.
3. In an administrator PowerShell, run these one at a time:

```powershell
Expand-Archive "$env:USERPROFILE\Downloads\USB-KIT.zip" C:\cp -Force
```

```powershell
Get-ChildItem C:\cp | Unblock-File
```

```powershell
cd C:\cp
```

**From a USB stick instead:** copy the four files into `C:\cp`, then run the last two commands above. After unzipping you can delete the zip in Downloads.

**If the VM has no internet:** download the ZIP on the school PC, then drag it from the school PC onto the VM's desktop (needs VMware Tools or VirtualBox drag-and-drop), and change the path in the first command to `$env:USERPROFILE\Desktop\cp-kit-main.zip`. If the school blocks it, ask your coach and use the manual steps.

After the files are in `C:\cp`, delete the ZIP in Downloads and the folder `C:\cp-download`. The script lists `.zip` and `.ps1` files in user folders as suspicious.

### 1.5 Fill in the config
This file tells the script who and what is allowed. **A wrong or empty config can make the script turn off something you are scored on.**

1. Run:

```powershell
notepad C:\cp\CPConfig.psd1
```

2. Type the names from your README between quotes, separated by commas. Example:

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

3. Press **Ctrl+S**, close Notepad.

| Line | What to put |
|---|---|
| `AuthorizedAdmins` | Administrators from the README, **including your own login name** |
| `AuthorizedUsers` | Standard users only. Do not repeat the admins |
| `CriticalServices` | What must keep running: service names, or the words `web`, `ftp`, `rdp`, `ssh`, `print`, `snmp`, `webdav` |
| `CriticalSoftware` | Programs the README wants kept |
| `AllowRDP` | `$true` if the README needs Remote Desktop |
| `IsFTPRequired` | `$true` if the README needs FTP |
| `IsWebRequired` | `$true` if the README needs a website |
| `NewPassword` | A strong password: 12+ characters with upper, lower, number and symbol. Write it down |

## 2. Forensics questions (before fixing anything)

They are worth a lot of points, and your fixes can destroy the evidence.

### 2.1 How to answer one
1. On the VM's desktop, double-click **Forensics Question 1.txt**.
2. Read the whole question, including the example of how the answer must look.
3. Find the answer using 2.2 or 2.3.
4. Click right after `ANSWER:` and type the answer in exactly the same style as the example.
5. Press **Ctrl+S**.
6. Check the Scoring Report after a minute or two.
7. Do the same for every other question file.

### 2.2 Shortcut: let the script collect the facts
Running the script in **Audit** mode changes no settings and saves a text file of facts you can search: users, SIDs, groups, events, PowerShell history, tasks, shares, hosts file, hidden files and installed programs.

1. Do 1.4 and 1.5 first.
2. In an administrator PowerShell:

```powershell
cd C:\cp
```

```powershell
powershell -ExecutionPolicy Bypass -File .\CPHarden.ps1 -Mode Audit -OutDir C:\cp\audit
```

3. Wait for the line that says `Done in`. Then open the file:

```powershell
notepad C:\cp\audit\forensics-dump.txt
```

4. Press **Ctrl+F** and search for a word from the question, such as a username or file name.

Apply saves the same file in its own output folder; `-Cleanup` does not make one. It does not answer the questions for you and can miss things. On a DC it does not list domain users or groups: use `Get-ADUser -Filter *` and `Get-ADGroupMember`. If something is not in the file, use the commands below.

### 2.3 Commands for finding answers yourself

| The question asks for | Type this |
|---|---|
| Hash of a file | `Get-FileHash 'C:\path\file' -Algorithm SHA256` (change to `MD5` or `SHA1` if asked) |
| Where a file is | `Get-ChildItem C:\ -Recurse -Force -Filter *name* -ErrorAction SilentlyContinue` |
| Which file contains a word | `Get-ChildItem C:\Users -Recurse -File -Force -EA 0 \| Select-String 'word' -List \| Select Path` |
| Recently changed files | `Get-ChildItem C:\Users -Recurse -File -Force -EA 0 \| ? LastWriteTime -gt (Get-Date).AddDays(-7)` |
| SID of a user (member server) | `Get-LocalUser bob \| Select Name,SID` |
| SID of a user (DC) | `Get-ADUser bob \| Select Name,SID` |
| Everything about a domain user | `Get-ADUser bob -Properties *` |
| Who is in a group | `Get-LocalGroupMember Administrators` (DC: `Get-ADGroupMember 'Domain Admins'`) |
| Which program is on a port | `Get-NetTCPConnection -State Listen \| Select LocalPort,OwningProcess` then `Get-Process -Id 1234 \| Select Name,Path` |
| Decode Base64 | `[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('text'))` |
| Decode Base64 from `powershell -enc` | `[Text.Encoding]::Unicode.GetString([Convert]::FromBase64String('text'))` |
| Decode hex | `-join ('48656c6c6f' -split '(..)' -ne '' \| % { [char][Convert]::ToByte($_,16) })` |
| Decode binary | `-join ('01001000 01101001' -split ' ' \| % { [char][Convert]::ToByte($_,2) })` |
| Decode URL text | `[uri]::UnescapeDataString('a%20b')` |
| Hidden stream in a file | `Get-Item 'C:\file' -Stream *` then `Get-Content 'C:\file' -Stream name` |
| Shared folders | `Get-SmbShare` |
| Events | `Get-WinEvent -FilterHashtable @{LogName='Security';Id=4720} \| Format-List` |

**Recognising codes:** Base64 is letters and numbers that often end in `=`. Hex is only 0-9 and a-f. Binary is only 0 and 1. Scrambled readable-looking words are often ROT13. CyberChef (`gchq.github.io/CyberChef`) has a "Magic" button that guesses the code. Decode one layer at a time.

**Event numbers:** 4624 logon, 4625 failed logon, 4720 user created, 4726 user deleted, 4728 or 4732 added to a group, 4698 scheduled task created, 7045 service installed, 1102 log cleared.

**Other places to look:** browser history and downloads, Recycle Bin, `C:\inetpub\logs\LogFiles` (website logs), and a picture's **Properties > Details**.

### 2.4 Harder questions

**BIOS release date.** The second command shows it with a time, which is what some questions want:

```powershell
Get-CimInstance Win32_BIOS | Format-List SMBIOSBIOSVersion,ReleaseDate
```

```powershell
Get-ComputerInfo BiosReleaseDate
```

**CLSID of a management console (snap-in).** Change `Group Policy` to the name in the question:

```powershell
Get-ChildItem HKLM:\SOFTWARE\Microsoft\MMC\SnapIns | ForEach-Object { '{0}  {1}' -f $_.PSChildName, $_.GetValue('NameString') } | Select-String 'Group Policy'
```

You can also open the `.msc` file in Notepad and search for `CLSID`.

**Rebuild a version 1 UUID (GUID).** It is made of a time, a version number `1`, a "clock sequence" (4 characters) and the network card's MAC address. Put the big Windows time number from the question on the first line:

```powershell
$t = 133347265330000000 + 5748192000000000
$h = '{0:X15}' -f $t
$h.Substring(7,8) + '-' + $h.Substring(3,4) + '-1' + $h.Substring(0,3)
```

That prints the first three groups. The fourth group is the part the question gives you. The last group is the MAC address without dashes:

```powershell
Get-NetAdapter | Format-Table Name,MacAddress
```

**Hidden picture in a sound file** (the question says to "look" at it). Do not play it. This draws the left channel against the right channel. Change the first line to the file's path:

```powershell
$wav = "$env:USERPROFILE\Desktop\final.wav"
Add-Type -AssemblyName System.Drawing
$b = [IO.File]::ReadAllBytes($wav)
$start = [Text.Encoding]::ASCII.GetString($b,0,200).IndexOf('data') + 8
$end = [Math]::Min($b.Length - 3, $start + 800000)
$bmp = New-Object Drawing.Bitmap 1000,1000
[Drawing.Graphics]::FromImage($bmp).Clear([Drawing.Color]::White)
for ($i = $start; $i -lt $end; $i += 4) {
  $x = ([BitConverter]::ToInt16($b,$i) + 32768) * 999 / 65535
  $y = (32767 - [BitConverter]::ToInt16($b,$i+2)) * 999 / 65535
  $bmp.SetPixel($x, $y, [Drawing.Color]::Black)
}
$bmp.Save("$env:USERPROFILE\Desktop\picture.png")
Invoke-Item "$env:USERPROFILE\Desktop\picture.png"
```

It takes under a minute. If the writing is sideways or backwards, open the picture in Paint and use **Rotate** and **Flip**. If you only see a blob, open the file in Audacity and switch the track to **Spectrogram** view.

## 3. Run the script

### 3.1 Before you start
- [ ] Forensics questions are finished and saved.
- [ ] `C:\cp\CPConfig.psd1` is filled in (1.5).
- [ ] You read section 16 (two minutes). It lists what can cost you points.

### 3.2 Audit (looks only)
```powershell
cd C:\cp
```

```powershell
powershell -ExecutionPolicy Bypass -File .\CPHarden.ps1 -Mode Audit -OutDir C:\cp\audit
```

```powershell
notepad C:\cp\audit\report.md
```

`FAIL` = Apply would change it. `FLAG` = you must decide. `REVIEW` = information only.

### 3.3 Apply, one section at a time
1. Run:

```powershell
powershell -ExecutionPolicy Bypass -File .\CPHarden.ps1 -Mode Apply -Step -NoPrompt -OutDir C:\cp\apply
```

2. Read the KEEPING, Admins and Users lines it prints. If anything is wrong, type `no`, fix the config, start again.
3. If they are right, type `YES` and press Enter.
4. Before each section it shows `NEXT SECTION:`. Press **Enter** to run it, type **s** then Enter to skip it, or **q** to stop.
5. After a section that changed something, check the Scoring Report (give it 1 to 2 minutes). Press **Enter** to keep the changes, or type **u** then Enter to undo that section.
6. If points drop, the section you just ran caused it. To see what it changed: `notepad C:\cp\apply\step-log.txt`
7. When it finishes, wait 2 minutes, then check that the README's services still work and there are no penalties.
8. **You are not done.** `-NoPrompt` never removes users, group members, software or files. Do 3.5 next; it is usually worth many points.
9. If the report said **Firewall service ... restart the PC**, set your own password (`net user YOURNAME *`), restart, and run the Apply command again with a new `-OutDir`.

### 3.4 Undo a section later
```powershell
powershell -ExecutionPolicy Bypass -File .\CPHarden.ps1 -Revert -OutDir C:\cp\apply
```

Type the number of the section, or `all` (newest first), or `q`. Use the same `-OutDir` as the run you are undoing (`C:\cp\cleanup` for the cleanup run). Restart afterwards if the section touched features, TLS or SMB.

- **It puts back:** registry, password, lockout, audit and user-rights policy, services, users and group membership, shares, scheduled tasks, startup entries, quarantined files, firewall, SMB, Defender settings, event log sizes, removed Windows features, DNS settings, hosts file and IIS configuration.
- **It cannot put back:** deleted users, changed passwords, uninstalled software and Store apps, killed processes, installed updates, AD Recycle Bin. Use the snapshot for those.
- The hosts file and IIS settings go back as whole files, so undoing an early section also drops later edits to them. When in doubt, undo the newest section first.
- **Undo has not been tested on a real machine.** Keep the snapshot.

### 3.5 Cleanup questions (delete users, remove software, move files)
1. Fill in the users and admins in `CPConfig.psd1` first (1.5). Do forensics first.
2. Run:

```powershell
powershell -ExecutionPolicy Bypass -File .\CPHarden.ps1 -Cleanup -OutDir C:\cp\cleanup
```

3. Type `YES`. It only checks users, hunts for files and asks the cleanup questions.
4. If more than 3 users are not in the README, it lists them. Compare the list with the README, then type `DELETE ALL` or `DISABLE ALL` (capital letters), or press Enter to be asked about each one. **Deleting cannot be undone.**
5. Every other question is y or n. **Just pressing Enter means No.** Check the README before every `y`.
6. **Never answer y to anything with CyberPatriot, CCS, Aeacus or VMware in its name.** That is the scoring program and the VM tools.

**Things that can catch you out**
- **Automatic sign-in:** the script turns it off and warns you. **Before you restart**, set your own password with `net user YOURNAME *` and write it down, or you may be stuck at the sign-in screen (unless the README forbids changing it).
- **`net user` refuses a password:** use at least 12 characters with capital letters, small letters, numbers and symbols. Nothing shows while you type it.
- **It asks to disable the built-in Administrator:** answer `y`, unless you are signed in as that account or the README needs it. To undo: `Enable-LocalUser Administrator` (on a DC: `Enable-ADAccount Administrator`).
- **The script looks frozen:** check the PowerShell window for a `(y/N)` question, and check for an uninstall window hidden behind it.
- **"Restart" means restart Windows inside the VM** (Start > Power > Restart). Never restart or shut down the school PC.

To also give other accounts the `NewPassword` from the config (asks for each one), add `-ResetPasswords`. Leave it out if the README forbids changing passwords. Write the new password down.

**Never quarantine files belonging to a program the README requires** (for example anything in the `Microsoft VS Code` folder). If you did, this puts every quarantined file from one run back, along with that run's other cleanup changes:

```powershell
powershell -ExecutionPolicy Bypass -File .\CPHarden.ps1 -Revert -OutDir C:\cp\cleanup
```

The script now leaves properly signed Microsoft, Mozilla, Google, Oracle and VMware program files off the list, and does not ask about their normal startup entries and tasks.

- [ ] Restart once near the end (never before forensics), then check the score again.

Add `-SkipFileScan` to any of these commands if the file search is too slow.

**Honest status:** Audit has run on Windows 11 and on a Server 2022 member server. Apply and Cleanup have run on a Windows 10 practice image (38 of 100 points, no penalties, before doing the manual steps). **The Domain Controller part has never run**, IIS and FTP have only run in Audit, and Apply has not finished a full run on a server. Take a snapshot first. If the machine freezes or the score drops, go back to it and use the manual steps below.

## 4. If the script will not run

| What you see | What to do |
|---|---|
| "running scripts is disabled" | Use the whole command starting with `powershell -ExecutionPolicy Bypass -File`, or first run `Set-ExecutionPolicy -Scope Process Bypass` |
| "Run this from an ELEVATED PowerShell" | Open PowerShell with **Run as administrator** (section 0) |
| "The argument '.\CPHarden.ps1' ... does not exist" | You are in the wrong folder. Run `cd C:\cp` first |
| Red errors but it keeps going | Normal for things the machine does not have. Read the end of the report |
| A line says "... crashed" | Only that section failed. Do it by hand below |
| It sits on the file scan for a long time | Press **Ctrl+C**, run again with `-SkipFileScan` |
| Antivirus blocks it | Do not turn protection off. Do the steps by hand |
| You cannot get the files into the VM | Do everything by hand, sections 5 to 11 |

Do sections 5 to 11 even if the script ran. It does not do everything.

## 5. Users and groups

**Why it matters:** extra accounts and extra administrators are how an attacker gets back in. These are usually easy points.

**Member server:** press Windows+R, type `lusrmgr.msc`. Click **Users** or **Groups** on the left.

**Domain Controller:** press Windows+R, type `dsa.msc`. Click **View > Advanced Features**. Open your domain, then look in **Users** and in every other folder (OU).

### 5.1 List every user
- [ ] Done
- [ ] Compare this list with your README, one name at a time.

Member server:

```powershell
Get-LocalUser | Format-Table Name,Enabled,PasswordRequired,PasswordExpires,Description
```

Domain Controller:

```powershell
Get-ADUser -Filter * -Properties Description | Format-Table SamAccountName,Enabled,Description
```

Read the Description column: passwords are sometimes written there. To clear one: double-click the user, delete the Description text, click OK.

If `Get-LocalUser` fails, use `net user` and `net localgroup Administrators`. On a DC, `Get-ADUser -Filter * -Properties LastLogonDate` also shows when each user last logged on. In `dsa.msc` you can right-click a user > **Disable Account** instead of deleting.

### 5.2 Remove users who are not in the README
- [ ] Done
Do forensics first. A deleted user cannot be brought back without a snapshot.

**Click:** right-click the user > **Delete** > **Yes**.

**Type** (member server, then DC):

```powershell
Remove-LocalUser -Name mallory
```

```powershell
Remove-ADUser -Identity mallory
```

Press **Y** when asked. **Never delete** yourself, `Administrator`, `Guest`, `DefaultAccount`, `WDAGUtilityAccount`, `krbtgt`, or any name ending in `$`.

**Dozens of extra users?** Do not click them one by one. Put the README names (users **and** admins) in the first line, then look at the list:

```powershell
$keep = 'alice','bob','carol'
```

```powershell
$extra = Get-LocalUser | Where-Object { $_.SID.Value -notmatch '-(500|501|503|504)$' -and $keep -notcontains $_.Name -and $_.Name -ne $env:USERNAME }; $extra | Format-Table Name,Enabled
```

Only if every name in that table really is not in the README:

```powershell
$extra | Remove-LocalUser
```

Look closely for odd or look-alike names (for example `#!`, `aa` next to `a`, or `Adm1nistrator`).

### 5.3 Create users the README asks for
- [ ] Done
**Click (member server):** `lusrmgr.msc` > right-click **Users** > **New User** > type the name and a strong password twice > untick **User must change password at next logon** unless the README wants it > **Create**.

**Click (DC):** right-click the folder > **New > User** > fill in the name > **Next** > password > **Finish**.

**Type** (it asks for the password; typing shows stars):

```powershell
New-LocalUser -Name erin -Password (Read-Host -AsSecureString)
```

```powershell
Add-LocalGroupMember -Group Users -Member erin
```

DC:

```powershell
New-ADUser -Name erin -SamAccountName erin -AccountPassword (Read-Host -AsSecureString) -Enabled $true
```

### 5.4 Create groups the README asks for
- [ ] Done
**Click (member server):** `lusrmgr.msc` > right-click **Groups** > **New Group** > name it > **Add** > type a user name > **OK** > **Create**.

**Click (DC):** right-click the folder > **New > Group** > name it > OK. Then double-click the group > **Members** > **Add**.

```powershell
New-LocalGroup sales
```

```powershell
Add-LocalGroupMember -Group sales -Member alice
```

DC:

```powershell
New-ADGroup sales -GroupScope Global
```

```powershell
Add-ADGroupMember sales -Members alice
```

### 5.5 Administrators: only the README's admins
- [ ] Done
**Click:** `lusrmgr.msc` > **Groups** > double-click **Administrators** > select a wrong name > **Remove**. To add one: **Add** > type the name > **OK**.

```powershell
Get-LocalGroupMember Administrators
```

```powershell
Remove-LocalGroupMember -Group Administrators -Member bob
```

```powershell
Add-LocalGroupMember -Group Administrators -Member alice
```

**Never remove yourself.**

**DC:** open each of these groups, click the **Members** tab, and remove anyone who should not be there: Domain Admins, Enterprise Admins, Schema Admins, Administrators, Account Operators, Backup Operators, Server Operators, Print Operators, DnsAdmins, Group Policy Creator Owners.

```powershell
foreach ($g in 'Domain Admins','Enterprise Admins','Schema Admins','Administrators','Account Operators','Backup Operators','Server Operators','Print Operators','DnsAdmins','Group Policy Creator Owners') { "--- $g"; (Get-ADGroupMember $g -ErrorAction SilentlyContinue).SamAccountName }
```

```powershell
Remove-ADGroupMember 'Domain Admins' -Members bob
```

A group can be inside another group. To see everyone inside: `Get-ADGroupMember 'Domain Admins' -Recursive`. Leave the built-in Administrator and the groups Windows put there.

On a DC, also look for a user with a logon script (**Profile** tab) or an odd **Member Of** list.

To add a README admin to a domain group:

```powershell
Add-ADGroupMember 'Domain Admins' -Members alice
```

| Domain group | What its members can do |
|---|---|
| Domain Admins | Control every computer in the domain |
| Enterprise Admins | Control the whole forest |
| Schema Admins | Change the structure of Active Directory |
| Administrators | Control the Domain Controllers |
| Account Operators | Create and change most users |
| Backup Operators | Read every file, log on to DCs |
| Server Operators | Log on to DCs, change services |
| Print Operators | Load drivers on DCs |
| DnsAdmins | Can make the DNS server run any program |
| Group Policy Creator Owners | Create Group Policies |

### 5.6 Other powerful groups (every local group)
- [ ] Done
Open each in `lusrmgr.msc` and remove people the README does not list for it: **Backup Operators, Power Users, Remote Desktop Users, Remote Management Users, Hyper-V Administrators, Event Log Readers, Network Configuration Operators**, and also **Access Control Assistance Operators, Distributed COM Users, Cryptographic Operators, Performance Log Users, Performance Monitor Users, Print Operators, Replicator**. A group containing **Everyone** is almost always wrong.

This lists every group that has members, so none is missed:

```powershell
Get-LocalGroup | ForEach-Object { $m = (Get-LocalGroupMember $_.Name -ErrorAction SilentlyContinue).Name; if ($m) { "$($_.Name): $($m -join ', ')" } }
```

Normal entries: `Users`, `Guests`, `IIS_IUSRS` and `System Managed Accounts Group`. To remove someone:

```powershell
Remove-LocalGroupMember -Group 'Backup Operators' -Member mallory
```

### 5.7 Turn off Guest and other built-in accounts
- [ ] Done
**Click:** `lusrmgr.msc` > **Users** > double-click **Guest** > tick **Account is disabled** > **OK**. Do the same for **DefaultAccount** and **WDAGUtilityAccount**.

```powershell
Disable-LocalUser Guest
```

```powershell
Disable-LocalUser DefaultAccount
```

DC: `Disable-ADAccount Guest`.

Disable the built-in **Administrator** only if you are not logged in as it and the README allows it: `Disable-LocalUser Administrator`.

### 5.8 Password boxes on every user
- [ ] Done
**Click:** double-click each user. On a member server untick **Password never expires** and **User cannot change password**. On a DC open the **Account** tab and untick: User cannot change password, Password never expires, Store password using reversible encryption, Do not require Kerberos preauthentication.

```powershell
Set-LocalUser -Name bob -PasswordNeverExpires $false
```

```powershell
Set-LocalUser -Name bob -UserMayChangePassword $true
```

```powershell
net user bob /passwordreq:yes
```

DC:

```powershell
Set-ADUser bob -PasswordNeverExpires $false -PasswordNotRequired $false -CannotChangePassword $false
```

```powershell
Set-ADAccountControl bob -DoesNotRequirePreAuth $false -AllowReversiblePasswordEncryption $false
```

DC, list every user with a risky box ticked:

```powershell
Get-ADUser -Filter 'Enabled -eq $true' -Properties PasswordNeverExpires,PasswordNotRequired,DoesNotRequirePreAuth | Where-Object { $_.PasswordNeverExpires -or $_.PasswordNotRequired -or $_.DoesNotRequirePreAuth } | Format-Table SamAccountName,PasswordNeverExpires,PasswordNotRequired,DoesNotRequirePreAuth
```

### 5.9 Change weak passwords
- [ ] Done
Unless the README forbids it, give other users a password of 12+ characters with upper case, lower case, a number and a symbol. Do not change your own unless the README says so.

**Click:** right-click the user > **Set Password** (member) or **Reset Password** (DC).

```powershell
Set-LocalUser -Name bob -Password (Read-Host -AsSecureString)
```

DC:

```powershell
Set-ADAccountPassword bob -Reset -NewPassword (Read-Host -AsSecureString)
```

## 6. Policies

### 6.0 Where to make these changes
- [ ] Done
**Member server:** press Windows+R, type `secpol.msc`.

**Domain Controller:** local settings are overridden by Group Policy, so edit the GPOs:

1. First back them up:

```powershell
New-Item C:\gpo-backup -ItemType Directory -Force
```

```powershell
Backup-GPO -All -Path C:\gpo-backup
```

2. Press Windows+R, type `gpmc.msc`.
3. Open **Forest > Domains > your domain > Group Policy Objects**.
4. Right-click **Default Domain Policy** (passwords and lockout) or **Default Domain Controllers Policy** (audit, rights, options) > **Edit**.
5. Go to **Computer Configuration > Policies > Windows Settings > Security Settings**.
6. When finished, close the editor and run:

```powershell
gpupdate /force
```

### 6.1 Password policy
- [ ] Done
**Click:** Account Policies > **Password Policy**. Double-click each line, set it, click **OK**. Use the README's numbers if it gives different ones.

| Setting | Set to |
|---|---|
| Enforce password history | 24 |
| Maximum password age | 90 days |
| Minimum password age | 1 day |
| Minimum password length | 12 characters |
| Password must meet complexity requirements | Enabled |
| Store passwords using reversible encryption | Disabled |

**Type** (member server; complexity and reversible encryption must be clicked):

```powershell
net accounts /uniquepw:24 /maxpwage:90 /minpwage:1 /minpwlen:12
```

### 6.2 Account lockout
- [ ] Done
**Click:** Account Policies > **Account Lockout Policy**. Set the threshold first.

| Setting | Set to |
|---|---|
| Account lockout threshold | 5 invalid attempts |
| Account lockout duration | 30 minutes |
| Reset account lockout counter after | 30 minutes |
| Allow Administrator account lockout (if listed) | Enabled |

```powershell
net accounts /lockoutthreshold:5 /lockoutduration:30 /lockoutwindow:30
```

**Check:** `net accounts` shows the numbers. On a DC use `net accounts /domain` or `Get-ADDefaultDomainPasswordPolicy`. Never set the duration to 0, and do not set the threshold below 3.

DC only, look for a planted weaker policy that overrides the normal one:

```powershell
Get-ADFineGrainedPasswordPolicy -Filter *
```

### 6.3 Audit policy (record what happens)
- [ ] Done
**Click:** Local Policies > **Audit Policy**. For every line: double-click, tick **Success** and **Failure**, OK.

Also: Local Policies > **Security Options** > **Audit: Force audit policy subcategory settings (Windows Vista or later)...** > Enabled.

**Type** (does all of them at once):

```powershell
auditpol /set /category:* /success:enable /failure:enable
```

**Check:** `auditpol /get /category:*`

DC: in the GPO you can also use **Advanced Audit Policy Configuration** and set account logon, account management, logon/logoff, policy change, privilege use, DS access and system to Success and Failure.

### 6.4 User rights
- [ ] Done
**Click:** Local Policies > **User Rights Assignment**. Double-click a right. To remove a name: select it > **Remove**. To add: **Add User or Group** > type the name > **Check Names** > OK.

| Right | Member server | Domain Controller |
|---|---|---|
| Access this computer from the network | Administrators, Users | Administrators, Authenticated Users, ENTERPRISE DOMAIN CONTROLLERS |
| Allow log on locally | Administrators, Users | Administrators |
| Allow log on through Remote Desktop Services | Administrators, Remote Desktop Users (nobody if RDP is not needed) | Administrators |
| Create permanent shared objects | nobody | nobody |
| Impersonate a client after authentication | Administrators, LOCAL SERVICE, NETWORK SERVICE, SERVICE | same (keep any IIS_IUSRS or NT SERVICE names) |
| Act as part of the operating system | nobody | nobody |
| Access Credential Manager as a trusted caller | nobody | nobody |
| Create a token object | nobody | nobody |
| Lock pages in memory | nobody | nobody |
| Debug programs | Administrators | Administrators |
| Take ownership of files or other objects | Administrators | Administrators |
| Modify firmware environment values | Administrators | Administrators |
| Back up files and directories | Administrators, Backup Operators | leave as is |
| Restore files and directories | Administrators, Backup Operators | leave as is |
| Load and unload device drivers | Administrators | leave as is |
| Manage auditing and security log | Administrators | leave as is |
| Force shutdown from a remote system | Administrators | leave as is |
| Deny access to this computer from the network | must include Guests | must include Guests |
| Deny log on locally | must include Guests | must include Guests |
| Deny log on through Remote Desktop Services | must include Guests | must include Guests |

- Remove **Everyone, Guests, ANONYMOUS LOGON** from every "allow" right.
- Keep LOCAL SERVICE, NETWORK SERVICE, SERVICE and names starting `NT SERVICE\`. Windows needs them.
- A planted "Deny log on locally: Users" locks everyone out. Remove it.

### 6.5 Security options
- [ ] Done
**Click:** Local Policies > **Security Options**. The list is alphabetical. Double-click a line, set it, OK.

| Setting | Set to |
|---|---|
| Accounts: Guest account status | Disabled |
| Accounts: Limit local account use of blank passwords to console logon only | Enabled |
| Devices: Prevent users from installing printer drivers | Enabled |
| Interactive logon: Do not require CTRL+ALT+DEL | Disabled |
| Interactive logon: Don't display last signed-in | Enabled |
| Interactive logon: Machine inactivity limit | 900 seconds |
| Interactive logon: Message title for users attempting to log on | the README's title, or `Warning` |
| Interactive logon: Message text for users attempting to log on | the README's text, or `Authorized users only` |
| Interactive logon: Number of previous logons to cache | 4 |
| Microsoft network client: Digitally sign communications (always) | Enabled |
| Microsoft network client: Digitally sign communications (if server agrees) | Enabled |
| Microsoft network client: Send unencrypted password to third-party SMB servers | Disabled |
| Microsoft network server: Digitally sign communications (always) | Enabled |
| Microsoft network server: Digitally sign communications (if client agrees) | Enabled |
| Network access: Allow anonymous SID/Name translation | Disabled |
| Network access: Do not allow anonymous enumeration of SAM accounts | Enabled |
| Network access: Do not allow anonymous enumeration of SAM accounts and shares | Enabled |
| Network access: Do not allow storage of passwords and credentials for network authentication | Enabled |
| Network access: Let Everyone permissions apply to anonymous users | Disabled |
| Network access: Restrict anonymous access to Named Pipes and Shares | Enabled |
| Network access: Restrict clients allowed to make remote calls to SAM | Administrators only |
| Network security: Do not store LAN Manager hash value on next password change | Enabled |
| Network security: LAN Manager authentication level | Send NTLMv2 response only. Refuse LM & NTLM |
| Network security: Minimum session security for NTLM SSP based clients | tick both boxes |
| Network security: Minimum session security for NTLM SSP based servers | tick both boxes |
| Shutdown: Allow system to be shut down without having to log on | Disabled |
| System objects: Strengthen default permissions of internal system objects | Enabled |
| User Account Control: Admin Approval Mode for the Built-in Administrator account | Enabled |
| User Account Control: Behavior of the elevation prompt for administrators | Prompt for consent on the secure desktop |
| User Account Control: Behavior of the elevation prompt for standard users | Prompt for credentials on the secure desktop |
| User Account Control: Detect application installations and prompt for elevation | Enabled |
| User Account Control: Only elevate UIAccess applications installed in secure locations | Enabled |
| User Account Control: Run all administrators in Admin Approval Mode | Enabled |
| User Account Control: Switch to the secure desktop when prompting for elevation | Enabled |
| User Account Control: Virtualize file and registry write failures to per-user locations | Enabled |

**DC only**, in the Default Domain Controllers Policy:

| Setting | Set to |
|---|---|
| Domain controller: LDAP server signing requirements | Require signing |
| Domain controller: LDAP server channel binding token requirements | Always |
| Domain controller: Allow server operators to schedule tasks | Disabled |
| Domain controller: Refuse machine account password changes | Disabled |
| Domain member: Digitally encrypt or sign secure channel data (always) | Enabled |
| Network security: LDAP client signing requirements | Negotiate signing |
| Domain controller: Allow vulnerable Netlogon secure channel connections | Not Defined |

**Zerologon (DC only).** A planted setting can let attackers take over the DC. Run, then check it shows `1`:

```powershell
New-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters' -Name FullSecureChannelProtection -Value 1 -PropertyType DWord -Force
```

```powershell
Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters' | Format-List FullSecureChannelProtection,RequireSignOrSeal,RequireStrongKey
```

### 6.6 DC: look for planted Group Policies
- [ ] Done
1. Run:

```powershell
Get-GPO -All | Sort-Object ModificationTime -Descending | Format-Table DisplayName,ModificationTime
```

2. In `gpmc.msc`, click each policy, then its **Settings** tab.
3. Look for: firewall off, Defender off, extra administrators, startup or logon scripts, weak passwords.
4. Check the **Scope** tab to see where a policy applies. Fix a bad one with **Edit**, or right-click its link and untick **Link Enabled**.

One report of every policy:

```powershell
Get-GPOReport -All -ReportType Html -Path C:\gpo-report.html
```

## 7. Defender, firewall, updates

### 7.1 Make sure Defender is installed
- [ ] Done
```powershell
Get-WindowsFeature Windows-Defender
```

If it is not marked `[X]`:

```powershell
Install-WindowsFeature Windows-Defender
```

Restart later.

### 7.2 Turn every protection on
- [ ] Done
1. Click Start, type `Windows Security`, open it.
2. Click **Virus & threat protection**.
3. Under "Virus & threat protection settings" click **Manage settings**.
4. Turn **On**: Real-time protection, Cloud-delivered protection, Automatic sample submission, **Tamper Protection**. The script cannot do Tamper Protection.

**Check:** `Get-MpComputerStatus | Format-List RealTimeProtectionEnabled,IsTamperProtected` shows `True`.

Block unwanted programs too:

```powershell
Set-MpPreference -DisableRealtimeMonitoring $false -PUAProtection Enabled
```

Server 2016 and 2019 do not show Tamper Protection. Skip it there.

### 7.3 Remove planted exclusions
- [ ] Done
An attacker tells Defender to ignore their folder.

**Click:** Manage settings > scroll to **Exclusions** > **Add or remove exclusions** > click each one > **Remove** (keep any the README requires).

```powershell
Get-MpPreference | Format-List ExclusionPath,ExclusionExtension,ExclusionProcess
```

```powershell
Remove-MpPreference -ExclusionPath "C:\Users\Public\tools"
```

### 7.4 No policy that turns Defender off
- [ ] Done
`gpedit.msc` > **Computer Configuration > Administrative Templates > Windows Components > Microsoft Defender Antivirus**. **Turn off Microsoft Defender Antivirus** must be **Not Configured**. Open **Real-time Protection** below it and check **Turn off real-time protection** is Not Configured.

### 7.5 Update and scan
- [ ] Done
```powershell
Update-MpSignature
```

```powershell
Start-MpScan -ScanType QuickScan
```

```powershell
Get-MpThreatDetection
```

No output from the last command means nothing was found.

### 7.6 Firewall
- [ ] Done
**Click:** Windows Security > **Firewall & network protection**. Domain, Private and Public must all say **On**.

```powershell
Set-NetFirewallProfile -All -Enabled True -DefaultInboundAction Block -DefaultOutboundAction Allow
```

**Check:** `Get-NetFirewallProfile | Format-Table Name,Enabled,DefaultInboundAction,DefaultOutboundAction`

**Error "no more endpoints available from the endpoint mapper"?** The firewall service itself is switched off. Run this, then try again. If it will not start, restart the PC.

```powershell
Set-ItemProperty HKLM:\SYSTEM\CurrentControlSet\Services\BFE,HKLM:\SYSTEM\CurrentControlSet\Services\MpsSvc -Name Start -Value 2; Start-Service MpsSvc
```

### 7.7 Bad firewall rules
- [ ] Done
1. Press Windows+R, type `wf.msc`.
2. Click **Inbound Rules**. Click the **Enabled** column to sort.
3. Look for enabled allow rules pointing at programs in `C:\Users` or Temp, ports 4444, 1337 or 31337, or odd names.
4. Right-click a bad one > **Disable Rule**.

On a DC leave the rules for Active Directory, DNS, Kerberos, Netlogon and DFS alone.

List the enabled inbound allow rules and their programs, then disable a bad one:

```powershell
Get-NetFirewallRule -Direction Inbound -Action Allow -Enabled True | ForEach-Object { "{0} -> {1}" -f $_.DisplayName, ($_ | Get-NetFirewallApplicationFilter).Program }
```

```powershell
Disable-NetFirewallRule -DisplayName "Evil Rule"
```

### 7.8 Windows Update
- [ ] Done
**Start this early.**

1. Start > **Settings** > **Update & Security** > **Windows Update**.
2. Click **Check for updates** and install everything. Click **Resume updates** if it is paused.
3. On a server without a desktop: run `sconfig`, choose option 6.

Automatic updates: `gpedit.msc` > Computer Configuration > Administrative Templates > Windows Components > **Windows Update** > **Configure Automatic Updates** > Enabled, option **4**.

```powershell
Set-Service wuauserv -StartupType Manual
```

Do not restart for updates until forensics is done.

On a server you can also open updates from Server Manager > **Local Server** > **Windows Update**. On Windows 11, **Configure Automatic Updates** may be inside a folder called **Manage end user experience**.

Check that updates are not switched off. `NoAutoUpdate : 1` means they are:

```powershell
Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU' -ErrorAction SilentlyContinue
```

If it is, turn them back on:

```powershell
Set-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU' -Name NoAutoUpdate -Value 0
```

### 7.9 Internet Explorer Enhanced Security
- [ ] Done
Server Manager > **Local Server** > **IE Enhanced Security Configuration** > set **On** for Administrators and Users.

### 7.10 SmartScreen
- [ ] Done
Windows Security > **App & browser control** > **Reputation-based protection settings** > turn everything on.

## 8. Services and features

### 8.1 Turn off risky services
- [ ] Done
**Click:** press Windows+R, type `services.msc`. Double-click a service > **Startup type: Disabled** > **Stop** > **OK**.

**Type** (two lines per service, using the name from the middle column):

```powershell
Stop-Service RemoteRegistry -Force
```

```powershell
Set-Service RemoteRegistry -StartupType Disabled
```

| Shown as | Name to type | Disable unless |
|---|---|---|
| Remote Registry | `RemoteRegistry` | README needs it |
| Telnet | `TlntSvr` | never needed |
| Fax | `Fax` | README needs it |
| SNMP Service, SNMP Trap | `SNMP`, `SNMPTRAP` | README needs SNMP |
| SSDP Discovery | `SSDPSRV` | README needs it |
| UPnP Device Host | `upnphost` | README needs it |
| Microsoft FTP Service | `FTPSVC` | FTP is required |
| World Wide Web Publishing Service | `W3SVC` | a website is required |
| Remote Desktop Services | `TermService` | RDP is required |
| Routing and Remote Access | `RemoteAccess` | README needs it |
| Internet Connection Sharing | `SharedAccess` | README needs it |
| Print Spooler | `Spooler` | it is a print server |
| WebClient | `WebClient` | README needs WebDAV |
| Simple TCP/IP Services | `simptcp` | never needed |
| Xbox services | `XblAuthManager`, `XblGameSave`, `XboxNetApiSvc` | never needed |
| Windows Media Player Network Sharing | `WMPNetworkSvc` | never needed |
| OpenSSH SSH Server | `sshd` | SSH is required |
| Windows Remote Management | `WinRM` | Windows 10/11: disable unless remote PowerShell is needed. Server: keep it |
| TeamViewer, AnyDesk, VNC | varies | remove them (10.1) |

### 8.2 Keep these running
- [ ] Done
```powershell
Get-Service WinDefend,mpssvc,EventLog,wuauserv
```

None may be Disabled. On Windows 10 and 11 also check `wscsvc` (Security Center). Keep **WinRM** on servers unless the README says otherwise.

**Never disable on a DC:** NTDS, DNS, Kdc, Netlogon, DFSR, W32Time, ADWS, IsmServ.

```powershell
Get-Service NTDS,DNS,Kdc,Netlogon,DFSR,W32Time,ADWS
```

They should all be Running and Automatic. Do not disable services you do not recognise until you have looked them up.

### 8.3 Remove old features
- [ ] Done
**Click:** Server Manager > **Manage** (top right) > **Remove Roles and Features** > **Next** until you reach **Features** > untick > **Next** > **Remove**.

Untick: SMB 1.0/CIFS File Sharing Support, Telnet Client, TFTP Client, Windows PowerShell 2.0 Engine, SNMP Service, Simple TCP/IP Services.

```powershell
Uninstall-WindowsFeature Telnet-Client,TFTP-Client,FS-SMB1,PowerShell-V2
```

```powershell
Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force
```

Remove a whole role (Web Server, DNS and so on) only if the README clearly does not need it. **Never remove AD DS or anything the README mentions.**

Remove the SNMP server feature, if the README does not need it:

```powershell
Uninstall-WindowsFeature SNMP-Service
```

On Windows 10, also untick **Internet Explorer 11** in `optionalfeatures`.

### 8.4 Optional features (OpenSSH Server, SNMP)
- [ ] Done
**Click:** Settings > **Apps** > **Apps & features** > **Optional features** > click the item > **Uninstall**.

```powershell
Get-WindowsCapability -Online | Where-Object State -eq Installed | Format-Table Name
```

```powershell
Get-WindowsCapability -Online -Name OpenSSH.Server* | Remove-WindowsCapability -Online
```

Windows 10 and 11 SNMP:

```powershell
Get-WindowsCapability -Online -Name SNMP.Client* | Remove-WindowsCapability -Online
```

### 8.5 Printer security (PrintNightmare)
- [ ] Done
`gpedit.msc` (DC: the Default Domain Controllers Policy) > Computer Configuration > Administrative Templates > **Printers**:

- **Limits print driver installation to Administrators**: Enabled.
- **Point and Print Restrictions**: Enabled, and set both drop-downs to **Show warning and elevation prompt**.

The same thing typed (works on Home too). On a DC also set it in the GPO:

```powershell
$pp = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint'
New-Item $pp -Force | Out-Null
New-ItemProperty $pp -Name RestrictDriverInstallationToAdministrators -Value 1 -PropertyType DWord -Force
New-ItemProperty $pp -Name NoWarningNoElevationOnInstall -Value 0 -PropertyType DWord -Force
New-ItemProperty $pp -Name UpdatePromptSettings -Value 0 -PropertyType DWord -Force
```

## 9. Server roles (make safe what the README needs; do not remove it)

See what is installed:

```powershell
Get-WindowsFeature | Where-Object Installed | Format-Table Name,DisplayName
```

### 9.1 Active Directory (DC)
- [ ] Done
1. **AD Recycle Bin:** Windows+R, `dsac.exe` > click your domain on the left > **Enable Recycle Bin** on the right > OK. It cannot be turned off again, which is fine.
2. **Delegation:** only DCs should appear here:

```powershell
Get-ADComputer -Filter 'TrustedForDelegation -eq $true' | Format-Table Name
```

```powershell
Get-ADUser -Filter 'TrustedForDelegation -eq $true' | Format-Table SamAccountName
```

3. **Logon scripts:** open `C:\Windows\SYSVOL\domain\scripts` in File Explorer, and every `Scripts` folder under `C:\Windows\SYSVOL\domain\Policies`. Investigate scripts you do not recognise.
4. **Who can add computers** (optional, sets it to nobody but admins):

```powershell
Set-ADDomain (Get-ADDomain) -Replace @{'ms-DS-MachineAccountQuota'=0}
```

5. **Health:** `dcdiag /q` should print nothing.

6. Check the current computer-account number with:

```powershell
(Get-ADObject (Get-ADDomain).DistinguishedName -Properties ms-DS-MachineAccountQuota).'ms-DS-MachineAccountQuota'
```

7. **Protected Users** (optional extra protection for admins, only if the README does not forbid it). It can stop older logon methods working, so do not add your own login:

```powershell
Add-ADGroupMember 'Protected Users' -Members alice
```

### 9.2 DNS
- [ ] Done
1. Windows+R, `dnsmgmt.msc`. Open your server > **Forward Lookup Zones**.
2. Right-click each zone > **Properties**.
3. **General** tab > **Dynamic updates: Secure only**.
4. **Zone Transfers** tab > untick **Allow zone transfers** (unless the README names a second DNS server, then "Only to the following servers").
5. Click through the records. Delete ones that send real websites (microsoft.com, a bank) to strange addresses.
6. Right-click the server > **Properties** > **Forwarders**: remove unknown addresses.

```powershell
Get-DnsServerZone | Format-Table ZoneName,ZoneType,DynamicUpdate,SecureSecondaries
```

```powershell
Set-DnsServerPrimaryZone -Name corp.local -DynamicUpdate Secure -SecureSecondaries NoTransfer
```

**Secure only** works only on zones stored in Active Directory. For other zones choose **None** unless the README needs dynamic updates. List the records:

```powershell
Get-DnsServerResourceRecord -ZoneName corp.local
```

### 9.3 IIS website
- [ ] Done
1. Windows+R, `inetmgr`.
2. Do these on the server name (top left) **and** on each site under **Sites**:
- **Directory Browsing**: double-click > **Disable** (right side).
- **HTTP Response Headers**: select **X-Powered-By** > **Remove**.
- **Authentication**: **Basic Authentication** Disabled (unless the site uses HTTPS and needs it).
- **Logging**: make sure it is enabled.
- **Authentication**: Anonymous only if the site is public.
- **Request Filtering**: nothing dangerous allowed. Untick **Allow unlisted file name extensions** (Edit Feature Settings) only if the site still works.
3. Click **Application Pools** > right-click each > **Advanced Settings** > **Identity** must be **ApplicationPoolIdentity**, not LocalSystem.
4. Look for web shells in `C:\inetpub\wwwroot` (files you do not recognise such as `cmd.aspx` or `shell.php`):

```powershell
Get-ChildItem C:\inetpub -Recurse -File -Include *.aspx,*.asp,*.php | Format-Table FullName,LastWriteTime
```

5. Right-click the site's folder > **Properties > Security**: Users and Everyone must not have Write, Modify or Full control.
6. Remove WebDAV if nothing needs it: `Uninstall-WindowsFeature Web-DAV-Publishing`.
7. Open the website in Edge to check it still works.

### 9.4 FTP
- [ ] Done
In `inetmgr`, click the FTP site, then:
- **FTP Authentication**: Anonymous Authentication **Disabled** (unless the README needs it).
- **FTP Authorization Rules**: delete rules that let All Users or Anonymous **Write**.
- **FTP SSL Settings**: **Require SSL connections** (only if a certificate is selected).
- **FTP User Isolation**: isolate users.
- **FTP Logging**: enabled.
Then look inside the FTP root folder (**Basic Settings** shows where) for files that should not be there.

List the FTP and web sites:

```powershell
Import-Module WebAdministration
Get-Website | Format-Table Name,State,PhysicalPath
```

### 9.5 File shares
- [ ] Done
1. Windows+R, `fsmgmt.msc` > **Shares**.
2. A share the README does not mention: right-click > **Stop Sharing**. **Keep** ADMIN$, C$, IPC$, NETLOGON, SYSVOL and print$.
3. A share you keep: right-click > **Properties** > **Share Permissions**: remove Everyone's Full Control and Change. On the **Security** tab only the right groups get Modify.

```powershell
Get-SmbShare | ForEach-Object { "--- $($_.Name) $($_.Path)"; Get-SmbShareAccess $_.Name | Format-Table AccountName,AccessRight }
```

```powershell
Remove-SmbShare -Name Secret -Force
```

```powershell
Revoke-SmbShareAccess -Name Data -AccountName Everyone -Force
```

```powershell
Grant-SmbShareAccess -Name Data -AccountName 'Authenticated Users' -AccessRight Read -Force
```

Check the SMB settings:

```powershell
Get-SmbServerConfiguration | Format-List EnableSMB1Protocol,EnableSMB2Protocol,RequireSecuritySignature,EncryptData
```

### 9.6 DHCP
- [ ] Done
1. Windows+R, `dhcpmgmt.msc`.
2. Right-click **IPv4** > **Properties** > tick **Enable DHCP audit logging**.
3. Open **Scope > Scope Options**: **003 Router** and **006 DNS Servers** must be addresses you expect.
4. Open **Reservations** and remove unknown ones.

The same checks typed:

```powershell
Get-DhcpServerv4Scope | Format-Table ScopeId,Name,State
Get-DhcpServerv4OptionValue
Get-DhcpServerv4Scope | Get-DhcpServerv4OptionValue
Get-DhcpServerv4Scope | Get-DhcpServerv4Reservation
```

```powershell
Set-DhcpServerAuditLog -Enable $true
```

### 9.7 Remote Desktop
- [ ] Done
**Not needed:** Server Manager > **Local Server** > click **Remote Desktop** > **Don't allow remote connections**.

**Needed:** same window > **Allow remote connections** and tick **Network Level Authentication**. Click **Select Users** and keep only the right people.

**Remote Assistance:** Windows+R, `SystemPropertiesRemote` > untick **Allow Remote Assistance connections**.

If a setting is greyed out or comes back, a policy controls it: `gpedit.msc` > Computer Configuration > Administrative Templates > Windows Components > Remote Desktop Services > Remote Desktop Session Host.

Check by typing. `fDenyTSConnections` 1 means Remote Desktop is off. `UserAuthentication` 1 means Network Level Authentication is on:

```powershell
Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' | Format-List fDenyTSConnections
Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' | Format-List UserAuthentication
```

Turn Remote Desktop off (only if the README does not need it):

```powershell
Set-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' -Name fDenyTSConnections -Value 1
```

Require Network Level Authentication (if it is needed):

```powershell
Set-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' -Name UserAuthentication -Value 1
```

**Lock down WinRM (servers).** `gpedit.msc` > Computer Configuration > Administrative Templates > Windows Components > Windows Remote Management (WinRM) > **WinRM Service**: set **Allow Basic authentication** and **Allow unencrypted traffic** to Disabled. Check with:

```powershell
winrm get winrm/config/service
```

### 9.8 Old encryption (SSL and TLS 1.0/1.1)
- [ ] Done
The script does this. By hand, paste this whole block, then restart near the end:

```powershell
foreach ($p in 'SSL 2.0','SSL 3.0','TLS 1.0','TLS 1.1') {
  $k = "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\$p\Server"
  New-Item $k -Force | Out-Null
  New-ItemProperty $k -Name Enabled -Value 0 -PropertyType DWord -Force | Out-Null
  New-ItemProperty $k -Name DisabledByDefault -Value 1 -PropertyType DWord -Force | Out-Null
}
```

Test the website or Remote Desktop afterwards. If one stops working, set `Enabled` back to 1 for TLS 1.0 and 1.1 and restart.

## 10. Software, files, backdoors

### 10.1 Uninstall bad programs
- [ ] Done
1. Windows+R, `appwiz.cpl`. Click **Installed On** to sort: new ones are suspect.
2. Read the **whole** list. Right-click a bad one > **Uninstall** and click through.

| Type | Names to look for |
|---|---|
| Hacking | Wireshark, Npcap, WinPcap, Nmap, Zenmap, Angry IP Scanner, Burp Suite, Brutus, Cain, John the Ripper, Hashcat, Ophcrack, password recovery tools, SharpHound, BloodHound, Metasploit, keyloggers, Cheat Engine |
| Games | Steam, Epic, Minecraft, Roblox, Solitaire, Candy Crush, Minesweeper, Space Cadet Pinball |
| File sharing | uTorrent, BitTorrent, qBittorrent, Vuze, FrostWire |
| Remote control | TeamViewer, AnyDesk, VNC, RustDesk |
| Unexpected servers | Jellyfin, Plex, HFS, XAMPP |

Store apps and games:

```powershell
Get-AppxPackage -AllUsers | Where-Object Name -match 'Solitaire|Minesweeper|Pinball|Xbox|Candy|Roblox|Spotify|TikTok|Netflix' | Format-Table Name
```

```powershell
Get-AppxPackage -AllUsers *Solitaire* | Remove-AppxPackage -AllUsers
```

Some games and tools are only a folder or a zip file and never show in this list. Search for them in 10.3.

Keep anything the README requires.

See the whole installed list in PowerShell:

```powershell
Get-ItemProperty HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*,HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\* | Where-Object DisplayName | Sort-Object DisplayName | Format-Table DisplayName,DisplayVersion,InstallDate
```

### 10.2 Update required programs
- [ ] Done
- **Firefox:** menu (three lines) > Help > About Firefox.
- **Chrome:** three dots > Help > About Google Chrome.
- **Notepad++:** the **?** menu > Update Notepad++.
- **LibreOffice:** Help > Check for Updates.
- **WinSCP:** Help > Check for Updates.
- **OpenRocket or any other program:** get the newest installer from its maker's website.
- **Others:** download the newest version from the maker's own website and run it. Do **not** uninstall a required program.

**Worth points:** updating the README's browser and editor often scores (updating Firefox was 3 points on a practice image). In Firefox: menu > **Help > About Firefox**, wait, then restart it. In VS Code: **Help > Check for Updates**.

If the README names a **default** browser or editor: Settings > **Apps > Default apps**, and choose it for web links and for text and code files.

### 10.3 Prohibited files
- [ ] Done
1. Open File Explorer > **View** tab > tick **Hidden items** and **File name extensions**.
2. Find music, video and torrent files:

```powershell
Get-ChildItem C:\Users -Recurse -Force -File -Include *.mp3,*.mp4,*.wav,*.flac,*.avi,*.mkv,*.mov,*.torrent -EA 0 | Select-Object FullName
```

3. Delete one (if no forensics question needs it):

```powershell
Remove-Item "C:\Users\bob\Music\song.mp3"
```

4. Find password lists, card or ID number files and packet captures:

```powershell
Get-ChildItem C:\Users -Recurse -Force -File -Include *password*,*.pcap,*.pcapng,*credit*,*ssn* -EA 0 | Select-Object FullName
```

5. Look for hacking tools that are just a file (nc.exe, mimikatz) in Downloads, Desktop, `C:\Users\Public`, `C:\Temp` and `C:\`.
6. Look for odd folders on `C:\` and other drives, including `C:\ProgramData`.
7. Hacking tools and games often sit in a zip file or a loose program. Find them and read the names:

```powershell
Get-ChildItem C:\Users,C:\Temp,C:\ProgramData,C:\inetpub -Recurse -Force -File -Include *.zip,*.7z,*.rar,*.tar,*.gz,*.exe,*.msi,*.jar -EA 0 | Where-Object FullName -notmatch 'Microsoft|Windows Defender|Package Cache' | Select-Object FullName
```

8. Text files with passwords written inside them:

```powershell
Get-ChildItem C:\Users,C:\inetpub,C:\ProgramData -Recurse -File -Force -Include *.txt,*.csv,*.ini,*.config -EA 0 | Select-String -Pattern 'password|passwd|pwd' -List | Select-Object Path
```
9. After forensics: right-click **Recycle Bin** > **Empty Recycle Bin**.

### 10.4 Backdoors: things that start by themselves
- [ ] Done
**Red flags** anywhere below: `powershell -enc`, `-WindowStyle Hidden`, `nc.exe`, `mshta`, `.vbs` `.bat` `.ps1` files, anything in `C:\Users\Public` or Temp. **Leave anything named CyberPatriot, CCS or VMware alone.**

**Scheduled tasks**
1. Windows+R, `taskschd.msc` > **Task Scheduler Library**.
2. Click each task, open the **Actions** tab, read what it runs.
3. Right-click a bad one > **Delete**.

Or type: `Unregister-ScheduledTask -TaskName "BadTask" -Confirm:$false`

```powershell
Get-ScheduledTask | Where-Object TaskPath -notlike '\Microsoft*' | ForEach-Object { "$($_.TaskName) -> $($_.Actions.Execute) $($_.Actions.Arguments)" }
```

**Startup programs**
1. Press **Ctrl+Shift+Esc** (Task Manager) and look at the **Startup** tab. Then Windows+R, `shell:startup`, then `shell:common startup`. Delete bad files.
2. List startup entries:

```powershell
Get-CimInstance Win32_StartupCommand | Format-List Name,Command,Location
```

3. To delete one: Windows+R, `regedit` > go to `HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Run` (or the same under HKEY_CURRENT_USER) > right-click the value > Delete.

**Services running odd programs**

```powershell
Get-CimInstance Win32_Service | Where-Object PathName -match 'Users|Temp|ProgramData|nc\.exe|powershell' | Format-List Name,PathName
```

```powershell
Stop-Service BadName -Force
```

```powershell
sc.exe delete BadName
```

Windows Defender lives in ProgramData. Do not touch it.

**Programs waiting for connections**

```powershell
Get-NetTCPConnection -State Listen | ForEach-Object { $p = Get-Process -Id $_.OwningProcess -EA 0; "{0,6}  {1}  {2}" -f $_.LocalPort,$p.Name,$p.Path }
```

`nc`, `ncat`, `powershell` or `python` listening is a backdoor. Stop it with `Stop-Process -Name nc -Force`, then find what starts it (tasks, startup, services).

`netstat -abno` shows the same list with the program names.

**Sticky Keys backdoor** (a command prompt hidden on the login screen)

```powershell
Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options' | Where-Object { $_.GetValue('Debugger') } | ForEach-Object { "$($_.PSChildName) -> $($_.GetValue('Debugger'))" }
```

If `sethc.exe` or `utilman.exe` is listed, open that key in `regedit` and delete the `Debugger` value. Then run `sfc /scannow`. Attackers may also replace the files themselves (`osk.exe`, `Magnify.exe`, `Narrator.exe`, `sethc.exe`, `utilman.exe`). To repair one: `sfc /scanfile=C:\Windows\System32\sethc.exe`.

**Hosts file**

```powershell
notepad C:\Windows\System32\drivers\etc\hosts
```

Only lines starting with `#` are normal. Delete lines that redirect real websites, then Ctrl+S.

**WMI persistence** (`SCM Event Log Consumer` is normal):

```powershell
Get-CimInstance -Namespace root\subscription -ClassName __EventConsumer
```

**PowerShell profiles:** run `$PROFILE | Format-List * -Force` and open any of those files that exist.

## 11. Browsers and other settings

### 11.1 Edge
- [ ] Done
Three dots > **Settings**:
- **Privacy, search, and services** > Microsoft Defender SmartScreen **On**, Block potentially unwanted apps **On**.
- **Cookies and site permissions** > Pop-ups and redirects > **Block**.
- **Profiles > Passwords** > Offer to save passwords **Off**.
- **Extensions**: remove unknown ones.
- **Start, home, and new tabs**: remove an odd homepage.
- **Help and feedback > About Microsoft Edge** to update.

### 11.2 Firefox and Chrome
- [ ] Done
- **Firefox:** Settings > Privacy & Security: tick Block pop-up windows, Warn you when websites try to install add-ons, Block dangerous and deceptive content; turn on HTTPS-Only Mode; untick Ask to save passwords.
- **Chrome:** Settings > Privacy and security > Security: Standard protection. Site settings > Pop-ups: Don't allow. Password Manager > Offer to save passwords: off.

### 11.3 Windows settings
- [ ] Done

| Setting | How |
|---|---|
| UAC to the top | Start, type `Change User Account Control settings`, slider to **Always notify**, OK |
| AutoPlay off | `gpedit.msc` > Computer Configuration > Administrative Templates > Windows Components > AutoPlay Policies > **Turn off Autoplay** > Enabled, All drives |
| Screen saver lock | Windows+R, `control desk.cpl,,@screensaver`: pick one, Wait 10, tick **On resume, display logon screen** |
| LLMNR off | `gpedit.msc` > Administrative Templates > Network > DNS Client > **Turn off multicast name resolution** > Enabled |
| NetBIOS off (not on a DC) | Windows+R, `ncpa.cpl` > right-click adapter > Properties > IPv4 > Properties > Advanced > WINS > **Disable NetBIOS over TCP/IP** |
| PowerShell logging | `gpedit.msc` > Administrative Templates > Windows Components > Windows PowerShell > **Script Block Logging** Enabled; **Module Logging** Enabled, Show, add `*` |
| Remote Assistance off | See 9.7 |
| AutoPlay toggle | Settings > Devices > AutoPlay (Windows 11: Bluetooth & devices > AutoPlay): Off |
| BitLocker | **Do not turn it on** |

After turning UAC back on, it may need a restart.

WDigest off (stops plain-text passwords being kept in memory):

```powershell
Set-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' -Name UseLogonCredential -Value 0 -Type DWord
```

## 12. Stuck? Hunting for the last points
1. Read the README again, one sentence at a time. Each sentence may be a scored item.
2. Re-check users and every group, including groups inside groups (5.1, 5.5).
3. Sort installed programs by date (10.1). Anything recent is suspect.
4. Look in every user's Desktop, Documents, Downloads and Music folders.
5. Run Audit again (3.2) and read every FLAG and REVIEW.
6. Check for updates to Windows **and** other programs (7.8, 10.2).
7. Re-check scheduled tasks, shares and startup items (10.4).
8. Run a full scan: `Start-MpScan -ScanType FullScan`.
9. DC: read every GPO (6.6).
10. Check README services are **Automatic** and running in `services.msc`.

**Check these before anything else** (they were easy to miss on a practice image):
- Did you run the cleanup (3.5)? Apply alone removes no users, group members, programs or files.
- Every local group (5.6), not only Administrators.
- Is the firewall really on in all three profiles (7.6)?
- Programs that are not for work (games, media, maps or globe viewers), if the README does not list them.
- Folders made at the top of `C:\`, and other disks.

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
- `-Cleanup`: only the users, files and cleanup questions (see 3.5).
- Switches: `-Mode Audit|Apply`, `-Cleanup`, `-NoPrompt`, `-ResetPasswords`, `-SkipFileScan`, `-OutDir`, `-ConfigPath`, `-Undo`, `-Revert`.

**It does not:** answer forensics, read the README, update programs, turn on Tamper Protection, create groups, fix DHCP settings, edit Group Policy objects (so a GPO can override it on a DC), or recognise every bad program.

## 15. Final checks
- [ ] Every README service still works. DNS: `nslookup yourdomain`. Website: open it in Edge. FTP or share: connect to it
- [ ] DC: `dcdiag /q` prints nothing
- [ ] You can still log in and open an administrator PowerShell
- [ ] The Scoring Report shows no penalties
- [ ] Every forensics file is answered and saved
- [ ] All users and admins match the README
- [ ] Restarted if updates or features needed it, then checked the score again
- [ ] Take a final snapshot, if the rules allow it

## 16. Quirks and things that can break

### Before you run Apply
- **Apply has not finished a full run on a server.** It has on a Windows 10 practice image. One earlier test on a slow VM froze during the Features/SMB section (cause unknown). The DC part has never run; IIS and FTP have only run in Audit. The portable-tool, deny-rights, module-logging and unpause fixes have only been tested with fake data.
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
- [ ] Forensics answers. The script only collects clues (`forensics-dump.txt`, made by Audit and Apply, not by `-Cleanup`). Section 2 shows how to answer. Do this before Apply or Cleanup.
- [ ] The `README.pdf` in the study files is a Cisco router cheat sheet. It is **not** the competition README; read the one on the image.

## 18. Linux images (not covered by the script)

The practice answer keys also had Linux Mint 21 and Debian 12 images. `CPHarden.ps1` is Windows only. These commands are general and **untested**. Do forensics first.

| Task | Command |
|---|---|
| Firewall | `sudo apt install ufw; sudo ufw enable` |
| Updates | `sudo apt update && sudo apt upgrade` (also turn on automatic and security updates) |
| Automatic security updates | `sudo apt install unattended-upgrades; sudo dpkg-reconfigure -plow unattended-upgrades` (Mint: Update Manager > Edit > Preferences) |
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
