<#
.SYNOPSIS
  CyberPatriot Windows hardening: Audit (read-only) and Apply modes.
  Supports Windows 10/11, Server 2019/2022/2025 (member server and Domain Controller).

.EXAMPLES
  powershell -ExecutionPolicy Bypass -File .\CPHarden.ps1                      # Audit only (default)
  powershell -ExecutionPolicy Bypass -File .\CPHarden.ps1 -Mode Apply          # Apply safe fixes
  powershell -ExecutionPolicy Bypass -File .\CPHarden.ps1 -Mode Apply -ResetPasswords
  powershell -ExecutionPolicy Bypass -File .\CPHarden.ps1 -Revert              # undo one section (menu)
  powershell -ExecutionPolicy Bypass -File .\CPHarden.ps1 -Undo C:\CPHarden\<run>\undo.csv

  Run from an elevated PowerShell. Fill in CPConfig.psd1 from the README FIRST.
  DO THE FORENSICS QUESTIONS BEFORE APPLYING - hardening/deleting can destroy evidence.

  Never auto-deletes users, files, software, shares or tasks: those are only FLAGGED.
#>
[CmdletBinding()]
param(
  [ValidateSet('Audit','Apply')][string]$Mode = 'Audit',
  [string]$ConfigPath,
  [string]$OutDir,
  [switch]$ResetPasswords,   # set config NewPassword on enabled non-current users (asks first)
  [switch]$SkipFileScan,     # skip prohibited-file scan (slow)
  [switch]$NoPrompt,         # Apply without any y/N cleanup questions (safe fixes only)
  [switch]$Step,             # Apply one section at a time: pause to check the score, run/skip/stop
  [switch]$Cleanup,          # run only the y/N cleanup questions (users, groups, software, files)
  [string]$Undo,             # path to undo.csv from an earlier Apply run (registry + services only)
  [switch]$Revert            # menu: put back the changes of any one section from earlier Apply runs
)

$ErrorActionPreference = 'Continue'
$ScriptDir = if ($PSScriptRoot) { $PSScriptRoot } elseif ($MyInvocation.MyCommand.Path) { Split-Path -Parent $MyInvocation.MyCommand.Path } else { (Get-Location).Path }
if (-not $ConfigPath) { $ConfigPath = Join-Path $ScriptDir 'CPConfig.psd1' }
$script:Results = New-Object System.Collections.ArrayList
$script:UndoLog = New-Object System.Collections.ArrayList
if ($Cleanup) { $Mode = 'Apply'; $NoPrompt = $false; $Step = $false }
$IsApply = ($Mode -eq 'Apply')

# ---------------------------------------------------------------- setup
function Test-Admin {
  $p = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
  $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}
if (-not (Test-Admin)) { Write-Host 'Run this from an ELEVATED PowerShell (Run as administrator).' -ForegroundColor Red; exit 1 }

# ---------------------------------------------------------------- per-section revert
# Before and after each Apply section the relevant settings are read. What differs is saved to
# <OutDir>\revert\<run>\NN-section.xml, so any one section can be put back.

$script:MoveLog = New-Object System.Collections.ArrayList
$script:CPWarned = @{}

# ---------------------------------------------------------------- recording helpers
function Add-CPUndoReg($Path, $Name) {
  # call BEFORE deleting or changing a registry value that does not go through Set-Reg
  try {
    $key = Get-Item -LiteralPath $Path -ErrorAction Stop
    $old = $key.GetValue($Name, $null, 'DoNotExpandEnvironmentNames')
    if ($null -eq $old) { return }
    [void]$script:UndoLog.Add([pscustomobject]@{ Kind = 'reg'; Path = $Path; Name = $Name; Old = $old; Type = "$($key.GetValueKind($Name))"; Existed = $true })
  } catch {}
}

function Move-CPFile($From, $To) {
  Move-Item -LiteralPath $From -Destination $To -Force -ErrorAction Stop
  $dest = $To
  if (Test-Path -LiteralPath $To -PathType Container) { $dest = Join-Path $To (Split-Path $From -Leaf) }
  [void]$script:MoveLog.Add([pscustomobject]@{ From = $From; To = $dest })
}

function Restore-CPReg($r) {
  if ("$($r.Existed)" -eq 'False') {
    if ($r.Name -eq '*') {
      # '*' is a wildcard to Remove-ItemProperty; delete only the value with that literal name
      $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey(($r.Path -replace '^HKLM:\\', ''), $true)
      if ($key) { $key.DeleteValue('*', $false); $key.Close() }
    } else { Remove-ItemProperty -Path $r.Path -Name $r.Name -ErrorAction SilentlyContinue }
    return
  }
  if (-not (Test-Path $r.Path)) { New-Item -Path $r.Path -Force | Out-Null }
  if ($r.Name -eq '*') { New-ItemProperty -Path $r.Path -Name '*' -Value $r.Old -PropertyType $r.Type -Force | Out-Null }
  else { Set-ItemProperty -Path $r.Path -Name $r.Name -Value $r.Old -Type $r.Type -ErrorAction Stop }
}

# ---------------------------------------------------------------- what each section can change
function Get-CPKinds($Section, $IsDC) {
  if ($Section -like 'Forensics*') { return @() }
  $k = @('service','sec','audit','smbserver','smbclient','defender','share','task','run','file','fwprofile','eventlog')
  if ($IsDC) { $k += 'aduser','adgroup','adpolicy' } else { $k += 'user','group' }
  if ($Section -in 'Defender/FW','Features/SMB','Server roles','Server extras','Backdoors','Updates/optional','Interactive cleanup') { $k += 'fwrule' }
  if ($Section -in 'Features/SMB','Server roles','Server extras','IIS extras','DC extras','Updates/optional') { $k += 'feature','optfeature' }
  if ($Section -eq 'Updates/optional') { $k += 'capability' }
  if ($Section -in 'Server roles','Server extras','DC extras') { $k += 'dns' }
  $k
}

# ---------------------------------------------------------------- readers: each returns @{ key = value }
# Properties starting with '_' are kept for restoring but not compared.
function Read-CPKind($Kind, $WorkDir) {
  $h = @{}
  switch ($Kind) {
    'service' { foreach ($s in Get-CimInstance Win32_Service -ErrorAction Stop | Where-Object { $_.Name -ne 'TrustedInstaller' -and $_.Name -notmatch '_[0-9a-f]{4,}$' }) { $h[$s.Name] = @{ Mode = "$($s.StartMode)"; _Running = ($s.State -eq 'Running') } } }
    'sec' {
      $f = Join-Path $WorkDir 'sec-read.inf'
      if (Test-Path $f) { Remove-Item $f -Force }
      secedit /export /cfg $f /areas SECURITYPOLICY USER_RIGHTS /quiet | Out-Null
      if (-not (Test-Path $f)) { throw 'secedit export failed' }
      $sect = ''
      foreach ($line in Get-Content $f) {
        if ($line -match '^\[(.+)\]') { $sect = $Matches[1]; continue }
        if ($sect -in 'System Access','Privilege Rights' -and $line -match '^\s*([^=]+?)\s*=\s*(.*?)\s*$') { $h["$sect|$($Matches[1])"] = $Matches[2] }
      }
    }
    'audit' {
      $rows = auditpol /get /category:* /r | Where-Object { $_ } | ConvertFrom-Csv
      if (-not $rows) { throw 'auditpol read failed' }
      foreach ($r in $rows) { $h[$r.'Subcategory GUID'] = "$($r.'Inclusion Setting')" }
    }
    { $_ -in 'smbserver','smbclient' } {
      $c = if ($Kind -eq 'smbserver') { Get-SmbServerConfiguration -ErrorAction Stop } else { Get-SmbClientConfiguration -ErrorAction Stop }
      foreach ($n in 'EnableSMB1Protocol','RequireSecuritySignature','EnableSecuritySignature','RejectUnencryptedAccess','EncryptData','RestrictNamedPipeAccessViaQuic','EnableInsecureGuestLogons') {
        if ($c.PSObject.Properties[$n] -and $null -ne $c.$n) { $h[$n] = $c.$n }
      }
    }
    'defender' {
      $m = Get-MpPreference -ErrorAction Stop
      foreach ($n in 'DisableRealtimeMonitoring','DisableBehaviorMonitoring','DisableIOAVProtection','DisableScriptScanning','DisableArchiveScanning','DisableEmailScanning','DisableRemovableDriveScanning','PUAProtection','MAPSReporting','CloudBlockLevel','SubmitSamplesConsent','EnableNetworkProtection','DisableCatchupFullScan') { if ($null -ne $m.$n) { $h[$n] = $m.$n } }
      foreach ($n in 'ExclusionPath','ExclusionExtension','ExclusionProcess') { $h[$n] = @($m.$n | Where-Object { $_ } | Sort-Object) }
    }
    'user' { foreach ($u in Get-CimInstance Win32_UserAccount -Filter 'LocalAccount=True' -ErrorAction Stop) { $h[$u.Name] = @{ Disabled = $u.Disabled; Expires = $u.PasswordExpires; Required = $u.PasswordRequired; Changeable = $u.PasswordChangeable } } }
    'group' { foreach ($g in Get-LocalGroup -ErrorAction Stop) { try { $h[$g.Name] = @(Get-LocalGroupMember -Name $g.Name -ErrorAction Stop | ForEach-Object { $_.SID.Value } | Sort-Object) } catch {} } }
    'aduser' {
      Import-Module ActiveDirectory -ErrorAction Stop
      foreach ($u in Get-ADUser -Filter * -Properties PasswordNeverExpires,PasswordNotRequired,DoesNotRequirePreAuth,AllowReversiblePasswordEncryption -ErrorAction Stop) {
        $h[$u.SamAccountName] = @{ Enabled = [bool]$u.Enabled; NeverExpires = [bool]$u.PasswordNeverExpires; NotRequired = [bool]$u.PasswordNotRequired; NoPreAuth = [bool]$u.DoesNotRequirePreAuth; Reversible = [bool]$u.AllowReversiblePasswordEncryption }
      }
    }
    'adgroup' {
      Import-Module ActiveDirectory -ErrorAction Stop
      foreach ($g in 'Domain Admins','Enterprise Admins','Schema Admins','Administrators','Account Operators','Backup Operators','Server Operators','Print Operators','Group Policy Creator Owners','DnsAdmins','Remote Desktop Users') {
        try { $h[$g] = @((Get-ADGroup $g -Properties member -ErrorAction Stop).member | Sort-Object) } catch {}
      }
    }
    'adpolicy' {
      Import-Module ActiveDirectory -ErrorAction Stop
      $p = Get-ADDefaultDomainPasswordPolicy -ErrorAction Stop
      foreach ($n in 'MinPasswordLength','PasswordHistoryCount','MaxPasswordAge','MinPasswordAge','ComplexityEnabled','ReversibleEncryptionEnabled','LockoutThreshold','LockoutDuration','LockoutObservationWindow') { $h[$n] = "$($p.$n)" }
      $d = Get-ADDomain
      $h['MachineAccountQuota'] = "$((Get-ADObject $d.DistinguishedName -Properties 'ms-DS-MachineAccountQuota').'ms-DS-MachineAccountQuota')"
    }
    'share' {
      foreach ($s in Get-SmbShare -ErrorAction Stop | Where-Object { -not $_.Special }) {
        $h[$s.Name] = @{ Path = "$($s.Path)"; Access = @(Get-SmbShareAccess -Name $s.Name -ErrorAction Stop | ForEach-Object { "$($_.AccountName)|$($_.AccessControlType)|$($_.AccessRight)" } | Sort-Object); _Description = "$($s.Description)" }
      }
    }
    'task' {
      foreach ($t in Get-ScheduledTask -ErrorAction Stop | Where-Object { $_.TaskPath -notmatch '^\\Microsoft\\' }) {
        $xml = try { Export-ScheduledTask -TaskName $t.TaskName -TaskPath $t.TaskPath -ErrorAction Stop } catch { $null }
        $h["$($t.TaskPath)|$($t.TaskName)"] = @{ There = $true; Enabled = ("$($t.State)" -ne 'Disabled'); _Xml = $xml }
      }
    }
    'run' {
      foreach ($k in 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run','HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run') {
        $key = Get-Item -LiteralPath $k -ErrorAction SilentlyContinue
        if ($key) { foreach ($n in $key.GetValueNames()) { $h["$k|$n"] = @{ Value = $key.GetValue($n, $null, 'DoNotExpandEnvironmentNames'); Type = "$($key.GetValueKind($n))" } } }
      }
    }
    'file' {   # hosts file and the two IIS configuration files the script edits
      foreach ($f in "$env:windir\System32\drivers\etc\hosts", "$env:windir\System32\inetsrv\config\applicationHost.config", "$env:windir\Microsoft.NET\Framework64\v4.0.30319\Config\web.config") {
        if (Test-Path $f) { $h[$f] = [Convert]::ToBase64String([IO.File]::ReadAllBytes($f)) }
      }
    }
    'eventlog' { foreach ($l in Get-WinEvent -ListLog Application,Security,System -ErrorAction Stop) { $h[$l.LogName] = [long]$l.MaximumSizeInBytes } }
    'fwprofile' {
      foreach ($p in Get-NetFirewallProfile -ErrorAction Stop) {
        $v = @{}; foreach ($n in 'Enabled','DefaultInboundAction','DefaultOutboundAction','NotifyOnListen','LogAllowed','LogBlocked','LogMaxSizeKilobytes') { $v[$n] = "$($p.$n)" }
        $h[$p.Name] = $v
      }
    }
    'fwrule' { foreach ($r in Get-NetFirewallRule -ErrorAction Stop) { $h[$r.Name] = "$($r.Enabled)" } }
    'feature' { if (Get-Command Install-WindowsFeature -ErrorAction SilentlyContinue) { foreach ($f in Get-WindowsFeature -ErrorAction Stop | Where-Object { $_.Installed }) { $h[$f.Name] = 'Installed' } } }
    'optfeature' { foreach ($f in Get-WindowsOptionalFeature -Online -ErrorAction Stop | Where-Object { "$($_.State)" -eq 'Enabled' }) { $h[$f.FeatureName] = 'Enabled' } }
    'capability' { foreach ($f in Get-WindowsCapability -Online -ErrorAction Stop | Where-Object { "$($_.State)" -eq 'Installed' }) { $h[$f.Name] = 'Installed' } }
    'dns' {
      if (Get-Command Get-DnsServerZone -ErrorAction SilentlyContinue) {
        foreach ($z in Get-DnsServerZone -ErrorAction Stop | Where-Object { $_.ZoneType -eq 'Primary' -and -not $_.IsAutoCreated }) { $h["zone|$($z.ZoneName)"] = @{ DynamicUpdate = "$($z.DynamicUpdate)"; SecureSecondaries = "$($z.SecureSecondaries)" } }
        $h['cache'] = [int](Get-DnsServerCache -ErrorAction Stop).LockingPercent
        $h['diag'] = [int](Get-DnsServerDiagnostics -ErrorAction Stop).EventLogLevel
      }
    }
    default { throw "unknown kind $Kind" }
  }
  $h
}

function Get-CPState($Kinds, $WorkDir) {
  $state = @{}
  foreach ($k in $Kinds) {
    try { $state[$k] = Read-CPKind $k $WorkDir }
    catch { if (-not $script:CPWarned[$k]) { $script:CPWarned[$k] = $true; Write-Host "  (revert: could not read '$k', changes of that type cannot be reverted: $($_.Exception.Message))" -ForegroundColor DarkYellow } }
  }
  $state
}

function Get-CPSignature($v) {
  if ($null -eq $v) { return '<none>' }
  if ($v -is [hashtable]) { return (($v.Keys | Where-Object { "$_" -notlike '_*' } | Sort-Object | ForEach-Object { "$_=" + (Get-CPSignature $v[$_]) }) -join ';') }
  if ($v -is [array]) { return (($v | ForEach-Object { "$_" }) -join ',') }
  "$v"
}

function Compare-CPState($Before, $After) {
  $out = @()
  foreach ($kind in $Before.Keys) {
    if (-not $After.ContainsKey($kind)) { continue }   # unreadable afterwards: never guess
    $b = $Before[$kind]; $a = $After[$kind]
    $keys = @(@($b.Keys) + @($a.Keys) | Select-Object -Unique)
    foreach ($key in $keys) {
      # plain assignments: "$x = if (...) {...}" turns an empty list into a value that is no longer empty after saving
      $old = $null; if ($b.ContainsKey($key)) { $old = $b[$key] }
      $new = $null; if ($a.ContainsKey($key)) { $new = $a[$key] }
      if ($b.ContainsKey($key) -and $a.ContainsKey($key) -and (Get-CPSignature $old) -ceq (Get-CPSignature $new)) { continue }
      $out += [pscustomobject]@{ Kind = $kind; Key = $key; Old = $old; New = $new; Had = $b.ContainsKey($key); Has = $a.ContainsKey($key) }
    }
  }
  $out
}

# ---------------------------------------------------------------- restore
function Restore-CPSecurity($Changes, $WorkDir) {
  $access = @(); $rights = @()
  foreach ($c in $Changes) {
    $sect, $name = "$($c.Key)" -split '\|', 2
    if ($sect -eq 'Privilege Rights') { $rights += "$name = $(if ($c.Had) { $c.Old })" }
    elseif ($c.Had) { $access += "$name = $($c.Old)" }
  }
  $body = @('[Unicode]','Unicode=yes')
  if ($access.Count) { $body += '[System Access]'; $body += $access }
  if ($rights.Count) { $body += '[Privilege Rights]'; $body += $rights }
  $body += '[Version]','signature="$CHICAGO$"','Revision=1'
  $inf = Join-Path $WorkDir 'sec-restore.inf'
  $body | Set-Content $inf -Encoding Unicode
  $areas = @(); if ($access.Count) { $areas += 'SECURITYPOLICY' }; if ($rights.Count) { $areas += 'USER_RIGHTS' }
  if (-not $areas.Count) { return }
  secedit /configure /db (Join-Path $WorkDir 'sec-restore.sdb') /cfg $inf /areas $areas /quiet | Out-Null
  if ($LASTEXITCODE -ne 0) { throw "secedit returned $LASTEXITCODE" }
}

function Restore-CPItem($c, $WorkDir) {
  $k = $c.Key
  switch ($c.Kind) {
    'service' {
      if (-not $c.Had) { return }
      $mode = @{ Auto = 'Automatic'; Automatic = 'Automatic'; Manual = 'Manual'; Disabled = 'Disabled' }[$c.Old.Mode]
      if (-not $mode) { return }
      Set-Service -Name $k -StartupType $mode -ErrorAction Stop
      if ($c.Old._Running) { Start-Service -Name $k -ErrorAction Stop }
    }
    'audit' {
      $v = "$($c.Old)"
      $s = if ($v -match 'Success') { 'enable' } else { 'disable' }
      $f = if ($v -match 'Failure') { 'enable' } else { 'disable' }
      auditpol /set /subcategory:"$k" /success:$s /failure:$f | Out-Null
      if ($LASTEXITCODE -ne 0) { throw "auditpol returned $LASTEXITCODE" }
    }
    'smbserver' { if ($c.Had) { $p = @{ $k = $c.Old }; Set-SmbServerConfiguration @p -Force -ErrorAction Stop } }
    'smbclient' { if ($c.Had) { $p = @{ $k = $c.Old }; Set-SmbClientConfiguration @p -Force -ErrorAction Stop } }
    'defender' {
      if ($k -like 'Exclusion*') {
        foreach ($i in @($c.Old)) { if ($i -and @($c.New) -notcontains $i) { $p = @{ $k = $i }; Add-MpPreference @p -ErrorAction Stop } }
        foreach ($i in @($c.New)) { if ($i -and @($c.Old) -notcontains $i) { $p = @{ $k = $i }; Remove-MpPreference @p -ErrorAction Stop } }
      } elseif ($c.Had) { $p = @{ $k = $c.Old }; Set-MpPreference @p -ErrorAction Stop }
    }
    'user' {
      if (-not $c.Had) { Remove-LocalUser -Name $k -ErrorAction Stop; return }
      if (-not $c.Has) { throw 'a deleted user cannot be restored (recreate it by hand, or revert the VM snapshot)' }
      if ($c.Old.Disabled) { Disable-LocalUser -Name $k -ErrorAction Stop } else { Enable-LocalUser -Name $k -ErrorAction Stop }
      Set-LocalUser -Name $k -PasswordNeverExpires (-not $c.Old.Expires) -UserMayChangePassword ([bool]$c.Old.Changeable) -ErrorAction Stop
      net user "$k" /passwordreq:$(if ($c.Old.Required) { 'yes' } else { 'no' }) | Out-Null
    }
    'group' {
      if (-not $c.Had) { return }
      foreach ($m in @($c.Old)) { if ($m -and @($c.New) -notcontains $m) { Add-LocalGroupMember -Name $k -Member $m -ErrorAction Stop } }
      foreach ($m in @($c.New)) { if ($m -and @($c.Old) -notcontains $m) { Remove-LocalGroupMember -Name $k -Member $m -ErrorAction Stop } }
    }
    'aduser' {
      Import-Module ActiveDirectory
      if (-not $c.Had) { Remove-ADUser -Identity $k -Confirm:$false -ErrorAction Stop; return }
      if (-not $c.Has) { throw 'a deleted domain user cannot be restored here (AD Recycle Bin or VM snapshot)' }
      Set-ADAccountControl -Identity $k -PasswordNeverExpires $c.Old.NeverExpires -PasswordNotRequired $c.Old.NotRequired -DoesNotRequirePreAuth $c.Old.NoPreAuth -AllowReversiblePasswordEncryption $c.Old.Reversible -ErrorAction Stop
      if ($c.Old.Enabled) { Enable-ADAccount -Identity $k -ErrorAction Stop } else { Disable-ADAccount -Identity $k -ErrorAction Stop }
    }
    'adgroup' {
      Import-Module ActiveDirectory
      foreach ($m in @($c.Old)) { if ($m -and @($c.New) -notcontains $m) { Add-ADGroupMember -Identity $k -Members $m -ErrorAction Stop } }
      foreach ($m in @($c.New)) { if ($m -and @($c.Old) -notcontains $m) { Remove-ADGroupMember -Identity $k -Members $m -Confirm:$false -ErrorAction Stop } }
    }
    'adpolicy' {
      Import-Module ActiveDirectory
      $d = Get-ADDomain
      if ($k -eq 'MachineAccountQuota') { Set-ADDomain -Identity $d -Replace @{ 'ms-DS-MachineAccountQuota' = [int]$c.Old } -ErrorAction Stop; return }
      $val = $c.Old
      if ($k -in 'ComplexityEnabled','ReversibleEncryptionEnabled') { $val = ($c.Old -eq 'True') }
      elseif ($k -in 'MinPasswordLength','PasswordHistoryCount','LockoutThreshold') { $val = [int]$c.Old }
      else { $val = [timespan]$c.Old }
      $p = @{ $k = $val }
      Set-ADDefaultDomainPasswordPolicy -Identity $d.DNSRoot @p -ErrorAction Stop
    }
    'share' {
      if (-not $c.Had) { return }
      if (-not $c.Has) { New-SmbShare -Name $k -Path $c.Old.Path -Description $c.Old._Description -ErrorAction Stop | Out-Null }
      foreach ($cur in Get-SmbShareAccess -Name $k -ErrorAction Stop) {
        if ("$($cur.AccessControlType)" -eq 'Deny') { Unblock-SmbShareAccess -Name $k -AccountName $cur.AccountName -Force -ErrorAction Stop | Out-Null }
        else { Revoke-SmbShareAccess -Name $k -AccountName $cur.AccountName -Force -ErrorAction Stop | Out-Null }
      }
      foreach ($a in @($c.Old.Access)) {
        $who, $type, $right = $a -split '\|'
        if ($type -eq 'Deny') { Block-SmbShareAccess -Name $k -AccountName $who -Force -ErrorAction Stop | Out-Null }
        else { Grant-SmbShareAccess -Name $k -AccountName $who -AccessRight $right -Force -ErrorAction Stop | Out-Null }
      }
    }
    'task' {
      $path, $name = "$k" -split '\|', 2
      if (-not $c.Had) { return }
      if (-not $c.Has) { Register-ScheduledTask -TaskName $name -TaskPath $path -Xml $c.Old._Xml -Force -ErrorAction Stop | Out-Null }
      elseif ($c.Old.Enabled) { Enable-ScheduledTask -TaskName $name -TaskPath $path -ErrorAction Stop | Out-Null }
      else { Disable-ScheduledTask -TaskName $name -TaskPath $path -ErrorAction Stop | Out-Null }
    }
    'run' {
      $path, $name = "$k" -split '\|', 2
      if ($c.Had) { if (-not (Test-Path $path)) { New-Item -Path $path -Force | Out-Null }; New-ItemProperty -Path $path -Name $name -Value $c.Old.Value -PropertyType $c.Old.Type -Force -ErrorAction Stop | Out-Null }
      else { Remove-ItemProperty -Path $path -Name $name -ErrorAction Stop }
    }
    'file' { if ($c.Had) { [IO.File]::WriteAllBytes($k, [Convert]::FromBase64String($c.Old)) } }
    'eventlog' { if ($c.Had) { wevtutil sl $k /ms:$($c.Old) | Out-Null; if ($LASTEXITCODE -ne 0) { throw "wevtutil returned $LASTEXITCODE" } } }
    'fwprofile' {
      if (-not $c.Had) { return }
      $o = $c.Old
      $p = @{ Name = $k }
      foreach ($n in $o.Keys) { $p[$n] = if ($n -eq 'LogMaxSizeKilobytes') { [uint64]$o[$n] } else { $o[$n] } }
      Set-NetFirewallProfile @p -ErrorAction Stop
    }
    'fwrule' {
      if (-not ($c.Had -and $c.Has)) { return }   # rules added/removed with a feature come and go with it
      if ($c.Old -eq 'True') { Enable-NetFirewallRule -Name $k -ErrorAction Stop } else { Disable-NetFirewallRule -Name $k -ErrorAction Stop }
    }
    'feature'    { if ($c.Had -and -not $c.Has) { Install-WindowsFeature -Name $k -ErrorAction Stop | Out-Null } }
    'optfeature' { if ($c.Had -and -not $c.Has) { Enable-WindowsOptionalFeature -Online -FeatureName $k -All -NoRestart -ErrorAction Stop | Out-Null } }
    'capability' { if ($c.Had -and -not $c.Has) { Add-WindowsCapability -Online -Name $k -ErrorAction Stop | Out-Null } }
    'dns' {
      if (-not $c.Had) { return }
      if ($k -eq 'cache') { Set-DnsServerCache -LockingPercent $c.Old -ErrorAction Stop }
      elseif ($k -eq 'diag') { Set-DnsServerDiagnostics -EventLogLevel $c.Old -ErrorAction Stop }
      else {
        $zone = ("$k" -split '\|', 2)[1]
        if ($c.Old.DynamicUpdate -ne $c.New.DynamicUpdate) { Set-DnsServerPrimaryZone -Name $zone -DynamicUpdate $c.Old.DynamicUpdate -ErrorAction Stop }
        if ($c.Old.SecureSecondaries -ne $c.New.SecureSecondaries) { Set-DnsServerPrimaryZone -Name $zone -SecureSecondaries $c.Old.SecureSecondaries -ErrorAction Stop }
      }
    }
    default { throw "no restore for $($c.Kind)" }
  }
}

# ---------------------------------------------------------------- records
function Save-CPRecord($RunDir, $Index, $Section, $Changes, $Reg, $Moves, $Manual) {
  $keep = @(); $manual = @($Manual | Where-Object { $_ })
  foreach ($c in @($Changes | Where-Object { $_ })) {
    if ($c.Kind -in 'user','aduser' -and -not $c.Has) { $manual += "deleted user $($c.Key)"; continue }
    if ($c.Kind -in 'service','group','task','share','fwprofile','dns','file','eventlog','smbserver','smbclient' -and -not $c.Had) { continue }
    if ($c.Kind -eq 'fwrule' -and -not ($c.Had -and $c.Has)) { continue }
    if ($c.Kind -in 'feature','optfeature','capability' -and -not ($c.Had -and -not $c.Has)) { continue }
    $keep += $c
  }
  $regs = @($Reg | Where-Object { $_ }); $mv = @($Moves | Where-Object { $_ })
  if (-not ($keep.Count + $regs.Count + $mv.Count + $manual.Count)) { return $null }
  $file = Join-Path $RunDir ('{0:D2}-{1}.xml' -f $Index, ($Section -replace '[^A-Za-z0-9]+', '_'))
  [pscustomobject]@{ Index = $Index; Section = $Section; Reverted = $false; Changes = $keep; Reg = $regs; Moves = $mv; Manual = $manual } |
    Export-Clixml -LiteralPath $file -Depth 6
  $file
}

# Clixml brings hashtables and arrays back as-is at this depth.
function Invoke-CPRevert($File) {
  $rec = Import-Clixml -LiteralPath $File
  $work = Split-Path $File -Parent
  $ok = 0; $bad = 0
  Write-Host "`nReverting section: $($rec.Section)" -ForegroundColor Cyan

  # software/features/services first so the settings that depend on them can be put back
  # group memberships before users, so a user created by the script is removed last
  $order = @{ feature = 0; optfeature = 0; capability = 0; file = 1; service = 2; user = 4; aduser = 4 }
  $changes = @($rec.Changes | Where-Object { $_ -and $_.Kind -ne 'sec' } | Sort-Object @{ E = { if ($order.ContainsKey($_.Kind)) { $order[$_.Kind] } else { 3 } } })
  foreach ($c in $changes) {
    try { Restore-CPItem $c $work; $ok++; Write-Host "  restored $($c.Kind): $($c.Key)" }
    catch { $bad++; Write-Host "  FAILED $($c.Kind): $($c.Key) - $($_.Exception.Message)" -ForegroundColor Yellow }
  }
  $sec = @($rec.Changes | Where-Object { $_ -and $_.Kind -eq 'sec' })
  if ($sec.Count) {
    try { Restore-CPSecurity $sec $work; $ok += $sec.Count; Write-Host "  restored $($sec.Count) security policy / user rights entries" }
    catch { $bad += $sec.Count; Write-Host "  FAILED security policy - $($_.Exception.Message)" -ForegroundColor Yellow }
  }
  # registry newest first, so a value written twice ends at its original
  $reg = @($rec.Reg | Where-Object { $_ })
  [array]::Reverse($reg)
  foreach ($r in $reg) {
    try { Restore-CPReg $r; $ok++; Write-Host "  restored reg: $($r.Path)\$($r.Name)" }
    catch { $bad++; Write-Host "  FAILED reg $($r.Name) - $($_.Exception.Message)" -ForegroundColor Yellow }
  }
  foreach ($m in @($rec.Moves | Where-Object { $_ })) {
    try {
      $dir = Split-Path $m.From -Parent
      if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Force $dir | Out-Null }
      if (Test-Path -LiteralPath $m.From) { throw 'a file is already at the original path' }
      Move-Item -LiteralPath $m.To -Destination $m.From -ErrorAction Stop; $ok++; Write-Host "  moved back: $($m.From)"
    } catch { $bad++; Write-Host "  FAILED to move back $($m.From) - $($_.Exception.Message)" -ForegroundColor Yellow }
  }
  foreach ($x in @($rec.Manual | Where-Object { $_ })) { Write-Host "  CANNOT revert automatically: $x" -ForegroundColor Yellow }
  if (-not $bad) { $rec.Reverted = $true; $rec | Export-Clixml -LiteralPath $File -Depth 6 }
  Write-Host "$($rec.Section): $ok restored, $bad failed. Restart if features, TLS or SMB were involved." -ForegroundColor Cyan
}

function Show-CPRevertMenu($Roots) {
  $files = @(foreach ($root in $Roots) { Get-ChildItem -Path (Join-Path $root 'revert\*\*.xml') -ErrorAction SilentlyContinue })
  $files = @($files | Sort-Object @{ E = { $_.Directory.Name } }, Name)
  if (-not $files.Count) { Write-Host 'No revert data found. It is written by -Mode Apply. If you used -OutDir for Apply, pass the same -OutDir here.' -ForegroundColor Yellow; return }
  while ($true) {
    Write-Host "`nSections that changed something (oldest first):" -ForegroundColor White
    for ($i = 0; $i -lt $files.Count; $i++) {
      $r = Import-Clixml -LiteralPath $files[$i].FullName
      $n = @($r.Changes | Where-Object { $_ }).Count + @($r.Reg | Where-Object { $_ }).Count + @($r.Moves | Where-Object { $_ }).Count
      Write-Host ("  {0,2}. run {1}  {2,-20} {3} change(s){4}" -f ($i + 1), $files[$i].Directory.Name, $r.Section, $n, $(if ($r.Reverted) { '  [already reverted]' }))
    }
    $a = Read-Host "Number to revert, 'all' (newest first), or q to quit"
    if (-not $a -or $a -match '^\s*q') { return }
    if ($a -match '^\s*all') { for ($i = $files.Count - 1; $i -ge 0; $i--) { if (-not (Import-Clixml -LiteralPath $files[$i].FullName).Reverted) { Invoke-CPRevert $files[$i].FullName } }; continue }
    $num = 0
    if ([int]::TryParse($a.Trim(), [ref]$num) -and $num -ge 1 -and $num -le $files.Count) { Invoke-CPRevert $files[$num - 1].FullName }
  }
}

if ($Revert) {
  $roots = if ($OutDir) { @($OutDir) } else { @(Get-ChildItem (Join-Path (Split-Path $ScriptDir -Parent) 'reports') -Directory -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName }) }
  Show-CPRevertMenu $roots
  exit 0
}

# ---------------------------------------------------------------- undo mode
if ($Undo) {
  if (-not (Test-Path $Undo)) { Write-Host "No such file: $Undo" -ForegroundColor Red; exit 1 }
  foreach ($r in (Import-Csv $Undo)) {
    try {
      if ($r.Kind -eq 'reg') {
        if ($r.Existed -eq 'False' -and $r.Name -eq '*') {
          # '*' is a wildcard to Remove-ItemProperty; delete just the value with that literal name
          $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey(($r.Path -replace '^HKLM:\\', ''), $true)
          if ($key) { $key.DeleteValue('*', $false); $key.Close() }
        }
        elseif ($r.Existed -eq 'False') { Remove-ItemProperty -Path $r.Path -Name $r.Name -ErrorAction SilentlyContinue }
        else {if (-not (Test-Path $r.Path)) { New-Item -Path $r.Path -Force | Out-Null }
               Set-ItemProperty -Path $r.Path -Name $r.Name -Value $r.Old -Type $r.Type }
        Write-Host "restored reg $($r.Path)\$($r.Name)"
      } elseif ($r.Kind -eq 'service') {
        Set-Service -Name $r.Name -StartupType $r.Old -ErrorAction SilentlyContinue
        Write-Host "restored service $($r.Name) -> $($r.Old)"
      }
    } catch { Write-Host "undo failed: $($r.Name): $_" -ForegroundColor Yellow }
  }
  exit 0
}

# ---------------------------------------------------------------- config
$Cfg = @{
  AuthorizedAdmins = @(); AuthorizedUsers = @(); CriticalServices = @(); CriticalSoftware = @()
  NewPassword = ''; AllowRDP = $false; IsFTPRequired = $false; IsWebRequired = $false
  ExtraBadSoftware = @(); ExtraBadFileNames = @()
}
if (Test-Path $ConfigPath) {
  try { $loaded = Import-PowerShellDataFile $ConfigPath; foreach ($k in $loaded.Keys) { $Cfg[$k] = $loaded[$k] } }
  catch { Write-Host "Could not read config: $_" -ForegroundColor Yellow }
} else { Write-Host "No config at $ConfigPath - user/service checks will only flag." -ForegroundColor Yellow }

# Accept plain keywords ('ftp','iis','rdp','ssh','print') as well as service names, so a README
# service is never disabled just because it was typed the "wrong" way.
$crit = @($Cfg.CriticalServices) | Where-Object { $_ }
if ($crit -match '^(iis|web|http|https|website|w3svc)$') { $Cfg.IsWebRequired = $true; $crit += 'W3SVC','WMSvc' }
if ($crit -match '^(ftp|ftpsvc|msftpsvc)$')              { $Cfg.IsFTPRequired = $true; $crit += 'FTPSVC' }
if ($crit -match '^(rdp|remote desktop|termservice)$')   { $Cfg.AllowRDP = $true; $crit += 'TermService' }
if ($crit -match '^(ssh|sshd|openssh)$')                 { $crit += 'sshd','ssh-agent','ssh' }
if ($crit -match '^(print|printing|spooler)$')           { $crit += 'Spooler' }
if ($crit -match '^snmp$')                               { $crit += 'SNMP','SNMPTRAP' }
if ($crit -match '^(webdav|webclient)$')                 { $crit += 'WebClient' }
if ($Cfg.IsWebRequired) { $crit += 'W3SVC','WMSvc' }
if ($Cfg.IsFTPRequired) { $crit += 'FTPSVC' }
$Cfg.CriticalServices = @($crit | Select-Object -Unique)

# ---------------------------------------------------------------- OS detect
$os   = Get-CimInstance Win32_OperatingSystem
$build = [int]$os.BuildNumber
$PT   = [int]$os.ProductType      # 1 workstation, 2 DC, 3 server
$IsServer = ($PT -ne 1)
$IsDC = ($PT -eq 2)
$OSName = $os.Caption
$Role = if ($IsDC) { 'DomainController' } elseif ($IsServer) { 'MemberServer' } else { 'Workstation' }
$OSKey = switch ($build) {
  { $_ -ge 26100 -and $IsServer } { 'Server2025'; break }
  { $_ -ge 20348 -and $IsServer } { 'Server2022'; break }
  { $_ -ge 17763 -and $IsServer } { 'Server2019'; break }
  { $_ -ge 22000 } { 'Win11'; break }
  default { 'Win10' }
}

if (-not $OutDir) { $OutDir = Join-Path (Split-Path $ScriptDir -Parent) ("reports\" + (Get-Date -Format 'yyyyMMdd-HHmmss') + "-$Mode") }
New-Item -ItemType Directory -Force $OutDir | Out-Null
Start-Transcript -Path (Join-Path $OutDir 'transcript.txt') -Force | Out-Null

Write-Host ''
Write-Host "CPHarden  mode=$Mode  os=$OSName build=$build key=$OSKey role=$Role" -ForegroundColor Cyan
Write-Host "Output: $OutDir" -ForegroundColor Cyan
if ($IsApply) {
  Write-Host 'APPLY MODE will change this machine. Forensics questions done? README read?' -ForegroundColor Yellow
  Write-Host ("KEEPING: web={0} ftp={1} rdp={2}" -f $Cfg.IsWebRequired, $Cfg.IsFTPRequired, $Cfg.AllowRDP) -ForegroundColor Yellow
  Write-Host ("Critical services: {0}" -f ($Cfg.CriticalServices -join ', ')) -ForegroundColor Yellow
  Write-Host ("Admins: {0}" -f ($Cfg.AuthorizedAdmins -join ', ')) -ForegroundColor Yellow
  Write-Host ("Users : {0}" -f ($Cfg.AuthorizedUsers -join ', ')) -ForegroundColor Yellow
  if (-not $Cfg.AuthorizedAdmins.Count -and -not $Cfg.AuthorizedUsers.Count) { Write-Host 'WARNING: CPConfig.psd1 has no users. Anything not listed above as KEEPING will be disabled.' -ForegroundColor Red }
  $a = Read-Host 'Type YES to continue'
  if ($a -ne 'YES') { Stop-Transcript | Out-Null; exit 0 }
}

# ---------------------------------------------------------------- helpers
function Add-Result {
  param($Cat, $Name, $Status, $Detail = '')
  [void]$script:Results.Add([pscustomobject]@{ Category = $Cat; Check = $Name; Status = $Status; Detail = $Detail })
  $color = switch ($Status) { 'PASS' {'Green'} 'FIXED' {'Green'} 'FAIL' {'Red'} 'FLAG' {'Yellow'} 'REVIEW' {'Yellow'} default {'Gray'} }
  Write-Host ("[{0,-6}] {1}: {2} {3}" -f $Status, $Cat, $Name, $Detail) -ForegroundColor $color
}

function Get-RegValue($Path, $Name) {
  try { (Get-ItemProperty -Path $Path -Name $Name -ErrorAction Stop).$Name } catch { $null }
}

function Set-Reg {
  param($Path, $Name, $Value, $Type = 'DWord')
  $existed = $true; $old = Get-RegValue $Path $Name
  if ($null -eq $old) { $existed = $false }
  [void]$script:UndoLog.Add([pscustomobject]@{ Kind = 'reg'; Path = $Path; Name = $Name; Old = $old; Type = $Type; Existed = $existed })
  if (-not (Test-Path $Path)) { New-Item -Path $Path -Force | Out-Null }
  Set-ItemProperty -Path $Path -Name $Name -Value $Value -Type $Type -Force
}

# Registry-policy check. Scope: All | Server | Workstation | DC
function Test-Reg {
  param($Cat, $Desc, $Path, $Name, $Want, $Type = 'DWord', $Scope = 'All')
  if ($Scope -eq 'Server' -and -not $IsServer) { return }
  if ($Scope -eq 'Workstation' -and $IsServer) { return }
  if ($Scope -eq 'DC' -and -not $IsDC) { return }
  $cur = Get-RegValue $Path $Name
  if ("$cur" -eq "$Want") { Add-Result $Cat $Desc 'PASS'; return }
  $curTxt = if ($null -eq $cur) { '(not set)' } else { "$cur" }
  if ($IsApply) {
    try { Set-Reg $Path $Name $Want $Type; Add-Result $Cat $Desc 'FIXED' "$curTxt -> $Want" }
    catch { Add-Result $Cat $Desc 'FAIL' "could not set: $_" }
  } else { Add-Result $Cat $Desc 'FAIL' "is $curTxt, want $Want" }
}

# Server-only cmdlets: harmless stubs on Windows 10/11 so shared code does not crash
if (-not (Get-Command Get-WindowsFeature -ErrorAction SilentlyContinue)) { function Get-WindowsFeature { $null }; function Uninstall-WindowsFeature { $null } }

# ---------------------------------------------------------------- 0. backups (apply)
if ($IsApply) {
  secedit /export /cfg (Join-Path $OutDir 'backup-secpol.inf') /quiet | Out-Null
  $auditBackup = Join-Path $OutDir 'backup-auditpol.csv'
  auditpol /backup "/file:$auditBackup" | Out-Null
  foreach ($k in 'HKLM\SOFTWARE\Policies','HKLM\SYSTEM\CurrentControlSet\Control\Lsa','HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters') {
    $f = Join-Path $OutDir ('backup-' + ($k -replace '[\\:]','_') + '.reg'); reg export $k $f /y | Out-Null
  }
  Get-CimInstance Win32_Service | Select-Object Name, StartMode, State | Export-Csv (Join-Path $OutDir 'backup-services.csv') -NoTypeInformation
  Write-Host 'Backups written (secpol, auditpol, registry hives, services).' -ForegroundColor Gray
}

# ---------------------------------------------------------------- 1. users and groups (FLAG ONLY, plus safe fixes)
function Invoke-Users {
  $cat = 'User Auditing'
  if ($IsDC) {
    if (Get-Module -ListAvailable ActiveDirectory) {
      Import-Module ActiveDirectory
      $users = Get-ADUser -Filter * -Properties Enabled,PasswordNeverExpires,PasswordNotRequired,LastLogonDate,MemberOf
      foreach ($u in $users) {
        $n = $u.SamAccountName
        if ($u.Enabled -and $Cfg.AuthorizedUsers.Count -gt 0 -and ($Cfg.AuthorizedUsers -notcontains $n) -and ($Cfg.AuthorizedAdmins -notcontains $n)) {
          Add-Result $cat "AD user $n" 'FLAG' 'not in README authorized list (flag only)'
        }
        if ($u.Enabled -and $u.PasswordNeverExpires) {
          if ($IsApply) { Set-ADUser $u -PasswordNeverExpires $false; Add-Result $cat "AD $n pw never expires" 'FIXED' }
          else { Add-Result $cat "AD $n password never expires" 'FAIL' }
        }
        if ($u.Enabled -and $u.PasswordNotRequired) {
          if ($IsApply) { Set-ADUser $u -PasswordNotRequired $false; Add-Result $cat "AD $n pw not required" 'FIXED' }
          else { Add-Result $cat "AD $n password not required" 'FAIL' }
        }
      }
      foreach ($g in 'Domain Admins','Enterprise Admins','Schema Admins','Administrators','Backup Operators','Account Operators','Server Operators','Print Operators') {
        try { $m = (Get-ADGroupMember $g -ErrorAction Stop).SamAccountName
          Add-Result $cat "AD group $g" 'REVIEW' ("members: " + ($m -join ', ')) } catch {}
      }
      $gst = Get-ADUser Guest -Properties Enabled -ErrorAction SilentlyContinue
      if ($gst -and $gst.Enabled) { if ($IsApply) { Disable-ADAccount Guest; Add-Result $cat 'AD Guest' 'FIXED' 'disabled' } else { Add-Result $cat 'AD Guest account enabled' 'FAIL' } }
    }
  }
  # local accounts (also meaningful on DC for DSRM-less member checks; skip on DC where SAM is the domain)
  if (-not $IsDC) {
    $me = $env:USERNAME
    $locals = Get-LocalUser
    $admins = @(Get-LocalGroupMember -Group 'Administrators' -ErrorAction SilentlyContinue | ForEach-Object { ($_.Name -split '\\')[-1] })
    foreach ($u in $locals) {
      $n = $u.Name
      $isBuiltIn = ($u.SID.Value -match '-(500|501|503|504)$')
      if ($u.SID.Value -match '-501$') {
        if ($u.Enabled) { if ($IsApply) { Disable-LocalUser $n; Add-Result $cat 'Guest' 'FIXED' 'disabled' } else { Add-Result $cat 'Guest account enabled' 'FAIL' } }
        else { Add-Result $cat 'Guest account disabled' 'PASS' }
        continue
      }
      if (-not $u.Enabled) { continue }
      if (-not $isBuiltIn -and $Cfg.AuthorizedUsers.Count -gt 0 -and ($Cfg.AuthorizedUsers -notcontains $n) -and ($Cfg.AuthorizedAdmins -notcontains $n)) {
        Add-Result $cat "User $n" 'FLAG' 'enabled but NOT in README authorized list - consider removing (flag only)'
      }
      if ($u.SID.Value -match '-500$') { Add-Result $cat "Built-in Administrator ($n)" 'REVIEW' 'enabled; disable unless README needs it' }
      if ($admins -contains $n) {
        if ($Cfg.AuthorizedAdmins.Count -gt 0 -and ($Cfg.AuthorizedAdmins -notcontains $n) -and -not ($u.SID.Value -match '-500$')) {
          Add-Result $cat "Admin $n" 'FLAG' 'in Administrators but README says standard user (flag only; remove with Remove-LocalGroupMember)'
        }
      } elseif ($Cfg.AuthorizedAdmins -contains $n) {
        Add-Result $cat "User $n" 'FLAG' 'README says administrator but is not in Administrators'
      }
      if ($u.PasswordNeverExpires -or -not $u.PasswordRequired) {
        if ($IsApply) {
          if ($u.PasswordNeverExpires) { Set-LocalUser $n -PasswordNeverExpires $false }
          if (-not $u.PasswordRequired) { net user $n /passwordreq:yes | Out-Null }
          Add-Result $cat "User $n password flags" 'FIXED' 'expires=yes, required=yes'
        } else { Add-Result $cat "User $n" 'FAIL' "PasswordNeverExpires=$($u.PasswordNeverExpires) PasswordRequired=$($u.PasswordRequired)" }
      }
      if ($IsApply -and $ResetPasswords -and $Cfg.NewPassword -and $n -ne $me) {
        $a = Read-Host "Reset password for $n to config NewPassword? (y/N)"
        if ($a -eq 'y') { Set-LocalUser $n -Password (ConvertTo-SecureString $Cfg.NewPassword -AsPlainText -Force); Add-Result $cat "User $n password" 'FIXED' 'reset' }
      }
    }
    Add-Result $cat 'Administrators group' 'REVIEW' ("members: " + ($admins -join ', '))
    foreach ($g in 'Remote Desktop Users','Backup Operators','Power Users','Remote Management Users','Hyper-V Administrators','Access Control Assistance Operators','Event Log Readers','Network Configuration Operators','Distributed COM Users','Cryptographic Operators','Performance Log Users','Performance Monitor Users','Print Operators','Replicator') {
      try { $m = (Get-LocalGroupMember $g -ErrorAction Stop | ForEach-Object { $_.Name }); if ($m) { Add-Result $cat "Group $g" 'REVIEW' ($m -join ', ') } } catch {}
    }
  }
}

# ---------------------------------------------------------------- 2. account / lockout policy
function Invoke-AccountPolicy {
  $cat = 'Account Policies'
  $want = @{ MinLen = 12; MaxAge = 60; MinAge = 1; Hist = 24; LockThr = 5; LockDur = 30; LockWin = 30 }
  if ($IsDC -and (Get-Command Set-ADDefaultDomainPasswordPolicy -ErrorAction SilentlyContinue)) {
    $p = Get-ADDefaultDomainPasswordPolicy
    $ok = ($p.MinPasswordLength -ge 12 -and $p.PasswordHistoryCount -ge 24 -and $p.ComplexityEnabled -and -not $p.ReversibleEncryptionEnabled -and $p.LockoutThreshold -gt 0 -and $p.LockoutThreshold -le 10)
    if ($ok) { Add-Result $cat 'Default Domain Password Policy' 'PASS' }
    elseif ($IsApply) {
      Set-ADDefaultDomainPasswordPolicy -Identity (Get-ADDomain).DNSRoot -MinPasswordLength 12 -PasswordHistoryCount 24 -MaxPasswordAge '90.00:00:00' -MinPasswordAge '1.00:00:00' `
        -ComplexityEnabled $true -ReversibleEncryptionEnabled $false -LockoutThreshold 5 -LockoutDuration '00:30:00' -LockoutObservationWindow '00:30:00'
      Add-Result $cat 'Default Domain Password Policy' 'FIXED' 'applied via AD cmdlets'
    } else { Add-Result $cat 'Default Domain Password Policy' 'FAIL' ("len=$($p.MinPasswordLength) hist=$($p.PasswordHistoryCount) complex=$($p.ComplexityEnabled) revers=$($p.ReversibleEncryptionEnabled) lock=$($p.LockoutThreshold)") }
    return
  }
  $f = Join-Path $OutDir 'secpol-current.inf'
  secedit /export /cfg $f /quiet | Out-Null
  $t = Get-Content $f
  function Val($k) { $l = $t | Where-Object { $_ -match "^\s*$k\s*=" } | Select-Object -First 1; if ($l) { ($l -split '=',2)[1].Trim() } }
  $checks = @(
    @{ N='MinimumPasswordLength';   Min=12 },
    @{ N='MaximumPasswordAge';      Max=90; MinV=1 },
    @{ N='MinimumPasswordAge';      Min=1 },
    @{ N='PasswordHistorySize';     Min=24 },
    @{ N='PasswordComplexity';      Eq=1 },
    @{ N='ClearTextPassword';       Eq=0 },
    @{ N='LockoutBadCount';         Min=1; Max=10 },
    @{ N='ResetLockoutCount';       Min=15 },
    @{ N='LockoutDuration';         Min=15 }
  )
  $bad = $false
  foreach ($c in $checks) {
    $v = Val $c.N; $pass = $true
    if ($null -eq $v) { $pass = $false } else { $iv = [int]$v
      if ($c.ContainsKey('Eq') -and $iv -ne $c.Eq) { $pass = $false }
      if ($c.ContainsKey('Min') -and $iv -lt $c.Min) { $pass = $false }
      if ($c.ContainsKey('Max') -and ($iv -gt $c.Max -or $iv -le 0)) { $pass = $false } }
    if ($pass) { Add-Result $cat $c.N 'PASS' "($v)" } else { $bad = $true; Add-Result $cat $c.N ($(if ($IsApply) {'FAIL'} else {'FAIL'})) "is $v" }
  }
  if ($bad -and $IsApply) {
    net accounts /minpwlen:12 /maxpwage:90 /minpwage:1 /uniquepw:24 /lockoutthreshold:5 /lockoutduration:30 /lockoutwindow:30 | Out-Null
    # complexity + reversible encryption need secedit
    $inf = Join-Path $OutDir 'pwpolicy.inf'
@"
[Unicode]
Unicode=yes
[System Access]
PasswordComplexity = 1
ClearTextPassword = 0
[Version]
signature="`$CHICAGO`$"
Revision=1
"@ | Set-Content $inf -Encoding Unicode
    secedit /configure /db (Join-Path $OutDir 'pw.sdb') /cfg $inf /areas SECURITYPOLICY /quiet | Out-Null
    Add-Result $cat 'Password/lockout policy' 'FIXED' 'len12 age90 min1 hist24 complex lock5/30/30'
  }
}

# ---------------------------------------------------------------- 3. audit policy
function Invoke-AuditPolicy {
  $cat = 'Local Policies'
  $csv = auditpol /get /category:* /r | ConvertFrom-Csv
  $off = @($csv | Where-Object { $_.'Inclusion Setting' -ne 'Success and Failure' })
  if ($off.Count -eq 0) { Add-Result $cat 'Audit policy (all subcategories S+F)' 'PASS'; return }
  if ($IsApply) {
    auditpol /set /category:* /success:enable /failure:enable | Out-Null
    Add-Result $cat 'Audit policy' 'FIXED' "$($off.Count) subcategories set to Success and Failure"
  } else { Add-Result $cat 'Audit policy' 'FAIL' "$($off.Count) subcategories not logging success+failure" }
  Test-Reg $cat 'Force audit subcategory settings' 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'SCENoApplyLegacyAuditPolicy' 1
}

# ---------------------------------------------------------------- 4. user rights
function Invoke-UserRights {
  $cat = 'Local Policies'
  $f = Join-Path $OutDir 'rights-current.inf'; secedit /export /cfg $f /areas USER_RIGHTS /quiet | Out-Null
  $lines = Get-Content $f
  $everyone = '*S-1-1-0'; $anon = '*S-1-5-7'; $guest = '*S-1-5-32-546'
  $mod = @{}
  foreach ($r in 'SeNetworkLogonRight','SeInteractiveLogonRight','SeRemoteInteractiveLogonRight','SeBackupPrivilege','SeRestorePrivilege','SeTakeOwnershipPrivilege','SeDebugPrivilege','SeTcbPrivilege','SeImpersonatePrivilege','SeLoadDriverPrivilege','SeRemoteShutdownPrivilege','SeSystemtimePrivilege','SeCreateTokenPrivilege') {
    $l = $lines | Where-Object { $_ -match "^$r\s*=" } | Select-Object -First 1
    if (-not $l) { continue }
    $vals = @((($l -split '=',2)[1]) -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
    $badv = @($vals | Where-Object { $_ -eq $everyone -or $_ -eq $anon -or $_ -eq $guest -or $_ -eq '*S-1-5-32-546' })
    if ($badv.Count -gt 0) {
      if ($IsApply) { $mod[$r] = @($vals | Where-Object { $badv -notcontains $_ }) ; Add-Result $cat "Right $r" 'FIXED' 'removed Everyone/Anonymous/Guests' }
      else { Add-Result $cat "Right $r" 'FAIL' 'contains Everyone/Anonymous/Guests' }
    } else { Add-Result $cat "Right $r" 'PASS' }
  }
  # Review-only listing of broad rights
  foreach ($r in 'SeBackupPrivilege','SeRestorePrivilege','SeDebugPrivilege','SeLoadDriverPrivilege') {
    $l = $lines | Where-Object { $_ -match "^$r\s*=" } | Select-Object -First 1
    if ($l) { Add-Result $cat "Review $r holders" 'REVIEW' (($l -split '=',2)[1].Trim()) }
  }
  if ($IsApply -and $mod.Count -gt 0) {
    $inf = Join-Path $OutDir 'rights-apply.inf'
    $body = ($mod.GetEnumerator() | ForEach-Object { "$($_.Key) = " + ($_.Value -join ',') }) -join "`r`n"
@"
[Unicode]
Unicode=yes
[Privilege Rights]
$body
[Version]
signature="`$CHICAGO`$"
Revision=1
"@ | Set-Content $inf -Encoding Unicode
    secedit /configure /db (Join-Path $OutDir 'rights.sdb') /cfg $inf /areas USER_RIGHTS /quiet | Out-Null
  }
}

# ---------------------------------------------------------------- 5. security options / registry hardening
function Invoke-RegistryHardening {
  $L = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
  $P = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
  $S = 'HKLM:\SYSTEM\CurrentControlSet\Services'
  $c = 'Local Policies'
  Test-Reg $c 'Do not require CTRL+ALT+DEL = disabled'          $P 'DisableCAD' 0
  Test-Reg $c 'Dont display last user name'                    $P 'DontDisplayLastUserName' 1
  Test-Reg $c 'UAC enabled'                                    $P 'EnableLUA' 1
  Test-Reg $c 'UAC admin prompt on secure desktop'             $P 'ConsentPromptBehaviorAdmin' 2
  Test-Reg $c 'UAC standard user: prompt for creds secure desktop' $P 'ConsentPromptBehaviorUser' 1
  Test-Reg $c 'UAC secure desktop'                             $P 'PromptOnSecureDesktop' 1
  Test-Reg $c 'UAC detect installers'                          $P 'EnableInstallerDetection' 1
  Test-Reg $c 'UAC virtualization'                             $P 'EnableVirtualization' 1
  Test-Reg $c 'Filter local admin token (remote UAC)'          $P 'LocalAccountTokenFilterPolicy' 0
  Test-Reg $c 'Shutdown without logon disabled'                $P 'ShutdownWithoutLogon' 0
  Test-Reg $c 'Inactivity limit 900s'                          $P 'InactivityTimeoutSecs' 900
  Test-Reg $c 'Restrict anonymous (SAM enum)'                  $L 'RestrictAnonymousSAM' 1
  Test-Reg $c 'Restrict anonymous'                             $L 'RestrictAnonymous' 1
  Test-Reg $c 'Everyone permissions dont apply to anonymous'   $L 'EverybodyIncludesAnonymous' 0
  Test-Reg $c 'Do not store LM hash'                           $L 'NoLMHash' 1
  Test-Reg $c 'LAN Manager auth level = NTLMv2 only'           $L 'LmCompatibilityLevel' 5
  Test-Reg $c 'Limit blank passwords to console'               $L 'LimitBlankPasswordUse' 1
  Test-Reg $c 'Network access: no domain creds storage'        $L 'DisableDomainCreds' 1
  Test-Reg $c 'Network client: always sign'                    "$S\LanmanWorkstation\Parameters" 'RequireSecuritySignature' 1
  Test-Reg $c 'Network client: sign if server agrees'          "$S\LanmanWorkstation\Parameters" 'EnableSecuritySignature' 1
  Test-Reg $c 'Network client: no plaintext SMB password'      "$S\LanmanWorkstation\Parameters" 'EnablePlainTextPassword' 0
  Test-Reg $c 'Network server: always sign'                    "$S\LanmanServer\Parameters" 'RequireSecuritySignature' 1
  Test-Reg $c 'Network server: sign if client agrees'          "$S\LanmanServer\Parameters" 'EnableSecuritySignature' 1
  Test-Reg $c 'Network server: encrypt'                        "$S\LanmanServer\Parameters" 'EncryptData' 1
  Test-Reg $c 'SMB1 server off'                                "$S\LanmanServer\Parameters" 'SMB1' 0
  Test-Reg $c 'SMB1 client driver disabled'                    "$S\mrxsmb10" 'Start' 4
  Test-Reg $c 'Null session pipes none'                        "$S\LanmanServer\Parameters" 'RestrictNullSessAccess' 1
  Test-Reg $c 'Auto disconnect idle SMB sessions'              "$S\LanmanServer\Parameters" 'EnableForcedLogOff' 1
  Test-Reg $c 'Min session security NTLM clients'              "$L\MSV1_0" 'NTLMMinClientSec' 537395200
  Test-Reg $c 'Min session security NTLM servers'              "$L\MSV1_0" 'NTLMMinServerSec' 537395200
  Test-Reg $c 'WDigest cleartext off'                          'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' 'UseLogonCredential' 0
  Test-Reg $c 'Cached logons = 4'                              'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' 'CachedLogonsCount' 4 'String'
  $wl = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
  $autoWas = "$(Get-RegValue $wl 'AutoAdminLogon')"
  Test-Reg $c 'Auto admin logon off'                           $wl 'AutoAdminLogon' 0 'String'
  if ($IsApply -and $autoWas -eq '1' -and "$(Get-RegValue $wl 'AutoAdminLogon')" -eq '0') {
    $who = Get-RegValue $wl 'DefaultUserName'
    Write-Host "WARNING: automatic sign-in was just turned off. Before you restart or leave the PC idle, make sure you know the password for '$who'. To set one: net user `"$who`" *" -ForegroundColor Yellow
    Add-Result $c "Know the password for '$who' before restarting" 'FLAG' 'automatic sign-in is now off'
  }
  # Ctrl+ScrollLock crash key (only reported where an attacker turned it on)
  foreach ($drv in 'kbdhid','i8042prt','hyperkbd') {
    $kp = "HKLM:\SYSTEM\CurrentControlSet\Services\$drv\Parameters"
    if ("$(Get-RegValue $kp 'CrashOnCtrlScroll')" -eq '1') { Test-Reg $c "Ctrl+ScrollLock crash key off ($drv)" $kp 'CrashOnCtrlScroll' 0 }
  }
  Test-Reg $c 'Machine password max age'                       "$S\Netlogon\Parameters" 'MaximumPasswordAge' 30
  Test-Reg $c 'Require signed/sealed secure channel'           "$S\Netlogon\Parameters" 'RequireSignOrSeal' 1
  Test-Reg $c 'Require strong session key'                     "$S\Netlogon\Parameters" 'RequireStrongKey' 1
  Test-Reg $c 'Zerologon enforcement'                          "$S\Netlogon\Parameters" 'FullSecureChannelProtection' 1 'DWord' 'Server'
  Test-Reg $c 'LDAP server signing required'                   "$S\NTDS\Parameters" 'LDAPServerIntegrity' 2 'DWord' 'DC'
  Test-Reg $c 'LDAP channel binding'                           "$S\NTDS\Parameters" 'LdapEnforceChannelBinding' 2 'DWord' 'DC'
  Test-Reg $c 'Machine inactivity / screensaver secure'        'HKCU:\Control Panel\Desktop' 'ScreenSaverIsSecure' 1 'String'
  Test-Reg $c 'Legal notice caption set'                       $P 'LegalNoticeCaption' 'Authorized Use Only' 'String'
  Test-Reg $c 'Legal notice text set'                          $P 'LegalNoticeText' 'Authorized users only. Activity is monitored.' 'String'
  Test-Reg $c 'Smartcard removal lock'                         'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' 'ScRemoveOption' 1 'String'
  Test-Reg $c 'Clear pagefile at shutdown'                     'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management' 'ClearPageFileAtShutdown' 1
  Test-Reg $c 'Protection mode (case-insensitive objects)'     'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' 'ProtectionMode' 1
  Test-Reg $c 'Safe DLL search'                                'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' 'SafeDllSearchMode' 1

  $u = 'Uncategorized OS Settings'
  # AutoPlay / AutoRun
  $ex = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer'
  Test-Reg $u 'AutoRun disabled all drives'    $ex 'NoDriveTypeAutoRun' 255
  Test-Reg $u 'AutoPlay off (policy)'          $ex 'NoAutorun' 1
  Test-Reg $u 'AutoPlay off for non-volume'    'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Explorer' 'NoAutoplayfornonVolume' 1
  Test-Reg $u 'Hide file extensions off'       'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced' 'HideFileExt' 0
  Test-Reg $u 'Show hidden files'              'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced' 'Hidden' 1
  Test-Reg $u 'Show protected OS files'        'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced' 'ShowSuperHidden' 1
  Test-Reg $u 'LLMNR disabled'                 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' 'EnableMulticast' 0
  Test-Reg $u 'mDNS disabled'                  'HKLM:\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters' 'EnableMDNS' 0
  Test-Reg $u 'NetBIOS name release protection' "$S\Netbt\Parameters" 'NoNameReleaseOnDemand' 1
  Test-Reg $u 'IP source routing disabled'     "$S\Tcpip\Parameters" 'DisableIPSourceRouting' 2
  Test-Reg $u 'IPv6 source routing disabled'   "$S\Tcpip6\Parameters" 'DisableIPSourceRouting' 2
  Test-Reg $u 'ICMP redirects off'             "$S\Tcpip\Parameters" 'EnableICMPRedirect' 0
  Test-Reg $u 'SYN attack protect'             "$S\Tcpip\Parameters" 'SynAttackProtect' 1
  Test-Reg $u 'Router discovery off'           "$S\Tcpip\Parameters" 'PerformRouterDiscovery' 0
  Test-Reg $u 'Keep-alive 300000'              "$S\Tcpip\Parameters" 'KeepAliveTime' 300000
  Test-Reg $u 'Windows Error Reporting off'    'HKLM:\SOFTWARE\Microsoft\Windows\Windows Error Reporting' 'Disabled' 1
  Test-Reg $u 'Telemetry minimum'              'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DataCollection' 'AllowTelemetry' 0
  Test-Reg $u 'Camera/Cortana lockscreen off'  'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Personalization' 'NoLockScreenCamera' 1
  Test-Reg $u 'No Online search/Cortana'       'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Windows Search' 'AllowCortana' 0
  Test-Reg $u 'Password reveal button off'     'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CredUI' 'DisablePasswordReveal' 1
  Test-Reg $u 'Enumerate admins on elevation off' 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\CredUI' 'EnumerateAdministrators' 0
  Test-Reg $u 'Installer: no elevated installs' 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer' 'AlwaysInstallElevated' 0
  Test-Reg $u 'Installer: no elevated (HKCU)'  'HKCU:\SOFTWARE\Policies\Microsoft\Windows\Installer' 'AlwaysInstallElevated' 0

  # PrintNightmare
  $pp = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint'
  Test-Reg $u 'PointAndPrint NoWarningNoElevationOnInstall=0' $pp 'NoWarningNoElevationOnInstall' 0
  Test-Reg $u 'PointAndPrint UpdatePromptSettings=0'          $pp 'UpdatePromptSettings' 0
  Test-Reg $u 'PointAndPrint RestrictDriverInstallationToAdministrators' $pp 'RestrictDriverInstallationToAdministrators' 1
  Test-Reg $u 'Disallow inbound remote print (spooler RPC)'   'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers' 'RegisterSpoolerRemoteRpcEndPoint' 2

  # Remote Assistance / RDP / WinRM
  $ts = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
  $tp = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'
  $r = 'Application Security Settings'
  Test-Reg $r 'Remote Assistance disabled'          'HKLM:\SYSTEM\CurrentControlSet\Control\Remote Assistance' 'fAllowToGetHelp' 0
  Test-Reg $r 'Remote Assistance full control off'  'HKLM:\SYSTEM\CurrentControlSet\Control\Remote Assistance' 'fAllowFullControl' 0
  Test-Reg $r 'Remote Assistance solicited off'     $tp 'fAllowToGetHelp' 0
  Test-Reg $r 'RDP NLA required'                    "$ts\WinStations\RDP-Tcp" 'UserAuthentication' 1
  Test-Reg $r 'RDP security layer SSL/TLS'          "$ts\WinStations\RDP-Tcp" 'SecurityLayer' 2
  Test-Reg $r 'RDP encryption High'                 "$ts\WinStations\RDP-Tcp" 'MinEncryptionLevel' 3
  Test-Reg $r 'RDP NLA policy'                      $tp 'UserAuthentication' 1
  Test-Reg $r 'RDP no drive redirection'            $tp 'fDisableCdm' 1
  Test-Reg $r 'RDP always prompt for password'      $tp 'fPromptForPassword' 1
  Test-Reg $r 'RDP idle session limit'              $tp 'MaxIdleTime' 900000
  Test-Reg $r 'RDP disconnected session limit'      $tp 'MaxDisconnectionTime' 60000
  $cur = Get-RegValue $ts 'fDenyTSConnections'
  $rdpOn = ($cur -eq 0)
  if ($rdpOn -and -not $Cfg.AllowRDP) {
    if ($IsApply) { Set-Reg $ts 'fDenyTSConnections' 1; Add-Result $r 'RDP service' 'FIXED' 'disabled (README says not needed)' }
    else { Add-Result $r 'RDP enabled but config AllowRDP=false' 'FAIL' }
  } elseif ($rdpOn) { Add-Result $r 'RDP enabled' 'REVIEW' 'allowed by config - NLA enforced above' }
  else { Add-Result $r 'RDP disabled' 'PASS' }
  $wr = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM'
  Test-Reg $r 'WinRM client no unencrypted'  "$wr\Client" 'AllowUnencryptedTraffic' 0
  Test-Reg $r 'WinRM client no Basic'        "$wr\Client" 'AllowBasic' 0
  Test-Reg $r 'WinRM client no Digest'       "$wr\Client" 'AllowDigest' 0
  Test-Reg $r 'WinRM service no unencrypted' "$wr\Service" 'AllowUnencryptedTraffic' 0
  Test-Reg $r 'WinRM service no Basic'       "$wr\Service" 'AllowBasic' 0
  Test-Reg $r 'WinRM no RunAs creds stored'  "$wr\Service" 'DisableRunAs' 1

  # PowerShell logging
  $ps = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell'
  Test-Reg $r 'PS script block logging'  "$ps\ScriptBlockLogging" 'EnableScriptBlockLogging' 1
  Test-Reg $r 'PS module logging'        "$ps\ModuleLogging" 'EnableModuleLogging' 1
  Set-ModuleLogList "$ps\ModuleLogging\ModuleNames"
  Test-Reg $r 'PS transcription'         "$ps\Transcription" 'EnableTranscripting' 1
  Test-Reg $r 'PS transcription dir'     "$ps\Transcription" 'OutputDirectory' 'C:\PSTranscripts' 'String'
  Test-Reg $r 'PS transcription invocation hdr' "$ps\Transcription" 'EnableInvocationHeader' 1
  Test-Reg $r 'Include cmd line in process creation events' "$P\Audit" 'ProcessCreationIncludeCmdLine_Enabled' 1

  # Browsers (Edge / Chrome policy)
  Test-Reg $r 'Edge SmartScreen'       'HKLM:\SOFTWARE\Policies\Microsoft\Edge' 'SmartScreenEnabled' 1
  Test-Reg $r 'Edge no password save'  'HKLM:\SOFTWARE\Policies\Microsoft\Edge' 'PasswordManagerEnabled' 0
  Test-Reg $r 'Edge block popups'      'HKLM:\SOFTWARE\Policies\Microsoft\Edge' 'DefaultPopupsSetting' 2
  Test-Reg $r 'Edge SmartScreen PUA'   'HKLM:\SOFTWARE\Policies\Microsoft\Edge' 'SmartScreenPuaEnabled' 1
  Test-Reg $r 'Chrome safe browsing'   'HKLM:\SOFTWARE\Policies\Google\Chrome' 'SafeBrowsingProtectionLevel' 1
  Test-Reg $r 'Chrome block popups'    'HKLM:\SOFTWARE\Policies\Google\Chrome' 'DefaultPopupsSetting' 2
  Test-Reg $r 'Chrome no password save' 'HKLM:\SOFTWARE\Policies\Google\Chrome' 'PasswordManagerEnabled' 0

  # Windows Update policy
  $wu = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU'
  $o = 'Operating System Updates'
  Test-Reg $o 'Automatic updates enabled'      $wu 'NoAutoUpdate' 0
  Test-Reg $o 'Auto download and install (4)'  $wu 'AUOptions' 4
  Test-Reg $o 'Install updates daily'          $wu 'ScheduledInstallDay' 0
  Test-Reg $o 'Include recommended updates'    $wu 'IncludeRecommendedUpdates' 1
  Test-Reg $o 'No auto reboot with users'      $wu 'NoAutoRebootWithLoggedOnUsers' 1
  Test-Reg $o 'Microsoft Update for other products' 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Services\7971f918-a847-4430-9279-4a52d1efe18d' 'RegisteredWithAU' 1
  Test-Reg $o 'Dont block updates (DisableWindowsUpdateAccess)' 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate' 'DisableWindowsUpdateAccess' 0
  Test-Reg $o 'No defer quality updates'       'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate' 'DeferQualityUpdates' 0
  Test-Reg $o 'No defer feature updates'       'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate' 'DeferFeatureUpdates' 0
  Clear-UpdatePause
}

# Module logging records nothing unless a module list exists; '*' means every module.
# The value name is literally '*', so write it with New-ItemProperty.
function Set-ModuleLogList($Path) {
  $c = 'Application Security Settings'
  $old = Get-RegValue $Path '*'
  if ($old -eq '*') { Add-Result $c 'PS module logging list (*)' 'PASS'; return }
  if (-not $IsApply) { Add-Result $c 'PS module logging list (*)' 'FAIL' 'no module list, so nothing is logged'; return }
  [void]$script:UndoLog.Add([pscustomobject]@{ Kind = 'reg'; Path = $Path; Name = '*'; Old = $old; Type = 'String'; Existed = ($null -ne $old) })
  if (-not (Test-Path $Path)) { New-Item -Path $Path -Force | Out-Null }
  New-ItemProperty -Path $Path -Name '*' -Value '*' -PropertyType String -Force | Out-Null
  Add-Result $c 'PS module logging list (*)' 'FIXED' 'all modules'
}

function Clear-UpdatePause {
  $o = 'Operating System Updates'
  $ux = 'HKLM:\SOFTWARE\Microsoft\WindowsUpdate\UX\Settings'
  $pol = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate'
  $items = @(
    foreach ($n in 'PauseUpdatesStartTime','PauseUpdatesExpiryTime','PauseFeatureUpdatesStartTime','PauseFeatureUpdatesEndTime','PauseQualityUpdatesStartTime','PauseQualityUpdatesEndTime') { @{ P = $ux; N = $n } }
    foreach ($n in 'PauseFeatureUpdates','PauseFeatureUpdatesStartTime','PauseQualityUpdates','PauseQualityUpdatesStartTime') { @{ P = $pol; N = $n } }
  )
  $hit = 0
  foreach ($i in $items) {
    $v = Get-RegValue $i.P $i.N
    if ($null -eq $v -or "$v" -eq '' -or "$v" -eq '0') { continue }
    $hit++
    if ($IsApply) {
      $type = if ($v -is [int]) { 'DWord' } else { 'String' }
      [void]$script:UndoLog.Add([pscustomobject]@{ Kind = 'reg'; Path = $i.P; Name = $i.N; Old = $v; Type = $type; Existed = $true })
      Remove-ItemProperty -Path $i.P -Name $i.N -ErrorAction SilentlyContinue
      Add-Result $o "Update pause $($i.N)" 'FIXED' "removed ($v)"
    } else { Add-Result $o "Update pause $($i.N)" 'FAIL' "updates paused ($v)" }
  }
  if (-not $hit) { Add-Result $o 'Updates not paused' 'PASS' }
}

# ---------------------------------------------------------------- 6. server TLS / SSL
function Invoke-ServerTLS {
  if (-not $IsServer) { return }
  $c = 'Application Security Settings'
  $b = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols'
  foreach ($proto in 'SSL 2.0','SSL 3.0','TLS 1.0','TLS 1.1') {
    foreach ($side in 'Server','Client') {
      Test-Reg $c "$proto $side disabled" "$b\$proto\$side" 'Enabled' 0
      Test-Reg $c "$proto $side DisabledByDefault" "$b\$proto\$side" 'DisabledByDefault' 1
    }
  }
  foreach ($proto in 'TLS 1.2') { foreach ($side in 'Server','Client') {
    Test-Reg $c "$proto $side enabled" "$b\$proto\$side" 'Enabled' 1
    Test-Reg $c "$proto $side DisabledByDefault=0" "$b\$proto\$side" 'DisabledByDefault' 0 } }
  Add-Result $c 'TLS changes' 'REVIEW' 'reboot required; confirm the scored app does not need TLS 1.0/1.1'
}

# ---------------------------------------------------------------- 7. defender / firewall / features
function Invoke-DefenderFirewall {
  $c = 'Defensive Countermeasures'
  $mp = $null
  if (Get-Command Get-MpPreference -ErrorAction SilentlyContinue) { try { $mp = Get-MpPreference -ErrorAction Stop } catch { } }
  if ($mp) {
    $pairs = @(
      @{N='RealTime protection';   Test={ -not $mp.DisableRealtimeMonitoring };       Fix={ Set-MpPreference -DisableRealtimeMonitoring $false } },
      @{N='Behavior monitoring';   Test={ -not $mp.DisableBehaviorMonitoring };       Fix={ Set-MpPreference -DisableBehaviorMonitoring $false } },
      @{N='IOAV scanning';         Test={ -not $mp.DisableIOAVProtection };           Fix={ Set-MpPreference -DisableIOAVProtection $false } },
      @{N='Script scanning';       Test={ -not $mp.DisableScriptScanning };           Fix={ Set-MpPreference -DisableScriptScanning $false } },
      @{N='Archive scanning';      Test={ -not $mp.DisableArchiveScanning };          Fix={ Set-MpPreference -DisableArchiveScanning $false } },
      @{N='Email scanning';        Test={ -not $mp.DisableEmailScanning };            Fix={ Set-MpPreference -DisableEmailScanning $false } },
      @{N='Removable drive scan';  Test={ -not $mp.DisableRemovableDriveScanning };   Fix={ Set-MpPreference -DisableRemovableDriveScanning $false } },
      @{N='PUA protection';        Test={ $mp.PUAProtection -eq 1 };                  Fix={ Set-MpPreference -PUAProtection Enabled } },
      @{N='Cloud (MAPS) advanced'; Test={ $mp.MAPSReporting -eq 2 };                  Fix={ Set-MpPreference -MAPSReporting Advanced } },
      @{N='Cloud block level';     Test={ $mp.CloudBlockLevel -ge 2 };                Fix={ Set-MpPreference -CloudBlockLevel High } },
      @{N='Sample submission';     Test={ $mp.SubmitSamplesConsent -ne 2 };           Fix={ Set-MpPreference -SubmitSamplesConsent SendSafeSamples } },
      @{N='Network protection';    Test={ $mp.EnableNetworkProtection -eq 1 };        Fix={ Set-MpPreference -EnableNetworkProtection Enabled } },
      @{N='Scan after signature update'; Test={ -not $mp.DisableCatchupFullScan };    Fix={ Set-MpPreference -DisableCatchupFullScan $false } }
    )
    foreach ($p in $pairs) {
      if (& $p.Test) { Add-Result $c "Defender: $($p.N)" 'PASS' }
      elseif ($IsApply) { try { & $p.Fix; Add-Result $c "Defender: $($p.N)" 'FIXED' } catch { Add-Result $c "Defender: $($p.N)" 'FAIL' "$_" } }
      else { Add-Result $c "Defender: $($p.N)" 'FAIL' }
    }
    # Exclusions - big scoring item
    foreach ($kind in 'ExclusionPath','ExclusionExtension','ExclusionProcess') {
      $items = @($mp.$kind)
      if ($items.Count -gt 0 -and $items[0]) {
        foreach ($i in $items) {
          # never remove the exclusion that protects the scoring engine
          if ("$i" -match 'aeacus|CyberPatriot|CSSClient') { Add-Result $c "Defender $kind" 'REVIEW' "scoring engine, left alone: $i"; continue }
          if ($IsApply) {
            switch ($kind) {
              'ExclusionPath'      { Remove-MpPreference -ExclusionPath $i }
              'ExclusionExtension' { Remove-MpPreference -ExclusionExtension $i }
              'ExclusionProcess'   { Remove-MpPreference -ExclusionProcess $i }
            }
            Add-Result $c "Defender $kind" 'FIXED' "removed: $i"
          } else { Add-Result $c "Defender $kind" 'FAIL' "exclusion present: $i" }
        }
      } else { Add-Result $c "Defender $kind" 'PASS' 'none' }
    }
    Test-Reg $c 'Defender policy: DisableAntiSpyware not set' 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender' 'DisableAntiSpyware' 0
    Test-Reg $c 'Defender tamper/real-time policy'            'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection' 'DisableRealtimeMonitoring' 0
    if ($IsApply) { try { Update-MpSignature -ErrorAction Stop; Add-Result $c 'Defender signatures' 'FIXED' 'updated' } catch { Add-Result $c 'Defender signatures' 'REVIEW' 'update failed (offline?)' } }
    Add-Result $c 'Defender full scan' 'REVIEW' 'run: Start-MpScan -ScanType FullScan (finds malware that is a scored item)'
  } else { Add-Result $c 'Windows Defender settings' 'REVIEW' 'could not be read (service stopped, third-party AV, or cmdlets missing) - check Windows Security by hand' }

  # Firewall (attackers often stop or disable the service itself)
  $fwSvc = Get-Service MpsSvc -ErrorAction SilentlyContinue
  if ($fwSvc -and $fwSvc.Status -ne 'Running') {
    if ($IsApply) {
      try {
        foreach ($n in 'BFE','MpsSvc') { Set-Reg "HKLM:\SYSTEM\CurrentControlSet\Services\$n" 'Start' 2 'DWord' }
        Start-Service MpsSvc -ErrorAction Stop
        Add-Result $c 'Firewall service' 'FIXED' 'started, set to Automatic'
      } catch { Add-Result $c 'Firewall service' 'FLAG' 'set to Automatic but not started: restart the PC, then run Apply again' }
    } else { Add-Result $c 'Firewall service' 'FAIL' "is $($fwSvc.Status), want Running" }
  }
  $profiles = @()
  try { $profiles = @(Get-NetFirewallProfile -ErrorAction Stop) }
  catch { Add-Result $c 'Firewall profiles' 'FLAG' 'could not be read (firewall service not running): start it, or restart and run again' }
  foreach ($prof in $profiles) {
    $ok = ($prof.Enabled -eq 'True' -and $prof.DefaultInboundAction -eq 'Block')
    if ($ok) { Add-Result $c "Firewall $($prof.Name)" 'PASS' }
    elseif ($IsApply) {
      Set-NetFirewallProfile -Name $prof.Name -Enabled True -DefaultInboundAction Block -DefaultOutboundAction Allow -NotifyOnListen True -LogAllowed True -LogBlocked True -LogMaxSizeKilobytes 16384
      Add-Result $c "Firewall $($prof.Name)" 'FIXED' 'enabled, inbound blocked, logging on'
    } else { Add-Result $c "Firewall $($prof.Name)" 'FAIL' "enabled=$($prof.Enabled) inbound=$($prof.DefaultInboundAction)" }
  }
  $risky = @(Get-NetFirewallRule -Enabled True -Direction Inbound -Action Allow -ErrorAction SilentlyContinue |
    Where-Object { $_.DisplayName -match 'Telnet|FTP|Remote Desktop|VNC|SSH|TFTP|NetBIOS|File and Printer|Remote Assistance|Windows Remote Management|SNMP' } | Select-Object -ExpandProperty DisplayName -Unique)
  if ($risky.Count) { Add-Result $c 'Inbound allow rules to review' 'REVIEW' ($risky -join '; ') }
  Add-Result $c 'Windows Update' 'REVIEW' 'also run: usoclient StartInteractiveScan / Settings > Windows Update > Check; install everything'
}

function Invoke-Features {
  $c = 'Application Security Settings'
  try { $smb = Get-SmbServerConfiguration -ErrorAction Stop; if (-not $smb) { throw 'no data' }
    if ($smb.EnableSMB1Protocol) { if ($IsApply) { Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force; Add-Result $c 'SMB1 server' 'FIXED' } else { Add-Result $c 'SMB1 server enabled' 'FAIL' } } else { Add-Result $c 'SMB1 server' 'PASS' }
    foreach ($pair in @(@('RequireSecuritySignature',$true),@('EnableSecuritySignature',$true),@('RejectUnencryptedAccess',$true),@('EncryptData',$true),@('RestrictNamedPipeAccessViaQuic',$true))) {
      if ($smb.PSObject.Properties.Name -contains $pair[0]) {
        if ($smb.($pair[0]) -eq $pair[1]) { Add-Result $c "SMB $($pair[0])" 'PASS' }
        elseif ($IsApply) { try { $sp = @{ $pair[0] = $pair[1] }; Set-SmbServerConfiguration @sp -Force -ErrorAction Stop; Add-Result $c "SMB $($pair[0])" 'FIXED' } catch { Add-Result $c "SMB $($pair[0])" 'FAIL' "$_" } }
        else { Add-Result $c "SMB $($pair[0])" 'FAIL' }
      }
    }
  } catch { Add-Result $c 'SMB server configuration' 'REVIEW' "could not read ($($_.Exception.Message)); registry SMB checks above still apply" }
  $badFeatures = @('SMB1Protocol','TelnetClient','TFTP','SimpleTCP','TelnetServer','WCF-TCP-PortSharing45','MicrosoftWindowsPowerShellV2Root','MicrosoftWindowsPowerShellV2','Internet-Explorer-Optional-amd64')
  if ($IsServer) {
    $serverBad = 'Telnet-Client','TFTP-Client','SMB1Protocol','FS-SMB1','SNMP-Service','Simple-TCPIP','RSAT-SNMP','PowerShell-V2','Web-Ftp-Server','Web-Telnet'
    foreach ($f in $serverBad) {
      $ft = Get-WindowsFeature -Name $f -ErrorAction SilentlyContinue
      if ($ft -and $ft.Installed) {
        if ($f -eq 'Web-Ftp-Server' -and $Cfg.IsFTPRequired) { Add-Result $c "Feature $f" 'REVIEW' 'installed, README requires FTP'; continue }
        if ($IsApply) { Uninstall-WindowsFeature -Name $f -ErrorAction SilentlyContinue | Out-Null; Add-Result $c "Feature $f" 'FIXED' 'removed' } else { Add-Result $c "Feature $f installed" 'FAIL' }
      }
    }
    $iis = Get-WindowsFeature Web-Server -ErrorAction SilentlyContinue
    if ($iis -and $iis.Installed) { Add-Result $c 'IIS installed' 'REVIEW' 'see IIS checks below' }
  } else {
    foreach ($f in $badFeatures) {
      $ft = Get-WindowsOptionalFeature -Online -FeatureName $f -ErrorAction SilentlyContinue
      if ($ft -and $ft.State -eq 'Enabled') {
        if ($IsApply) { Disable-WindowsOptionalFeature -Online -FeatureName $f -NoRestart -ErrorAction SilentlyContinue | Out-Null; Add-Result $c "Feature $f" 'FIXED' 'disabled' } else { Add-Result $c "Feature $f enabled" 'FAIL' }
      }
    }
  }
}

# ---------------------------------------------------------------- 8. services
function Invoke-Services {
  $c = 'Service Auditing'
  $disable = @('TlntSvr','RemoteRegistry','SNMP','SNMPTRAP','SSDPSRV','upnphost','Browser','simptcp','RemoteAccess','RpcLocator','lltdsvc','XblAuthManager','XblGameSave','XboxNetApiSvc','XboxGipSvc','irmon','Tapisrv','ssh-agent','sshd','TermService_none','Fax','MapsBroker','lfsvc','SharedAccess','PNRPsvc','p2psvc','p2pimsvc','FTPSVC','MSFTPSVC','W3SVC','WMSvc','WebClient','NetTcpPortSharing','NfsService','vmicvss_none','wercplsupport','DiagTrack','dmwappushservice','RetailDemo','icssvc','SessionEnv_none','UmRdpService_none','Spooler','bthserv','BTAGService','BluetoothUserService','CDPSvc_none','WMPNetworkSvc','LanmanServer_none','Messenger','Alerter','ClipSrv','NetDDE','NetDDEdsdm','TrkWks_none','SCardSvr','ScDeviceEnum','SCPolicySvc','Netlogon_none','AJRouter','ALG','PhoneSvc','WpcMonSvc','SEMgrSvc','CscService','wisvc','ftpsvc')
  $dcKeep = 'NTDS','DNS','Kdc','Netlogon','DFSR','NtFrs','W32Time','ADWS','IsmServ','LanmanServer','LanmanWorkstation','DHCPServer','Spooler_none'
  foreach ($name in ($disable | Select-Object -Unique)) {
    if ($name -like '*_none') { continue }
    $svc = Get-CimInstance Win32_Service -Filter "Name='$name'" -ErrorAction SilentlyContinue
    if (-not $svc) { continue }
    if ($Cfg.CriticalServices -contains $name) { Add-Result $c "Service $name" 'REVIEW' "$($svc.StartMode)/$($svc.State) - README critical, kept"; continue }
    if ($IsDC -and $dcKeep -contains $name) { continue }
    if ($name -in 'W3SVC','WMSvc' -and $Cfg.IsWebRequired) { Add-Result $c "Service $name" 'REVIEW' 'web required by config'; continue }
    if ($name -in 'FTPSVC','MSFTPSVC','ftpsvc' -and $Cfg.IsFTPRequired) { Add-Result $c "Service $name" 'REVIEW' 'ftp required by config'; continue }
    if ($name -eq 'Spooler' -and $IsDC) { }
    if ($svc.StartMode -eq 'Disabled' -and $svc.State -ne 'Running') { Add-Result $c "Service $name" 'PASS' 'disabled'; continue }
    if ($IsApply) {
      [void]$script:UndoLog.Add([pscustomobject]@{ Kind='service'; Path=''; Name=$name; Old=$svc.StartMode; Type=''; Existed=$true })
      Stop-Service -Name $name -Force -ErrorAction SilentlyContinue
      Set-Service -Name $name -StartupType Disabled -ErrorAction SilentlyContinue
      Add-Result $c "Service $name" 'FIXED' "was $($svc.StartMode)/$($svc.State), now disabled"
    } else { Add-Result $c "Service $name" 'FAIL' "$($svc.StartMode)/$($svc.State) - disable unless README needs it" }
  }
  # services that should be running
  foreach ($name in 'EventLog','mpssvc','WinDefend','wuauserv','Winmgmt','BFE') {
    $svc = Get-Service $name -ErrorAction SilentlyContinue
    if ($svc) {
      if ($svc.Status -eq 'Running') { Add-Result $c "Service $name running" 'PASS' }
      elseif ($IsApply) { Set-Service $name -StartupType Automatic -ErrorAction SilentlyContinue; Start-Service $name -ErrorAction SilentlyContinue; Add-Result $c "Service $name" 'FIXED' 'started' }
      else { Add-Result $c "Service $name not running" 'FAIL' }
    }
  }
  # Non-Microsoft auto-start services, unquoted paths
  $third = Get-CimInstance Win32_Service | Where-Object { $_.StartMode -eq 'Auto' -and $_.PathName -notmatch 'Windows|Microsoft|svchost|System32' }
  foreach ($s in $third) { Add-Result $c "Auto-start non-MS service $($s.Name)" 'REVIEW' "$($s.PathName) [$($s.State)]" }
  $unq = Get-CimInstance Win32_Service | Where-Object { $_.PathName -and $_.PathName -notmatch '^"' -and $_.PathName -match '\s' -and $_.PathName -match '^[A-Za-z]:\\.* .*\.exe' -and $_.PathName -notmatch '^[A-Za-z]:\\Windows' }
  foreach ($s in $unq) { Add-Result $c "Unquoted service path $($s.Name)" 'FLAG' $s.PathName }
}

# ---------------------------------------------------------------- 9. shares
function Invoke-Shares {
  $c = 'Application Security Settings'
  $defaults = 'ADMIN$','C$','IPC$','NETLOGON','SYSVOL','print$'
  $drive = '^[A-Z]\$$'
  foreach ($s in Get-SmbShare -ErrorAction SilentlyContinue) {
    if ($defaults -contains $s.Name -or $s.Name -match $drive) { continue }
    $acc = (Get-SmbShareAccess $s.Name -ErrorAction SilentlyContinue | ForEach-Object { "$($_.AccountName):$($_.AccessRight)" }) -join '; '
    $hidden = if ($s.Name.EndsWith('$')) { ' [HIDDEN]' } else { '' }
    Add-Result $c "Share $($s.Name)$hidden" 'FLAG' "$($s.Path) | $acc (flag only; remove with Remove-SmbShare if not in README)"
    if ($acc -match 'Everyone:(Full|Change)') { Add-Result $c "Share $($s.Name) permissions" 'FAIL' 'Everyone has Full/Change - restrict (Revoke-SmbShareAccess)' }
  }
}

# ---------------------------------------------------------------- 10. IIS / FTP / DNS / DHCP
function Invoke-ServerRoles {
  if (-not $IsServer) { return }
  $c = 'Application Security Settings'
  if (Get-Module -ListAvailable WebAdministration) {
    Import-Module WebAdministration
    foreach ($site in Get-Website) {
      $db = (Get-WebConfigurationProperty -Filter /system.webServer/directoryBrowse -PSPath "IIS:\Sites\$($site.Name)" -Name enabled).Value
      if ($db) { if ($IsApply) { Set-WebConfigurationProperty -Filter /system.webServer/directoryBrowse -PSPath "IIS:\Sites\$($site.Name)" -Name enabled -Value $false; Add-Result $c "IIS $($site.Name) directory browsing" 'FIXED' } else { Add-Result $c "IIS $($site.Name) directory browsing ON" 'FAIL' } }
      else { Add-Result $c "IIS $($site.Name) directory browsing off" 'PASS' }
      Add-Result $c "IIS site $($site.Name)" 'REVIEW' "$($site.PhysicalPath) bindings: $($site.bindings.Collection.bindingInformation -join ',')"
      $anon = (Get-WebConfigurationProperty -Filter /system.webServer/security/authentication/anonymousAuthentication -PSPath "IIS:\Sites\$($site.Name)" -Name enabled).Value
      if ($anon) { Add-Result $c "IIS $($site.Name) anonymous auth" 'REVIEW' 'enabled - fine for public sites' }
    }
    foreach ($ft in Get-WebConfiguration "//*[@enabled]" -ErrorAction SilentlyContinue | Where-Object { $_.ItemXPath -match 'ftpServer.*(anonymousAuthentication)' }) { Add-Result $c 'IIS FTP anonymous' 'REVIEW' $ft.ItemXPath }
    $web = Get-ChildItem 'C:\inetpub' -Recurse -Include *.aspx,*.asp,*.php,*.ashx,*.cshtml,*.jsp,*.config -ErrorAction SilentlyContinue | Where-Object { $_.Name -ne 'web.config' -or $true }
    foreach ($w in ($web | Sort-Object LastWriteTime -Descending | Select-Object -First 40)) { Add-Result $c "Web file $($w.Name)" 'REVIEW' "$($w.FullName) ($($w.LastWriteTime)) - look for web shells" }
  }
  if (Get-Command Get-DnsServerZone -ErrorAction SilentlyContinue) {
    try { foreach ($z in Get-DnsServerZone -ErrorAction Stop | Where-Object { -not $_.IsAutoCreated }) {
      $sec = $z.DynamicUpdate; $zt = $z.ZoneTransferType
      if ($sec -eq 'NonsecureAndSecure') { if ($IsApply) { Set-DnsServerPrimaryZone -Name $z.ZoneName -DynamicUpdate Secure -ErrorAction SilentlyContinue; Add-Result $c "DNS zone $($z.ZoneName) dynamic update" 'FIXED' 'Secure only' } else { Add-Result $c "DNS zone $($z.ZoneName) allows nonsecure updates" 'FAIL' } }
      if ($zt -eq 'Any') { if ($IsApply) { Set-DnsServerPrimaryZone -Name $z.ZoneName -SecureSecondaries NoTransfer -ErrorAction SilentlyContinue; Add-Result $c "DNS zone $($z.ZoneName) transfer" 'FIXED' 'NoTransfer' } else { Add-Result $c "DNS zone $($z.ZoneName) allows transfer to any" 'FAIL' } }
    } } catch {}
  }
  if (Get-Command Get-DhcpServerv4Scope -ErrorAction SilentlyContinue) { try { Get-DhcpServerv4Scope -ErrorAction Stop | ForEach-Object { Add-Result $c "DHCP scope $($_.ScopeId)" 'REVIEW' "$($_.Name) $($_.State)" } } catch {} }
  if ($IsDC -and (Get-Command Get-GPO -ErrorAction SilentlyContinue)) {
    try { Get-GPO -All | ForEach-Object { Add-Result 'Uncategorized OS Settings' "GPO $($_.DisplayName)" 'REVIEW' "status=$($_.GpoStatus) modified=$($_.ModificationTime) (check for malicious/unneeded GPOs)" } } catch {}
    Add-Result $c 'Domain Controller' 'REVIEW' 'Also edit Default Domain Policy + Default Domain Controllers Policy (gpmc.msc); registry values above are local only - re-run gpupdate /force and check they were not overridden'
  }
}

# ---------------------------------------------------------------- 10b. Server 2022 extras (IIS/FTP/DNS hardening, event logs, CVE mitigations)
function Invoke-ServerExtras {
  $c = 'Application Security Settings'
  $S = 'HKLM:\SYSTEM\CurrentControlSet\Services'
  Test-Reg $c 'SMBv3 compression off (CVE-2020-0796)'  "$S\LanmanServer\Parameters" 'DisableCompression' 1
  Test-Reg $c 'No insecure guest SMB logons'            'HKLM:\SOFTWARE\Policies\Microsoft\Windows\LanmanWorkstation' 'AllowInsecureGuestAuth' 0
  Test-Reg $c 'Restrict remote SAM calls'               'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'restrictremotesam' 'O:BAG:BAD:(A;;RC;;;BA)' 'String'
  Test-Reg $c 'WPAD disabled'                           'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\WinHttp' 'DisableWpad' 1
  Test-Reg $c 'Print spooler remote RPC off'            'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers' 'RegisterSpoolerRemoteRpcEndPoint' 2
  Test-Reg $c 'Disable Windows Installer for non-admins elevation' 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer' 'DisableMSI' 0
  Test-Reg $c 'Disable Internet Explorer scripted windows ' 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\Internet Settings' 'DisableEnclosureDownload' 1
  # Event log sizes
  foreach ($log in @(@('Security',1048576),@('System',262144),@('Application',262144))) {
    $cur = (Get-WinEvent -ListLog $log[0]).MaximumSizeInBytes
    if ($cur -ge ($log[1]*1024)) { Add-Result 'Local Policies' "Event log $($log[0]) size" 'PASS' }
    elseif ($IsApply) { wevtutil sl $log[0] /ms:$($log[1]*1024); Add-Result 'Local Policies' "Event log $($log[0]) size" 'FIXED' "$([int]($log[1]/1024)) MB" }
    else { Add-Result 'Local Policies' "Event log $($log[0]) too small" 'FAIL' "$([int]($cur/1MB)) MB" }
  }
  # IIS
  if (Get-Module -ListAvailable WebAdministration) {
    Import-Module WebAdministration
    foreach ($site in Get-Website) {
      $n = $site.Name; $ps = "IIS:\Sites\$n"
      $isFtp = ($site.bindings.Collection | Where-Object { $_.protocol -eq 'ftp' })
      if ($isFtp) {
        $f = "system.applicationHost/sites/site[@name='$n']/ftpServer/security/authentication"
        $anon = (Get-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Filter "$f/anonymousAuthentication" -Name enabled -ErrorAction SilentlyContinue).Value
        if ($anon) {
          if ($IsApply) { Set-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Filter "$f/anonymousAuthentication" -Name enabled -Value $false; Add-Result $c "FTP $n anonymous auth" 'FIXED' 'disabled' }
          else { Add-Result $c "FTP $n anonymous auth ON" 'FAIL' }
        } else { Add-Result $c "FTP $n anonymous auth" 'PASS' }
        $ssl = (Get-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Filter "system.applicationHost/sites/site[@name='$n']/ftpServer/security/ssl" -Name controlChannelPolicy -ErrorAction SilentlyContinue)
        Add-Result $c "FTP $n SSL policy" 'REVIEW' "controlChannelPolicy=$ssl (SslRequire = best, if clients support it)"
        Add-Result $c "FTP $n root" 'REVIEW' $site.physicalPath
        if ($Cfg.IsFTPRequired -eq $false) { Add-Result $c "FTP site $n" 'FLAG' 'FTP site exists; README says required? if not, stop site / disable FTPSVC' }
        continue
      }
      # WebDAV / dir browse / server header
      $dav = Get-WindowsFeature Web-DAV-Publishing -ErrorAction SilentlyContinue
      if ($dav -and $dav.Installed) { if ($IsApply) { Uninstall-WindowsFeature Web-DAV-Publishing | Out-Null; Add-Result $c 'IIS WebDAV' 'FIXED' 'removed' } else { Add-Result $c 'IIS WebDAV installed' 'FAIL' } }
      $rf = (Get-WebConfigurationProperty -PSPath $ps -Filter /system.webServer/security/requestFiltering -Name removeServerHeader -ErrorAction SilentlyContinue)
      if ($rf -eq $true -or ($rf -and $rf.Value)) { Add-Result $c "IIS $n server header hidden" 'PASS' }
      elseif ($IsApply) { Set-WebConfigurationProperty -PSPath $ps -Filter /system.webServer/security/requestFiltering -Name removeServerHeader -Value $true -ErrorAction SilentlyContinue; Add-Result $c "IIS $n server header" 'FIXED' 'removed' }
      else { Add-Result $c "IIS $n server header exposed" 'FAIL' }
      $ex = (Get-WebConfigurationProperty -PSPath $ps -Filter /system.web/customErrors -Name mode -ErrorAction SilentlyContinue)
      Add-Result $c "IIS $n customErrors" 'REVIEW' "mode=$ex (want RemoteOnly/On)"
      $pool = (Get-ItemProperty "IIS:\AppPools\$($site.applicationPool)" -ErrorAction SilentlyContinue).processModel.identityType
      Add-Result $c "IIS $n app pool identity" 'REVIEW' "$($site.applicationPool): $pool (want ApplicationPoolIdentity, not LocalSystem/admin)"
      $acl = (Get-Acl $site.physicalPath -ErrorAction SilentlyContinue).Access | Where-Object { $_.IdentityReference -match 'Everyone|Users|IUSR|Authenticated' -and $_.FileSystemRights -match 'Write|Modify|FullControl' }
      foreach ($a in $acl) { Add-Result $c "IIS $n webroot write access" 'FLAG' "$($a.IdentityReference) $($a.FileSystemRights) on $($site.physicalPath)" }
    }
    $def = Get-Website | Where-Object { $_.Name -eq 'Default Web Site' }
    if ($def -and -not $Cfg.IsWebRequired) { Add-Result $c 'IIS Default Web Site' 'REVIEW' 'present; stop if README does not need it' }
    foreach ($ft in 'Web-Dir-Browsing','Web-CGI','Web-ISAPI-Ext','Web-Server-Side-Includes','Web-Telnet') {
      $f = Get-WindowsFeature $ft -ErrorAction SilentlyContinue
      if ($f -and $f.Installed) { Add-Result $c "IIS feature $ft installed" 'REVIEW' 'remove if not needed (Uninstall-WindowsFeature)' }
    }
  }
  # DNS server
  if (Get-Command Get-DnsServer -ErrorAction SilentlyContinue) {
    try {
      $cache = Get-DnsServerCache -ErrorAction Stop
      if ($cache.LockingPercent -lt 100) { if ($IsApply) { Set-DnsServerCache -LockingPercent 100; Add-Result $c 'DNS cache locking' 'FIXED' '100%' } else { Add-Result $c 'DNS cache locking < 100' 'FAIL' } } else { Add-Result $c 'DNS cache locking' 'PASS' }
      $rec = Get-DnsServerRecursion
      if ($rec.Enable) { Add-Result $c 'DNS recursion enabled' 'REVIEW' 'disable if this server is not a resolver for clients: Set-DnsServerRecursion -Enable $false' }
      $fw = Get-DnsServerForwarder -ErrorAction SilentlyContinue
      Add-Result $c 'DNS forwarders' 'REVIEW' (($fw.IPAddress | ForEach-Object { $_.ToString() }) -join ', ')
      $diag = Get-DnsServerDiagnostics
      if (-not $diag.EventLogLevel -or $diag.EventLogLevel -lt 4) { if ($IsApply) { Set-DnsServerDiagnostics -EventLogLevel 4 | Out-Null } }
    } catch { Add-Result $c 'DNS server checks' 'REVIEW' "$($_.Exception.Message)" }
  }
  # Certificates / RDP / remote management exposure summary
  Add-Result $c 'Open remote surfaces' 'REVIEW' ('RDP fDeny=' + (Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' 'fDenyTSConnections') + ' WinRM=' + (Get-Service WinRM -ErrorAction SilentlyContinue).Status)
  # Local Security Authority / Windows Defender features on Server
  $wd = Get-WindowsFeature Windows-Defender -ErrorAction SilentlyContinue
  if ($wd -and -not $wd.Installed) { Add-Result 'Defensive Countermeasures' 'Windows Defender feature not installed' 'REVIEW' 'Install-WindowsFeature Windows-Defender' }
}
# ---------------------------------------------------------------- 11. hunting
# Properly signed by a big vendor = part of an installed program, not a planted file.
function Test-CPVendorFile($Path) {
  $sig = Get-AuthenticodeSignature -LiteralPath $Path -ErrorAction SilentlyContinue
  return [bool]($sig -and "$($sig.Status)" -eq 'Valid' -and $sig.SignerCertificate.Subject -match 'O="?(Microsoft Corporation|Mozilla Corporation|Google LLC|Oracle|VMware|Broadcom)')
}

# Startup entries and tasks that every clean machine has. Name, arguments AND signature must all fit,
# so a fake with the same name (or cmd / powershell running something) is still asked about.
function Test-CPHarmless($Command) {
  $c = [Environment]::ExpandEnvironmentVariables("$Command").Trim()
  if ($c -notmatch '^"?(?<exe>[^"]+?\.exe)"?(?<args>\s.*)?$') { return $false }
  $exe = $Matches.exe; $rest = "$($Matches.args)".Trim()
  $ok = switch (Split-Path $exe -Leaf) {
    'SecurityHealthSystray.exe'     { -not $rest }
    'VBoxTray.exe'                  { -not $rest }
    'vmtoolsd.exe'                  { $rest -eq '-n vmusr' }
    'OneDrive.exe'                  { $rest -eq '/background' }
    'OneDriveStandaloneUpdater.exe' { $rest -eq '' -or $rest -eq '/reporting' }
    'MicrosoftEdgeUpdate.exe'       { $rest -match '^/(c|ua)\b' }
    'updater.exe'                   { $exe -match '\\Google\\GoogleUpdater\\' }
    'firefox.exe'                   { $rest -match '--backgroundtask backgroundupdate$' }
    'explorer.exe'                  { $rest -eq '/NOUACCHECK' }
    default                         { $false }
  }
  return [bool]($ok -and (Test-CPVendorFile $exe))
}

# Hacking / remote-control tools that are just a file in a folder (never installed).
function Find-PortableTools($Root, $Exclude) {
  $rx = '^((nc|nc64|john|cain|rat)\.exe|(ncat|netcat|mimikatz|psexec|hashcat|sharphound|bloodhound|nmap|zenmap|wireshark|burp|metasploit|angry ?ip|ipscan|advanced_ip|hfs|tightvnc|teamviewer|anydesk|utorrent|bittorrent|keylog|lazagne|procdump|netscan|cheat ?engine|brutus|ophcrack)[^\\]*\.(exe|ps1|bat|cmd|vbs|jar|zip|7z|rar|msi))$'
  $skipTop = 'Windows','Program Files','Program Files (x86)','$Recycle.Bin','System Volume Information','Recovery','CPQuarantine'
  $ex = @($Exclude | Where-Object { $_ } | ForEach-Object { $_.TrimEnd('\') + '\' })
  $hits = @()
  foreach ($item in Get-ChildItem -LiteralPath $Root -Force -ErrorAction SilentlyContinue) {
    if ($item.PSIsContainer) {
      if ($skipTop -contains $item.Name -or ($item.Attributes -match 'ReparsePoint')) { continue }
      $hits += @(Get-ChildItem -LiteralPath $item.FullName -Recurse -Force -File -ErrorAction SilentlyContinue | Where-Object { $_.Name -match $rx })
    } elseif ($item.Name -match $rx) { $hits += $item }
  }
  # common drop spots inside Windows
  foreach ($d in 'Windows','Windows\System32','Windows\SysWOW64') {
    $p = Join-Path $Root $d
    if (Test-Path -LiteralPath $p) { $hits += @(Get-ChildItem -LiteralPath $p -Force -File -ErrorAction SilentlyContinue | Where-Object { $_.Name -match $rx }) }
  }
  $t = Join-Path $Root 'Windows\Temp'
  if (Test-Path -LiteralPath $t) { $hits += @(Get-ChildItem -LiteralPath $t -Recurse -Force -File -ErrorAction SilentlyContinue | Where-Object { $_.Name -match $rx }) }
  $hits | Where-Object { $f = $_.FullName; -not ($ex | Where-Object { $f.StartsWith($_, [StringComparison]::OrdinalIgnoreCase) }) }
}

function Invoke-Hunting {
  $c = 'Policy Violation'
  # hosts file
  $hosts = Get-Content "$env:windir\System32\drivers\etc\hosts" -ErrorAction SilentlyContinue | Where-Object { $_ -and $_ -notmatch '^\s*#' }
  foreach ($h in $hosts) { Add-Result 'Uncategorized OS Settings' 'hosts file entry' 'FLAG' $h }
  # startup / run keys
  foreach ($k in 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run','HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run','HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run','HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce') {
    $it = Get-ItemProperty $k -ErrorAction SilentlyContinue
    if ($it) { $it.PSObject.Properties | Where-Object { $_.Name -notmatch '^PS' } | ForEach-Object { Add-Result 'Policy Violation' "Run key $($_.Name)" 'FLAG' "$k : $($_.Name) = $($_.Value)" } }
  }
  foreach ($d in "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\Startup","$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup") {
    Get-ChildItem $d -ErrorAction SilentlyContinue | ForEach-Object { Add-Result 'Policy Violation' 'Startup folder item' 'FLAG' $_.FullName }
  }
  # winlogon shell/userinit
  $wl = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
  $sh = Get-RegValue $wl 'Shell'; if ($sh -and $sh -ne 'explorer.exe') { Add-Result 'Policy Violation' 'Winlogon Shell' 'FLAG' $sh }
  $ui = Get-RegValue $wl 'Userinit'; if ($ui -and $ui -notmatch '^C:\\Windows\\system32\\userinit.exe,?$') { Add-Result 'Policy Violation' 'Winlogon Userinit' 'FLAG' $ui }
  # scheduled tasks
  Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object { $_.TaskPath -notmatch '^\\Microsoft\\' -and $_.State -ne 'Disabled' } | ForEach-Object {
    $a = ($_.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)" }) -join ' | '
    Add-Result 'Policy Violation' "Scheduled task $($_.TaskName)" 'FLAG' "$($_.TaskPath) -> $a"
  }
  # listening ports
  $listen = Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | Sort-Object LocalPort
  $procMap = @{}; Get-Process -ErrorAction SilentlyContinue | ForEach-Object { $procMap[$_.Id] = $_.ProcessName }
  foreach ($l in $listen) {
    $pn = $procMap[[int]$l.OwningProcess]
    Add-Result 'Service Auditing' "Listening $($l.LocalAddress):$($l.LocalPort)" 'REVIEW' "pid $($l.OwningProcess) $pn"
  }
  # unwanted software
  $bad = @('nmap','wireshark','burp','hashcat','john the ripper','hydra','netcat','ncat','teamviewer','anydesk','angry ip','advanced ip scanner','hfs','http file server','utorrent','bittorrent','qbittorrent','vuze','limewire','frostwire','ccleaner','cain','abel','metasploit','mimikatz','pinball','minesweeper','solitaire','jellyfin','plex media','emby','steam','discord','xampp','wamp','tightvnc','ultravnc','realvnc','vnc','kali','ophcrack','aircrack','sqlmap','nessus','openvas','zenmap','putty','filezilla','ftp server','spotify','ares','kazaa','cheat engine','epic games','google earth') + @($Cfg.ExtraBadSoftware)
  $keys = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*','HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*'
  $apps = Get-ItemProperty $keys -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName } | Select-Object DisplayName, DisplayVersion, Publisher, InstallLocation | Sort-Object DisplayName -Unique
  $apps | Export-Csv (Join-Path $OutDir 'installed-software.csv') -NoTypeInformation
  foreach ($a in $apps) {
    $m = $bad | Where-Object { $a.DisplayName -match [regex]::Escape($_) } | Select-Object -First 1
    if ($m -and -not ($Cfg.CriticalSoftware | Where-Object { $a.DisplayName -match [regex]::Escape($_) })) {
      Add-Result 'Policy Violation' "Unwanted software? $($a.DisplayName)" 'FLAG' "matched '$m' (flag only; uninstall if not in README)"
    }
  }
  Add-Result 'Application Updates' 'Installed software list' 'REVIEW' "see $(Join-Path $OutDir 'installed-software.csv') - update Chrome/Firefox/Notepad++/7-Zip/LibreOffice/WinSCP/etc. to latest (update, do not remove)"
  # Appx / Store apps that are games
  Get-AppxPackage -AllUsers -ErrorAction SilentlyContinue | Where-Object { $_.Name -match 'Solitaire|Minesweeper|Xbox|Candy|Roblox|Spotify|TikTok|Netflix|Pinball|Disney' } | ForEach-Object { Add-Result 'Policy Violation' "Store app $($_.Name)" 'FLAG' 'consider removing (Remove-AppxPackage)' }

  # prohibited files
  if (-not $SkipFileScan) {
    $ext = '*.mp3','*.mp4','*.wav','*.flac','*.m4a','*.avi','*.mkv','*.mov','*.wmv','*.ogg','*.torrent','*.iso','*.exe','*.bat','*.ps1','*.vbs','*.jar','*.zip','*.7z','*.rar','*.pcap','*.pcapng','*.kdbx','*.ovpn','*.aspx','*.asp','*.php'
    $roots = @("$env:SystemDrive\Users","$env:SystemDrive\inetpub","$env:SystemDrive\Share*","$env:SystemDrive\temp","$env:SystemDrive\tmp","$env:SystemDrive\ProgramData","$env:SystemDrive\Public","$env:SystemDrive\Backup*")
    # any other folder someone made at the top of the system drive (C:\Music, C:\Games, ...)
    $skipTop = 'Windows','Program Files','Program Files (x86)','Users','ProgramData','$Recycle.Bin','System Volume Information','Recovery','CPQuarantine','PerfLogs','aeacus','PSTranscripts'
    Get-ChildItem "$env:SystemDrive\" -Directory -Force -ErrorAction SilentlyContinue | Where-Object { $skipTop -notcontains $_.Name -and $_.Attributes -notmatch 'ReparsePoint' -and $_.FullName -ne $ScriptDir -and $roots -notcontains $_.FullName } | ForEach-Object { $roots += $_.FullName }
    # other disks, but not the CD drive or network/shared folders
    [IO.DriveInfo]::GetDrives() | Where-Object { $_.IsReady -and "$($_.DriveType)" -in 'Fixed','Removable' -and $_.Name -ne "$env:SystemDrive\" } | ForEach-Object { $roots += $_.Name }
    $skip = 'AppData\\Local\\(Microsoft|Packages|Temp\\.*(chrome|edge))','\\Windows\\','\\WindowsApps\\','\\node_modules\\','\\Program Files','\\\.vscode','Microsoft\\Windows\\','\\Application Data\\','\\Users\\All Users\\','\\ProgramData\\Package Cache\\','\\ProgramData\\Microsoft\\(Windows Defender|AppV|UEV)\\','Microsoft VS Code\\resources\\app\\out\\'
    $names = 'password','passwords','pass.txt','creds','credentials','secret','hack','keylog','crack','exploit','payload','shell','backdoor','sharphound','bloodhound','mimikatz','netcat','nc.exe','ncat','ssn','social security','netcat','rootkit','meterpreter','reverse' + @($Cfg.ExtraBadFileNames)
    $found = New-Object System.Collections.ArrayList
    foreach ($root in $roots) {
      if (-not (Test-Path $root)) { continue }
      Get-ChildItem -Path $root -Recurse -Force -Include $ext -ErrorAction SilentlyContinue |
        Where-Object { -not $_.PSIsContainer -and ($_.FullName -notmatch ($skip -join '|')) } | ForEach-Object { [void]$found.Add($_) }
      Get-ChildItem -Path $root -Recurse -Force -Include *.txt,*.doc,*.docx,*.xlsx,*.csv,*.pdf,*.xls -ErrorAction SilentlyContinue |
        Where-Object { $fn = $_.Name; -not $_.PSIsContainer -and ($names | Where-Object { $fn -match [regex]::Escape($_) }) } | ForEach-Object { [void]$found.Add($_) }
    }
    # loose files sitting directly in the system drive root
    Get-ChildItem "$env:SystemDrive\*" -File -Force -Include $ext -ErrorAction SilentlyContinue | ForEach-Object { [void]$found.Add($_) }
    # portable hacking tools by name, anywhere on the system drive
    $toolPaths = @{}
    foreach ($t in (Find-PortableTools "$env:SystemDrive\" @($ScriptDir, $OutDir, "$env:SystemDrive\CPQuarantine"))) { $toolPaths[$t.FullName] = $true; [void]$found.Add($t) }
    # tools go first so the cleanup questions reach them
    $found = @($found | Where-Object { $toolPaths[$_.FullName] -or $_.Extension -notmatch '^\.(exe|ps1)$' -or -not (Test-CPVendorFile $_.FullName) })
    $ordered = @($found | Sort-Object FullName -Unique | Sort-Object @{ E = { if ($toolPaths[$_.FullName]) { 0 } else { 1 } } }, FullName)
    $ordered | Select-Object FullName, Length, LastWriteTime | Export-Csv (Join-Path $OutDir 'candidate-files.csv') -NoTypeInformation
    foreach ($f in ($ordered | Select-Object -First 150)) {
      $kind = if ($f.Extension -match '\.(mp3|mp4|wav|flac|m4a|avi|mkv|mov|wmv|ogg)') { 'media' } elseif ($f.Extension -match '\.(aspx|asp|php|ashx)') { 'webshell?' } elseif ($f.Extension -match '\.(exe|bat|ps1|vbs|jar)') { 'tool?' } else { 'doc/archive' }
      Add-Result 'Policy Violation' "File ($kind)" 'FLAG' "$($f.FullName)"
    }
    Add-Result 'Policy Violation' 'Full candidate file list' 'REVIEW' (Join-Path $OutDir 'candidate-files.csv')
  } else { Add-Result 'Policy Violation' 'File scan' 'REVIEW' 'skipped (-SkipFileScan)' }
  # alternate data streams / hidden dirs on desktop
  Get-ChildItem "$env:SystemDrive\Users\*\Desktop","$env:SystemDrive\Users\*\Documents","$env:SystemDrive\Users\*\Downloads" -Force -ErrorAction SilentlyContinue | Where-Object { $_.Attributes -match 'Hidden' -and $_.Attributes -notmatch 'ReparsePoint' -and $_.Name -ne 'desktop.ini' -and $_.FullName -notmatch '\\Users\\(Public|Default)\\[^\\]+$' } | ForEach-Object { Add-Result 'Policy Violation' 'Hidden item in user folder' 'FLAG' $_.FullName }
}

# ---------------------------------------------------------------- 12. forensics helper
function Invoke-ForensicsNotes {
  Add-Result 'Forensic Questions' 'Do these FIRST (manual)' 'REVIEW' 'Read the desktop forensics-question files BEFORE Apply. Answers often need: file hashes (Get-FileHash), user SIDs (wmic useraccount get name,sid), event IDs, hidden files, base64/hex/rot13 decode, scheduled tasks, shares, installed apps.'
  $desk = Get-ChildItem "$env:SystemDrive\Users\*\Desktop\*" -Include *forensic* -ErrorAction SilentlyContinue
  foreach ($d in $desk) { Add-Result 'Forensic Questions' 'Forensic file' 'REVIEW' $d.FullName }
}

# ---------------------------------------------------------------- 13. extra checklist coverage
function Ask-YN($q) { if (-not $IsApply -or $NoPrompt) { return $false }; $a = Read-Host "$q (y/N)"; return ($a -match '^(y|yes)$') }

function Invoke-ForensicsDump {
  # Read-only evidence collection to help answer forensics questions BEFORE hardening.
  $f = Join-Path $OutDir 'forensics-dump.txt'
  $o = New-Object System.Collections.ArrayList
  function W($t) { [void]$o.Add($t) }
  W "=== Forensics question files on desktops ==="
  Get-ChildItem "$env:SystemDrive\Users\*\Desktop" -Filter '*orensic*' -ErrorAction SilentlyContinue | ForEach-Object { W "--- $($_.FullName)"; W (Get-Content $_.FullName -Raw -ErrorAction SilentlyContinue) }
  W "=== Users (name, enabled, SID, last logon, pw last set) ==="
  Get-LocalUser -ErrorAction SilentlyContinue | ForEach-Object { W ("{0} enabled={1} sid={2} lastlogon={3} pwset={4}" -f $_.Name,$_.Enabled,$_.SID,$_.LastLogon,$_.PasswordLastSet) }
  W "=== Group members ==="
  Get-LocalGroup -ErrorAction SilentlyContinue | ForEach-Object { $g=$_.Name; W "-- $g : $((Get-LocalGroupMember $g -ErrorAction SilentlyContinue | ForEach-Object {$_.Name}) -join ', ')" }
  W "=== Event IDs: 4720 user created, 4722 enabled, 4726 deleted, 4732/4728 added to group, 4698 task created, 4697/7045 service installed, 1102 log cleared ==="
  foreach ($id in 4720,4722,4726,4732,4728,4698,4697,1102) {
    Get-WinEvent -FilterHashtable @{LogName='Security';Id=$id} -MaxEvents 15 -ErrorAction SilentlyContinue | ForEach-Object { W ("[{0}] {1} {2}" -f $id,$_.TimeCreated,($_.Message -split "`n" | Select-Object -First 12 | ForEach-Object { $_.Trim() }) -join ' | ') }
  }
  Get-WinEvent -FilterHashtable @{LogName='System';Id=7045} -MaxEvents 15 -ErrorAction SilentlyContinue | ForEach-Object { W ("[7045] {0} {1}" -f $_.TimeCreated, ($_.Message -replace "`r?`n",' ')) }
  W "=== PowerShell history per user ==="
  Get-ChildItem "$env:SystemDrive\Users\*\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt" -ErrorAction SilentlyContinue | ForEach-Object { W "--- $($_.FullName)"; W (Get-Content $_.FullName -Raw) }
  W "=== Shares / scheduled tasks (non-MS) / startup / services (non-MS autostart) / hosts ==="
  Get-SmbShare -ErrorAction SilentlyContinue | ForEach-Object { W "share $($_.Name) $($_.Path)" }
  Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object { $_.TaskPath -notmatch '^\\Microsoft\\' } | ForEach-Object { W "task $($_.TaskPath)$($_.TaskName) -> $(($_.Actions | ForEach-Object {$_.Execute + ' ' + $_.Arguments}) -join '|')" }
  Get-CimInstance Win32_StartupCommand -ErrorAction SilentlyContinue | ForEach-Object { W "startup $($_.Name) -> $($_.Command) ($($_.Location))" }
  Get-Content "$env:windir\System32\drivers\etc\hosts" -ErrorAction SilentlyContinue | ForEach-Object { W "hosts: $_" }
  W "=== Files containing interesting words (names) + hidden files + recent Office/doc files in user folders ==="
  Get-ChildItem "$env:SystemDrive\Users" -Recurse -Force -File -ErrorAction SilentlyContinue |
    Where-Object { $_.Name -match 'password|secret|flag|credential|hack|key|backup|private|ssn|confidential' -or ($_.Attributes -match 'Hidden' -and $_.FullName -notmatch 'AppData|NTUSER|\\Application Data\\') } |
    Select-Object -First 300 | ForEach-Object { W ("{0} | {1} bytes | {2}" -f $_.FullName,$_.Length,$_.LastWriteTime) }
  W "=== Alternate data streams on user files (first 200 hits) ==="
  $o | Set-Content $f   # save what we have before the riskier stream scan
  Get-ChildItem "$env:SystemDrive\Users" -Recurse -Force -File -ErrorAction SilentlyContinue | Select-Object -First 5000 | ForEach-Object {
    try { Get-Item -LiteralPath $_.FullName -Force -Stream * -ErrorAction Stop | Where-Object { $_.Stream -notin ':$DATA','Zone.Identifier' } | ForEach-Object { W "ADS $($_.FileName):$($_.Stream)" } } catch { } }
  W "=== Defender detections ==="
  Get-MpThreatDetection -ErrorAction SilentlyContinue | ForEach-Object { W "$($_.InitialDetectionTime) $($_.ThreatID) $($_.Resources -join ',')" }
  W "=== Installed programs + install dates ==="
  Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*' -ErrorAction SilentlyContinue | Where-Object DisplayName | ForEach-Object { W "$($_.DisplayName) $($_.DisplayVersion) $($_.InstallDate)" }
  $o | Set-Content $f
  Add-Result 'Forensic Questions' 'Evidence dump written' 'REVIEW' "$f  (answer forensics questions with this BEFORE Apply; helpers: Get-FileHash, certutil -decode, [Convert]::FromBase64String)"
}

function Invoke-UserRights2 {
  $cat = 'Local Policies'
  $f = Join-Path $OutDir 'rights-now.inf'; secedit /export /cfg $f /areas USER_RIGHTS /quiet | Out-Null
  $lines = Get-Content $f
  $ADM='*S-1-5-32-544'; $BKP='*S-1-5-32-551'; $GST='*S-1-5-32-546'; $USR='*S-1-5-32-545'; $RDU='*S-1-5-32-555'
  $none = 'SeTrustedCredManAccessPrivilege','SeTcbPrivilege','SeCreateTokenPrivilege','SeCreatePermanentPrivilege','SeLockMemoryPrivilege'
  $exact = @{ SeDebugPrivilege=@($ADM); SeSystemEnvironmentPrivilege=@($ADM); SeTakeOwnershipPrivilege=@($ADM) }
  if (-not $IsDC) {
    $exact['SeRemoteShutdownPrivilege']=@($ADM); $exact['SeLoadDriverPrivilege']=@($ADM); $exact['SeSecurityPrivilege']=@($ADM)
    $exact['SeBackupPrivilege']=@($ADM,$BKP); $exact['SeRestorePrivilege']=@($ADM,$BKP)
    $exact['SeInteractiveLogonRight']=@($ADM,$USR)
    $exact['SeRemoteInteractiveLogonRight']=@($ADM,$RDU)
  }
  $mustContain = @{ SeDenyNetworkLogonRight=@($GST); SeDenyInteractiveLogonRight=@($GST); SeDenyRemoteInteractiveLogonRight=@($GST) }
  $strip = @('*S-1-1-0','*S-1-5-7',$GST)    # Everyone, Anonymous, Guests must not hold allow rights
  $mod = @{}
  function Norm($x) { if ($x -match '^\*') { return $x }; try { '*' + ([Security.Principal.NTAccount]$x).Translate([Security.Principal.SecurityIdentifier]).Value } catch { $x } }
  function Cur($r) { $l = $lines | Where-Object { $_ -match "^$r\s*=" } | Select-Object -First 1; if ($l) { @((($l -split '=',2)[1]) -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ } | ForEach-Object { Norm $_ }) } else { @() } }
  foreach ($r in $none) { $c = Cur $r
    if ($c.Count -eq 0) { Add-Result $cat "Right $r = nobody" 'PASS' } else { if ($IsApply) { $mod[$r] = @(); Add-Result $cat "Right $r" 'FIXED' "cleared (was $($c -join ','))" } else { Add-Result $cat "Right $r should be nobody" 'FAIL' ($c -join ',') } } }
  foreach ($r in $exact.Keys) { $c = Cur $r; $w = $exact[$r]
    $diff = Compare-Object ($c | Sort-Object) ($w | Sort-Object)
    if (-not $diff) { Add-Result $cat "Right $r" 'PASS' } else {
      if ($r -eq 'SeRemoteInteractiveLogonRight' -and $Cfg.AllowRDP) { }   # keep RDU if RDP allowed
      if ($IsApply) { $mod[$r] = $w; Add-Result $cat "Right $r" 'FIXED' "set to Administrators(+standard group) (was $($c -join ','))" } else { Add-Result $cat "Right $r" 'FAIL' "is $($c -join ',') want $($w -join ',')" } } }
  # Deny rights: Guests must be listed; planted denies of normal groups or README accounts must go
  $broad = '*S-1-1-0','*S-1-5-11','*S-1-5-32-544','*S-1-5-32-545'
  $listed = @(@($Cfg.AuthorizedUsers) + @($Cfg.AuthorizedAdmins) | Where-Object { $_ } | ForEach-Object { Norm $_ })
  foreach ($r in $mustContain.Keys) { $c = @(Cur $r)
    $bad = @($c | Where-Object { ($broad -contains $_) -or ($_ -match '-51[23]$') -or ($listed -contains $_) })
    $keep = @($c | Where-Object { $bad -notcontains $_ })
    $hasGuest = ($keep -contains $GST) -or [bool]@($keep | Where-Object { $_ -match '-501$' }).Count
    if ($hasGuest -and -not $bad.Count) { Add-Result $cat "Right $r" 'PASS' 'Guests denied, no planted entries'; continue }
    if (-not $hasGuest) { $keep += $GST }
    $why = @(); if ($bad.Count) { $why += "planted deny: $($bad -join ',')" }; if (-not $hasGuest) { $why += 'Guests missing' }
    if ($IsApply) { $mod[$r] = @($keep | Select-Object -Unique); Add-Result $cat "Right $r" 'FIXED' ($why -join '; ') } else { Add-Result $cat "Right $r" 'FAIL' ($why -join '; ') } }
  foreach ($r in 'SeNetworkLogonRight','SeInteractiveLogonRight','SeRemoteInteractiveLogonRight','SeBatchLogonRight','SeServiceLogonRight') {
    if ($mod.ContainsKey($r)) { continue }
    $c = Cur $r; $bad = @($c | Where-Object { ($strip -contains $_) -or ($_ -match '-501$') })
    if ($bad.Count) { if ($IsApply) { $mod[$r] = @($c | Where-Object { $bad -notcontains $_ }); Add-Result $cat "Right $r" 'FIXED' 'removed Everyone/Anonymous/Guests' } else { Add-Result $cat "Right $r" 'FAIL' 'contains Everyone/Anonymous/Guests' } } else { Add-Result $cat "Right $r" 'PASS' } }
  foreach ($r in 'SeImpersonatePrivilege','SeManageVolumePrivilege','SeSystemtimePrivilege','SeIncreaseQuotaPrivilege','SeAssignPrimaryTokenPrivilege','SeProfileSingleProcessPrivilege') { $c = Cur $r; if ($c) { Add-Result $cat "Review $r" 'REVIEW' ($c -join ',') } }
  if ($IsApply -and $mod.Count -gt 0) {
    $inf = Join-Path $OutDir 'rights-apply.inf'
    $body = ($mod.GetEnumerator() | ForEach-Object { "$($_.Key) = " + ($_.Value -join ',') }) -join "`r`n"
    "[Unicode]`r`nUnicode=yes`r`n[Privilege Rights]`r`n$body`r`n[Version]`r`nsignature=`"`$CHICAGO`$`"`r`nRevision=1`r`n" | Set-Content $inf -Encoding Unicode
    secedit /configure /db (Join-Path $OutDir 'rights2.sdb') /cfg $inf /areas USER_RIGHTS /quiet | Out-Null
  }
}

function Invoke-RegistryExtra {
  $P = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
  $L = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
  $S = 'HKLM:\SYSTEM\CurrentControlSet\Services'
  $c = 'Local Policies'
  Test-Reg $c 'UAC: admin approval mode for built-in Administrator' $P 'FilterAdministratorToken' 1
  Test-Reg $c 'UAC: UIAccess only secure locations'                  $P 'EnableSecureUIAPaths' 1
  Test-Reg $c 'DC: server operators cannot schedule tasks'           $L 'SubmitControl' 0 'DWord' 'DC'
  Test-Reg $c 'DC: accept machine password changes'                  "$S\Netlogon\Parameters" 'RefusePasswordChange' 0 'DWord' 'DC'
  Test-Reg $c 'LDAP client signing = negotiate'                      "$S\ldap" 'LDAPClientIntegrity' 1
  Test-Reg $c 'Null session shares none'                             "$S\LanmanServer\Parameters" 'NullSessionShares' '' 'MultiString'
  $a = 'Application Security Settings'
  Test-Reg $a 'IE ESC enabled for Administrators' 'HKLM:\SOFTWARE\Microsoft\Active Setup\Installed Components\{A509B1A7-37EF-4b3f-8CFC-4F3A74704073}' 'IsInstalled' 1 'DWord' 'Server'
  Test-Reg $a 'IE ESC enabled for Users'          'HKLM:\SOFTWARE\Microsoft\Active Setup\Installed Components\{A509B1A8-37EF-4b3f-8CFC-4F3A74704073}' 'IsInstalled' 1 'DWord' 'Server'
  Test-Reg $a 'SmartScreen for apps/files'        'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System' 'EnableSmartScreen' 1
  Test-Reg $a 'SmartScreen level Block'           'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System' 'ShellSmartScreenLevel' 'Block' 'String'
  Test-Reg $a 'SmartScreen Explorer'              'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer' 'SmartScreenEnabled' 'Warn' 'String'
  $ff = 'HKLM:\SOFTWARE\Policies\Mozilla\Firefox'
  if (Test-Path 'HKLM:\SOFTWARE\Mozilla') {
    Test-Reg $a 'Firefox popup blocking'   "$ff\PopupBlocking" 'Default' 1
    Test-Reg $a 'Firefox no add-on installs' "$ff\InstallAddonsPermission" 'Default' 0
    Test-Reg $a 'Firefox HTTPS-only'       $ff 'HttpsOnlyMode' 'force_enabled' 'String'
    Test-Reg $a 'Firefox no password mgr'  $ff 'PasswordManagerEnabled' 0
  }
  $u = 'Uncategorized OS Settings'
  $sp = 'HKCU:\Software\Policies\Microsoft\Windows\Control Panel\Desktop'
  Test-Reg $u 'Screen saver active (policy)'     $sp 'ScreenSaveActive' 1 'String'
  Test-Reg $u 'Screen saver password (policy)'   $sp 'ScreenSaverIsSecure' 1 'String'
  Test-Reg $u 'Screen saver 600s (policy)'       $sp 'ScreenSaveTimeOut' 600 'String'
  Test-Reg $u 'Screen saver exe (policy)'        $sp 'SCRNSAVE.EXE' 'scrnsave.scr' 'String'
  # NetBIOS over TCP/IP
  foreach ($nic in Get-CimInstance Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=true' -ErrorAction SilentlyContinue) {
    if ($nic.TcpipNetbiosOptions -eq 2) { Add-Result $u "NetBIOS over TCP/IP ($($nic.Description))" 'PASS' }
    elseif ($IsDC) { Add-Result $u "NetBIOS over TCP/IP ($($nic.Description))" 'REVIEW' 'enabled on DC; disable only if safe for this domain' }
    elseif ($IsApply) { [void](Invoke-CimMethod -InputObject $nic -MethodName SetTcpipNetbios -Arguments @{TcpipNetbiosOptions=[uint32]2}); Add-Result $u "NetBIOS over TCP/IP ($($nic.Description))" 'FIXED' 'disabled' }
    else { Add-Result $u "NetBIOS over TCP/IP enabled ($($nic.Description))" 'FAIL' }
  }
  # secedit-only options: anonymous SID translation, admin lockout, guest status
  $f = Join-Path $OutDir 'secpol-now2.inf'; secedit /export /cfg $f /areas SECURITYPOLICY /quiet | Out-Null
  $t = Get-Content $f
  function V2($k) { $l = $t | Where-Object { $_ -match "^\s*$k\s*=" } | Select-Object -First 1; if ($l) { ($l -split '=',2)[1].Trim() } }
  $need = @()
  if ((V2 'LSAAnonymousNameLookup') -ne '0') { $need += 'LSAAnonymousNameLookup = 0'; Add-Result $c 'Allow anonymous SID/Name translation' ($(if ($IsApply) {'FIXED'} else {'FAIL'})) 'want Disabled' } else { Add-Result $c 'Anonymous SID/Name translation disabled' 'PASS' }
  if ((V2 'EnableGuestAccount') -ne '0') { $need += 'EnableGuestAccount = 0'; Add-Result $c 'Accounts: Guest status' ($(if ($IsApply) {'FIXED'} else {'FAIL'})) 'want Disabled' } else { Add-Result $c 'Guest account status disabled' 'PASS' }
  $al = V2 'AllowAdministratorLockout'
  if ($null -ne $al -and $al -ne '1') { $need += 'AllowAdministratorLockout = 1'; Add-Result 'Account Policies' 'Allow Administrator account lockout' ($(if ($IsApply) {'FIXED'} else {'FAIL'})) 'want Enabled' }
  if ($IsApply -and $need.Count) {
    $inf = Join-Path $OutDir 'secopts.inf'
    "[Unicode]`r`nUnicode=yes`r`n[System Access]`r`n$($need -join "`r`n")`r`n[Version]`r`nsignature=`"`$CHICAGO`$`"`r`nRevision=1`r`n" | Set-Content $inf -Encoding Unicode
    secedit /configure /db (Join-Path $OutDir 'secopts.sdb') /cfg $inf /areas SECURITYPOLICY /quiet | Out-Null
  }
}

function Invoke-Backdoors {
  $c = 'Policy Violation'
  # Sticky keys / utilman style backdoors
  $ifeo = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options'
  Get-ChildItem $ifeo -ErrorAction SilentlyContinue | Where-Object { $_.GetValue('Debugger') } | ForEach-Object {
    $d = $_.GetValue('Debugger')
    if ($IsApply) { Add-CPUndoReg "$ifeo\$($_.PSChildName)" 'Debugger'; Remove-ItemProperty $_.PSPath -Name Debugger -ErrorAction SilentlyContinue; Add-Result $c "IFEO Debugger hijack $($_.PSChildName)" 'FIXED' "removed ($d)" } else { Add-Result $c "IFEO Debugger hijack $($_.PSChildName)" 'FAIL' $d }
  }
  $cmdHash = (Get-FileHash "$env:windir\System32\cmd.exe" -Algorithm SHA256).Hash
  foreach ($n in 'sethc','utilman','osk','Magnify','Narrator','DisplaySwitch','AtBroker') {
    $p = "$env:windir\System32\$n.exe"; if (-not (Test-Path $p)) { continue }
    if ((Get-FileHash $p -Algorithm SHA256).Hash -eq $cmdHash) {
      if ($IsApply) { sfc /scanfile=$p | Out-Null; Add-Result $c "$n.exe replaced by cmd.exe" 'FIXED' 'sfc /scanfile run' } else { Add-Result $c "$n.exe is a copy of cmd.exe (backdoor)" 'FAIL' $p }
    } else { Add-Result $c "$n.exe not cmd.exe" 'PASS' }
  }
  # unsigned / odd-path services
  Get-CimInstance Win32_Service | Where-Object { $_.PathName -match '\\Users\\|\\Temp\\|\\ProgramData\\|\\Public\\|\\AppData\\|nc\.exe|ncat|powershell.*-enc|cmd\.exe /c' -and $_.PathName -notmatch 'Windows Defender|Microsoft' } | ForEach-Object {
    Add-Result $c "Suspicious service $($_.Name)" 'FLAG' $_.PathName
    if (Ask-YN "Stop+disable service $($_.Name) ($($_.PathName))?") { Stop-Service $_.Name -Force -ErrorAction SilentlyContinue; Set-Service $_.Name -StartupType Disabled; Add-Result $c "Service $($_.Name)" 'FIXED' 'disabled' }
  }
  # listeners that look like backdoors
  $sus = 'nc','ncat','netcat','nc64','powershell','pwsh','python','python3','cscript','wscript','mshta','socat'
  Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | ForEach-Object {
    $pr = Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue
    if ($pr -and ($sus -contains $pr.ProcessName.ToLower())) {
      Add-Result $c "Backdoor listener port $($_.LocalPort)" 'FLAG' "$($pr.ProcessName) pid $($pr.Id) $($pr.Path)"
      if (Ask-YN "Kill $($pr.ProcessName) pid $($pr.Id) on port $($_.LocalPort)?") { Stop-Process -Id $pr.Id -Force; Add-Result $c "Process $($pr.ProcessName)" 'FIXED' 'killed (find what starts it: run keys/tasks/services)' }
    }
  }
  # firewall inbound allow rules pointing at weird programs / backdoor ports
  $rules = Get-NetFirewallRule -Direction Inbound -Action Allow -Enabled True -ErrorAction SilentlyContinue | Where-Object { $_.Group -eq $null -or $_.Group -eq '' }
  foreach ($r in $rules) {
    $app = (Get-NetFirewallApplicationFilter -AssociatedNetFirewallRule $r -ErrorAction SilentlyContinue).Program
    $pt = (Get-NetFirewallPortFilter -AssociatedNetFirewallRule $r -ErrorAction SilentlyContinue).LocalPort
    $odd = ($app -match '\\Users\\|\\Temp\\|\\ProgramData\\|\\Public\\') -or ($pt -match '^(4444|1337|31337|5555|6666|9001|8888)$')
    Add-Result 'Defensive Countermeasures' "Custom inbound rule $($r.DisplayName)" ($(if ($odd) {'FLAG'} else {'REVIEW'})) "program=$app port=$pt"
    if ($odd -and (Ask-YN "Disable firewall rule '$($r.DisplayName)'?")) { Disable-NetFirewallRule -Name $r.Name; Add-Result 'Defensive Countermeasures' "Rule $($r.DisplayName)" 'FIXED' 'disabled' }
  }
  # AD DS extra: also check WMI event subscriptions persistence
  try { Get-CimInstance -Namespace root\subscription -ClassName __EventConsumer -ErrorAction Stop | Where-Object { $_.Name -ne 'SCM Event Log Consumer' } | ForEach-Object { Add-Result $c "WMI event consumer $($_.Name)" 'FLAG' "$($_.__CLASS) (persistence; remove if not yours)" } } catch {}
}

function Invoke-Optional {
  $c = 'Operating System Updates'
  # Optional capabilities (OpenSSH server, SNMP, etc.)
  if (Get-Command Get-WindowsCapability -ErrorAction SilentlyContinue) {
    foreach ($cap in (Get-WindowsCapability -Online -ErrorAction SilentlyContinue | Where-Object { $_.State -eq 'Installed' -and $_.Name -match 'OpenSSH.Server|SNMP|Telnet|TFTP|SMB1' })) {
      if ($cap.Name -match 'OpenSSH' -and ($Cfg.CriticalServices -match 'ssh')) { Add-Result 'Application Security Settings' "Capability $($cap.Name)" 'REVIEW' 'README critical'; continue }
      if ($IsApply) { Remove-WindowsCapability -Online -Name $cap.Name -ErrorAction SilentlyContinue | Out-Null; Add-Result 'Application Security Settings' "Capability $($cap.Name)" 'FIXED' 'removed' } else { Add-Result 'Application Security Settings' "Capability $($cap.Name) installed" 'FAIL' }
    }
  }
  # Windows Update availability
  $svc = Get-Service wuauserv -ErrorAction SilentlyContinue
  if ($svc -and $svc.StartType -eq 'Disabled') { if ($IsApply) { Set-Service wuauserv -StartupType Manual; Add-Result $c 'wuauserv' 'FIXED' 'was Disabled' } else { Add-Result $c 'wuauserv disabled' 'FAIL' } }
  if ($IsApply -and -not $NoPrompt) {
    if (Ask-YN 'Start Windows Update scan+install now (UsoClient; needs internet)?') { UsoClient StartScan; Start-Sleep 5; UsoClient StartDownload; UsoClient StartInstall; Add-Result $c 'Windows Update' 'FIXED' 'scan/download/install requested - check Settings > Windows Update, reboot when done' }
    if (Ask-YN 'Start Defender QUICK scan now (background)?') { Start-Job { Start-MpScan -ScanType QuickScan } | Out-Null; Add-Result 'Policy Violation' 'Defender quick scan' 'FIXED' 'started; then Get-MpThreatDetection' }
  } else { Add-Result $c 'Windows updates' 'REVIEW' 'install ALL updates (Settings > Windows Update) and update third-party apps; Tamper Protection must be turned on by hand (Windows Security)' }
  Get-MpThreatDetection -ErrorAction SilentlyContinue | ForEach-Object { Add-Result 'Policy Violation' "Defender detection $($_.ThreatID)" 'FLAG' ($_.Resources -join ',') }
  try { $ms = Get-MpComputerStatus; if (-not $ms.IsTamperProtected) { Add-Result 'Defensive Countermeasures' 'Tamper Protection' 'REVIEW' 'OFF - turn on in Windows Security > Virus & threat protection settings (cannot be scripted)' } else { Add-Result 'Defensive Countermeasures' 'Tamper Protection' 'PASS' } } catch {}
}

function Invoke-DCExtras {
  if (-not $IsDC) { return }
  $c = 'Application Security Settings'
  if (-not (Get-Module -ListAvailable ActiveDirectory)) { return }
  Import-Module ActiveDirectory
  $dn = (Get-ADDomain).DistinguishedName
  # service health
  foreach ($s in 'NTDS','DNS','Kdc','Netlogon','DFSR','W32Time','ADWS','IsmServ') {
    $sv = Get-Service $s -ErrorAction SilentlyContinue
    if ($sv) { if ($sv.Status -eq 'Running' -and $sv.StartType -eq 'Automatic') { Add-Result $c "DC service $s" 'PASS' } elseif ($IsApply) { Set-Service $s -StartupType Automatic; Start-Service $s -ErrorAction SilentlyContinue; Add-Result $c "DC service $s" 'FIXED' 'set Automatic + started' } else { Add-Result $c "DC service $s not running/automatic" 'FAIL' "$($sv.Status)/$($sv.StartType)" } }
  }
  # GPO backup before editing
  if ($IsApply -and (Get-Command Backup-GPO -ErrorAction SilentlyContinue)) { try { New-Item -ItemType Directory -Force 'C:\gpo-backup' | Out-Null; Backup-GPO -All -Path 'C:\gpo-backup' | Out-Null; Add-Result $c 'GPO backup' 'FIXED' 'C:\gpo-backup' } catch {} }
  # privileged groups: members not in README admin list
  foreach ($g in 'Domain Admins','Enterprise Admins','Schema Admins','Account Operators','Backup Operators','Server Operators','Print Operators','DnsAdmins','Group Policy Creator Owners','Administrators') {
    try {
      $m = @(Get-ADGroupMember $g -ErrorAction Stop | Where-Object { $_.objectClass -eq 'user' })
      foreach ($u in $m) {
        $isOk = ($Cfg.AuthorizedAdmins -contains $u.SamAccountName) -or ($u.SamAccountName -eq 'Administrator')
        if (-not $isOk -and $Cfg.AuthorizedAdmins.Count -gt 0) {
          Add-Result $c "AD group $g member $($u.SamAccountName)" 'FLAG' 'not in README admin list'
          if (Ask-YN "Remove $($u.SamAccountName) from $g?") { Remove-ADGroupMember -Identity $g -Members $u -Confirm:$false; Add-Result $c "AD $g" 'FIXED' "removed $($u.SamAccountName)" }
        }
      }
    } catch {}
  }
  foreach ($u in $Cfg.AuthorizedAdmins) { try { $m = Get-ADGroupMember 'Domain Admins' -ErrorAction Stop | Where-Object SamAccountName -eq $u; if (-not $m -and (Get-ADUser $u -ErrorAction SilentlyContinue)) { Add-Result $c "README admin $u not in Domain Admins" 'FLAG' ''; if (Ask-YN "Add $u to Domain Admins?") { Add-ADGroupMember 'Domain Admins' -Members $u; Add-Result $c "Domain Admins" 'FIXED' "added $u" } } } catch {} }
  # risky account flags
  foreach ($u in (Get-ADUser -Filter 'Enabled -eq $true' -Properties DoesNotRequirePreAuth,AllowReversiblePasswordEncryption,PasswordNotRequired,PasswordNeverExpires,UseDESKeyOnly,TrustedForDelegation -ErrorAction SilentlyContinue)) {
    foreach ($flag in 'DoesNotRequirePreAuth','AllowReversiblePasswordEncryption','UseDESKeyOnly') {
      if ($u.$flag) { if ($IsApply) { switch ($flag) { 'DoesNotRequirePreAuth' { Set-ADAccountControl $u -DoesNotRequirePreAuth $false } 'AllowReversiblePasswordEncryption' { Set-ADAccountControl $u -AllowReversiblePasswordEncryption $false } 'UseDESKeyOnly' { Set-ADAccountControl $u -UseDESKeyOnly $false } }; Add-Result $c "AD $($u.SamAccountName) $flag" 'FIXED' 'cleared' } else { Add-Result $c "AD $($u.SamAccountName) $flag set" 'FAIL' } }
    }
    if ($u.TrustedForDelegation -and $u.SamAccountName -ne 'krbtgt') { Add-Result $c "AD user $($u.SamAccountName) trusted for delegation" 'FLAG' 'unconstrained delegation' }
  }
  Get-ADComputer -Filter 'TrustedForDelegation -eq $true' -ErrorAction SilentlyContinue | Where-Object { $_.DistinguishedName -notmatch 'OU=Domain Controllers' } | ForEach-Object { Add-Result $c "Computer $($_.Name) unconstrained delegation" 'FLAG' 'only DCs should have this' }
  # fine-grained password policies (planted weak ones)
  Get-ADFineGrainedPasswordPolicy -Filter * -ErrorAction SilentlyContinue | ForEach-Object { Add-Result 'Account Policies' "Fine-grained password policy $($_.Name)" 'FLAG' "minlen=$($_.MinPasswordLength) hist=$($_.PasswordHistoryCount) complex=$($_.ComplexityEnabled) lockout=$($_.LockoutThreshold) - planted weak one? delete if not README" }
  # machine account quota
  $q = (Get-ADObject $dn -Properties 'ms-DS-MachineAccountQuota' -ErrorAction SilentlyContinue).'ms-DS-MachineAccountQuota'
  if ($q -gt 0) { if ($IsApply) { Set-ADDomain -Identity (Get-ADDomain) -Replace @{'ms-DS-MachineAccountQuota'=0} -ErrorAction SilentlyContinue; Add-Result $c 'MachineAccountQuota' 'FIXED' 'set 0' } else { Add-Result $c "MachineAccountQuota=$q" 'FAIL' 'want 0 (optional)' } }
  # recycle bin
  try { $rb = Get-ADOptionalFeature -Filter "Name -eq 'Recycle Bin Feature'"; if ($rb.EnabledScopes.Count -gt 0) { Add-Result $c 'AD Recycle Bin' 'PASS' } elseif (Ask-YN 'Enable AD Recycle Bin (cannot be undone)?') { Enable-ADOptionalFeature 'Recycle Bin Feature' -Scope ForestOrConfigurationSet -Target (Get-ADForest).RootDomain -Confirm:$false; Add-Result $c 'AD Recycle Bin' 'FIXED' 'enabled' } else { Add-Result $c 'AD Recycle Bin off' 'REVIEW' 'optional' } } catch {}
  # SYSVOL scripts
  Get-ChildItem "$env:windir\SYSVOL\domain\scripts","$env:windir\SYSVOL\domain\Policies\*\Machine\Scripts","$env:windir\SYSVOL\domain\Policies\*\User\Scripts" -Recurse -File -ErrorAction SilentlyContinue | Where-Object { $_.Name -notmatch 'psscripts.ini|scripts.ini' } | ForEach-Object { Add-Result $c "SYSVOL script $($_.Name)" 'FLAG' $_.FullName }
  # Protected Users
  try { Add-Result $c 'Protected Users members' 'REVIEW' ((Get-ADGroupMember 'Protected Users' -ErrorAction Stop | ForEach-Object { $_.SamAccountName }) -join ', ') } catch {}
  # krbtgt password age
  try { $k = Get-ADUser krbtgt -Properties PasswordLastSet; Add-Result $c 'krbtgt password last set' 'REVIEW' "$($k.PasswordLastSet)" } catch {}
  # zerologon allow list
  $zl = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters' 'vulnerablechannelallowlist'
  if ($zl) { if ($IsApply) { Add-CPUndoReg 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters' 'vulnerablechannelallowlist'; Remove-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters' 'vulnerablechannelallowlist'; Add-Result $c 'Zerologon allow list' 'FIXED' 'removed' } else { Add-Result $c 'Zerologon vulnerable channel allow list set' 'FAIL' $zl } }
  # DHCP
  if (Get-Command Get-DhcpServerv4Scope -ErrorAction SilentlyContinue) { try {
    Get-DhcpServerv4OptionValue -ErrorAction Stop | ForEach-Object { Add-Result $c "DHCP server option $($_.OptionId) $($_.Name)" 'REVIEW' ($_.Value -join ',') }
    Get-DhcpServerv4Scope | ForEach-Object { $sid=$_.ScopeId; Get-DhcpServerv4OptionValue -ScopeId $sid -ErrorAction SilentlyContinue | ForEach-Object { Add-Result $c "DHCP scope $sid option $($_.OptionId) $($_.Name)" 'REVIEW' ($_.Value -join ',') }; Get-DhcpServerv4Reservation -ScopeId $sid -ErrorAction SilentlyContinue | ForEach-Object { Add-Result $c "DHCP reservation $($_.IPAddress)" 'REVIEW' "$($_.ClientId) $($_.Name)" } }
    if ($IsApply) { Set-DhcpServerAuditLog -Enable $true -ErrorAction SilentlyContinue; Add-Result $c 'DHCP audit log' 'FIXED' 'enabled' } } catch {} }
  # dcdiag
  if ($IsApply -and (Get-Command dcdiag -ErrorAction SilentlyContinue)) { $dd = dcdiag /q 2>&1; if ($dd) { Add-Result $c 'dcdiag /q' 'REVIEW' (($dd | Select-Object -First 5) -join ' | ') } else { Add-Result $c 'dcdiag /q' 'PASS' 'no errors' } }
}

function Invoke-IISExtras {
  if (-not (Get-Module -ListAvailable WebAdministration)) { return }
  Import-Module WebAdministration
  $c = 'Application Security Settings'
  $ap = 'MACHINE/WEBROOT/APPHOST'
  # X-Powered-By
  try { $h = Get-WebConfigurationProperty -PSPath $ap -Filter 'system.webServer/httpProtocol/customHeaders' -Name '.' -ErrorAction Stop
    if ($h.Collection | Where-Object { $_.name -eq 'X-Powered-By' }) { if ($IsApply) { Remove-WebConfigurationProperty -PSPath $ap -Filter 'system.webServer/httpProtocol/customHeaders' -Name '.' -AtElement @{name='X-Powered-By'}; Add-Result $c 'IIS X-Powered-By' 'FIXED' 'removed' } else { Add-Result $c 'IIS X-Powered-By header present' 'FAIL' } } else { Add-Result $c 'IIS X-Powered-By absent' 'PASS' } } catch {}
  # server-level directory browsing
  try { $db = (Get-WebConfigurationProperty -PSPath $ap -Filter 'system.webServer/directoryBrowse' -Name enabled).Value
    if ($db) { if ($IsApply) { Set-WebConfigurationProperty -PSPath $ap -Filter 'system.webServer/directoryBrowse' -Name enabled -Value $false; Add-Result $c 'IIS server-level directory browsing' 'FIXED' } else { Add-Result $c 'IIS server-level directory browsing ON' 'FAIL' } } else { Add-Result $c 'IIS server-level directory browsing' 'PASS' } } catch {}
  # Basic auth, logging, app pools
  foreach ($site in Get-Website) {
    $n = $site.Name
    $isFtp = ($site.bindings.Collection | Where-Object { $_.protocol -eq 'ftp' })
    if (-not $isFtp) {
      $ba = (Get-WebConfigurationProperty -PSPath "IIS:\Sites\$n" -Filter 'system.webServer/security/authentication/basicAuthentication' -Name enabled -ErrorAction SilentlyContinue).Value
      if ($ba) { if ($IsApply) { Set-WebConfigurationProperty -PSPath $ap -Location $n -Filter 'system.webServer/security/authentication/basicAuthentication' -Name enabled -Value $false; Add-Result $c "IIS $n Basic auth" 'FIXED' 'disabled' } else { Add-Result $c "IIS $n Basic authentication ON" 'FAIL' } } else { Add-Result $c "IIS $n Basic auth off" 'PASS' }
      $dbs = (Get-WebConfigurationProperty -PSPath "IIS:\Sites\$n" -Filter 'system.webServer/directoryBrowse' -Name enabled -ErrorAction SilentlyContinue).Value
      if ($dbs) { if ($IsApply) { Set-WebConfigurationProperty -PSPath "IIS:\Sites\$n" -Filter 'system.webServer/directoryBrowse' -Name enabled -Value $false; Add-Result $c "IIS $n dir browse" 'FIXED' } else { Add-Result $c "IIS $n directory browsing ON" 'FAIL' } }
    }
    $lg = $site.logFile.enabled; if ($null -ne $lg -and -not $lg) { if ($IsApply) { Set-ItemProperty "IIS:\Sites\$n" -Name logFile.enabled -Value $true; Add-Result $c "IIS $n logging" 'FIXED' } else { Add-Result $c "IIS $n logging off" 'FAIL' } }
    $pool = Get-Item "IIS:\AppPools\$($site.applicationPool)" -ErrorAction SilentlyContinue
    if ($pool -and $pool.processModel.identityType -eq 'LocalSystem') { if ($IsApply) { Set-ItemProperty "IIS:\AppPools\$($site.applicationPool)" -Name processModel.identityType -Value 4; Add-Result $c "IIS pool $($site.applicationPool)" 'FIXED' 'LocalSystem -> ApplicationPoolIdentity' } else { Add-Result $c "IIS pool $($site.applicationPool) runs as LocalSystem" 'FAIL' } }
    if ($isFtp) {
      $base = "system.applicationHost/sites/site[@name='$n']/ftpServer"
      try {
        $iso = (Get-WebConfigurationProperty -PSPath $ap -Filter "$base/userIsolation" -Name mode).Value
        Add-Result $c "FTP $n user isolation" 'REVIEW' "mode=$iso (want IsolateRootDirectoryOnly/StartInUsersDirectory if users must be separated)"
        $lgf = (Get-WebConfigurationProperty -PSPath $ap -Filter "$base/logFile" -Name enabled -ErrorAction SilentlyContinue).Value
        $auth = Get-WebConfiguration -PSPath $ap -Location $n -Filter 'system.ftpServer/security/authorization' -ErrorAction SilentlyContinue
        foreach ($rule in $auth.Collection) { Add-Result $c "FTP $n authorization rule" ($(if ($rule.users -eq '?' -or $rule.roles -eq '') {'FLAG'} else {'REVIEW'})) "accessType=$($rule.accessType) users=$($rule.users) roles=$($rule.roles) perms=$($rule.permissions)" }
        $cert = (Get-WebConfigurationProperty -PSPath $ap -Filter "$base/security/ssl" -Name serverCertHash).Value
        if ($cert) { if ($IsApply) { Set-WebConfigurationProperty -PSPath $ap -Filter "$base/security/ssl" -Name controlChannelPolicy -Value 'SslRequire' -ErrorAction SilentlyContinue; Set-WebConfigurationProperty -PSPath $ap -Filter "$base/security/ssl" -Name dataChannelPolicy -Value 'SslRequire' -ErrorAction SilentlyContinue; Add-Result $c "FTP $n SSL" 'FIXED' 'SslRequire' } }
        else { Add-Result $c "FTP $n SSL" 'REVIEW' 'no certificate bound - cannot require SSL' }
      } catch { Add-Result $c "FTP $n details" 'REVIEW' "$($_.Exception.Message)" }
    }
  }
}

function Invoke-Remediation {
  # Interactive, per-item, default NO. Everything is reversible where possible (files are MOVED to quarantine).
  if (-not $IsApply) { return }
  if ($NoPrompt) { Add-Result 'User Auditing' 'Cleanup questions skipped (-NoPrompt)' 'FLAG' 'unauthorized users, groups, software and files are still there: run CPHarden.ps1 -Cleanup'; return }
  Write-Host "`n=== Interactive cleanup (answer from the README; default is No) ===" -ForegroundColor Cyan
  $q = 'C:\CPQuarantine'; New-Item -ItemType Directory -Force $q | Out-Null
  $c = 'User Auditing'
  if (-not $IsDC) {
    $me = $env:USERNAME
    $a = ''
    $admins = @(Get-LocalGroupMember Administrators -ErrorAction SilentlyContinue | ForEach-Object { ($_.Name -split '\\')[-1] })
    $extra = @(Get-LocalUser | Where-Object { $_.SID.Value -notmatch '-(500|501|503|504)$' -and $_.Name -ne $me -and $Cfg.AuthorizedUsers.Count -gt 0 -and $Cfg.AuthorizedUsers -notcontains $_.Name -and $Cfg.AuthorizedAdmins -notcontains $_.Name })
    if ($extra.Count -gt 3) {
      Write-Host "$($extra.Count) users are NOT in the README list:" -ForegroundColor Yellow
      Write-Host (($extra | ForEach-Object { $_.Name }) -join ', ')
      $a = Read-Host "Check them against the README. Type DELETE ALL or DISABLE ALL, or press Enter to be asked one at a time"
      if ($a -ceq 'DELETE ALL') { foreach ($x in $extra) { Remove-LocalUser $x.Name; Add-Result $c "User $($x.Name)" 'FIXED' 'deleted' } }
      elseif ($a -ceq 'DISABLE ALL') { foreach ($x in $extra) { Disable-LocalUser $x.Name; Add-Result $c "User $($x.Name)" 'FIXED' 'disabled' } }
    }
    foreach ($u in Get-LocalUser) {
      if ($u.SID.Value -match '-(500|501|503|504)$' -or $u.Name -eq $me) { continue }
      if ($a -ceq 'DISABLE ALL' -and ($extra.Name -contains $u.Name)) { continue }
      if ($Cfg.AuthorizedUsers.Count -gt 0 -and ($Cfg.AuthorizedUsers -notcontains $u.Name) -and ($Cfg.AuthorizedAdmins -notcontains $u.Name)) {
        if (Ask-YN "Delete local user '$u' (NOT in README)? Forensics done?") { Remove-LocalUser $u.Name; Add-Result $c "User $($u.Name)" 'FIXED' 'deleted' }
      }
      elseif ($admins -contains $u.Name -and $Cfg.AuthorizedAdmins.Count -gt 0 -and ($Cfg.AuthorizedAdmins -notcontains $u.Name)) {
        if (Ask-YN "Remove '$u' from Administrators (README: standard user)?") { Remove-LocalGroupMember Administrators $u.Name; Add-Result $c "Admin $($u.Name)" 'FIXED' 'removed from Administrators' }
      }
      elseif ($Cfg.AuthorizedAdmins -contains $u.Name -and $admins -notcontains $u.Name) {
        if (Ask-YN "Add '$u' to Administrators (README: admin)?") { Add-LocalGroupMember Administrators $u.Name; Add-Result $c "Admin $($u.Name)" 'FIXED' 'added' }
      }
      if ($u.Enabled -and -not $u.UserMayChangePassword) { Set-LocalUser $u.Name -UserMayChangePassword $true -ErrorAction SilentlyContinue; Add-Result $c "User $($u.Name) may change password" 'FIXED' }
    }
    foreach ($n in $Cfg.AuthorizedUsers + $Cfg.AuthorizedAdmins | Select-Object -Unique) {
      if (-not (Get-LocalUser $n -ErrorAction SilentlyContinue)) { if (Ask-YN "README user '$n' does not exist. Create (uses config NewPassword)?") { if ($Cfg.NewPassword) { New-LocalUser $n -Password (ConvertTo-SecureString $Cfg.NewPassword -AsPlainText -Force) | Out-Null; Add-LocalGroupMember Users $n -ErrorAction SilentlyContinue; if ($Cfg.AuthorizedAdmins -contains $n) { Add-LocalGroupMember Administrators $n }; Add-Result $c "User $n" 'FIXED' 'created' } else { Write-Host 'Set NewPassword in config first.' -ForegroundColor Yellow } } }
    }
    foreach ($bi in 'DefaultAccount','WDAGUtilityAccount') { $x = Get-LocalUser $bi -ErrorAction SilentlyContinue; if ($x -and $x.Enabled) { Disable-LocalUser $bi; Add-Result $c $bi 'FIXED' 'disabled' } }
    $ba = Get-LocalUser | Where-Object { $_.SID.Value -match '-500$' }
    if ($ba -and $ba.Enabled -and $ba.Name -ne $me -and (Ask-YN "Disable built-in Administrator '$($ba.Name)'?")) { Disable-LocalUser $ba.Name; Add-Result $c 'Built-in Administrator' 'FIXED' 'disabled' }
    foreach ($g in 'Backup Operators','Power Users','Remote Desktop Users','Remote Management Users','Hyper-V Administrators','Access Control Assistance Operators','Event Log Readers','Network Configuration Operators','Distributed COM Users','Cryptographic Operators','Performance Log Users','Performance Monitor Users','Print Operators','Replicator') {
      foreach ($m in (Get-LocalGroupMember $g -ErrorAction SilentlyContinue)) { if (Ask-YN "Remove $($m.Name) from '$g'?") { Remove-LocalGroupMember $g $m.Name; Add-Result $c "Group $g" 'FIXED' "removed $($m.Name)" } }
    }
  }
  # domain users (Domain Controller)
  if ($IsDC -and (Get-Module -ListAvailable ActiveDirectory)) {
    Import-Module ActiveDirectory
    $me = $env:USERNAME
    $listed = @($Cfg.AuthorizedUsers) + @($Cfg.AuthorizedAdmins) | Where-Object { $_ }
    if ($Cfg.AuthorizedUsers.Count -gt 0) {
      foreach ($u in Get-ADUser -Filter *) {
        $n = $u.SamAccountName
        if ($u.SID.Value -match '-(500|501|502|503)$' -or $n -eq $me -or $listed -contains $n) { continue }
        if (Ask-YN "Delete DOMAIN user '$n' (NOT in README)? Forensics done?") { Remove-ADUser $u -Confirm:$false; Add-Result $c "AD user $n" 'FIXED' 'deleted' }
      }
    }
    foreach ($n in $listed | Select-Object -Unique) {
      $x = Get-ADUser -Filter "SamAccountName -eq '$n'"
      if (-not $x) {
        if ($Cfg.NewPassword -and (Ask-YN "README user '$n' does not exist. Create?")) { New-ADUser -Name $n -SamAccountName $n -AccountPassword (ConvertTo-SecureString $Cfg.NewPassword -AsPlainText -Force) -Enabled $true; Add-Result $c "AD user $n" 'FIXED' 'created' }
      } elseif ($ResetPasswords -and $Cfg.NewPassword -and $n -ne $me) {
        if (Ask-YN "Reset domain password for '$n'?") { Set-ADAccountPassword $x -Reset -NewPassword (ConvertTo-SecureString $Cfg.NewPassword -AsPlainText -Force); Add-Result $c "AD user $n password" 'FIXED' 'reset' }
      }
    }
  }
  # shares
  foreach ($s in Get-SmbShare -ErrorAction SilentlyContinue | Where-Object { $_.Name -notmatch '^(ADMIN\$|IPC\$|print\$|NETLOGON|SYSVOL|[A-Z]\$)$' }) {
    if (Ask-YN "Remove share '$($s.Name)' ($($s.Path))?") { Remove-SmbShare -Name $s.Name -Force; Add-Result 'Application Security Settings' "Share $($s.Name)" 'FIXED' 'removed' }
    elseif ((Get-SmbShareAccess $s.Name -ErrorAction SilentlyContinue | Where-Object { $_.AccountName -eq 'Everyone' -and $_.AccessRight -ne 'Read' })) { if (Ask-YN "Revoke Everyone write/full on '$($s.Name)'?") { Revoke-SmbShareAccess $s.Name -AccountName Everyone -Force | Out-Null; Grant-SmbShareAccess $s.Name -AccountName 'Authenticated Users' -AccessRight Read -Force | Out-Null; Add-Result 'Application Security Settings' "Share $($s.Name)" 'FIXED' 'Everyone revoked; Authenticated Users read' } }
  }
  # software (uninstall)
  $apps = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*' -ErrorAction SilentlyContinue | Where-Object DisplayName
  $badSw = 'nmap','wireshark','npcap','winpcap','burp','hashcat','john the ripper','cain','cheat engine','keylog','utorrent','bittorrent','qbittorrent','vuze','frostwire','teamviewer','anydesk','vnc','rustdesk','angry ip','advanced ip scanner','hfs','jellyfin','steam','epic games','minecraft','roblox','solitaire','pinball','minesweeper','google earth','netcat','ophcrack','metasploit','aircrack','zenmap','plex','emby'
  $badSw += @($Cfg.ExtraBadSoftware)
  foreach ($a in $apps) {
    $m = $badSw | Where-Object { $a.DisplayName -match [regex]::Escape($_) } | Select-Object -First 1
    if ($m -and -not ($Cfg.CriticalSoftware | Where-Object { $a.DisplayName -match [regex]::Escape($_) })) {
      if (Ask-YN "Uninstall '$($a.DisplayName)'?") {
        $us = if ($a.QuietUninstallString) { $a.QuietUninstallString } elseif ($a.UninstallString -match 'msiexec') { ($a.UninstallString -replace '/I','/X') + ' /qn /norestart' } else { $a.UninstallString }
        try { cmd /c $us | Out-Null; Add-Result 'Policy Violation' "Uninstall $($a.DisplayName)" 'FIXED' $us } catch { Add-Result 'Policy Violation' "Uninstall $($a.DisplayName)" 'FAIL' "$_ - do it from appwiz.cpl" }
      }
    }
  }
  # built-in system apps cannot be removed, and one failure must not stop the rest of the cleanup
  foreach ($ap in Get-AppxPackage -AllUsers -ErrorAction SilentlyContinue | Where-Object { $_.Name -match 'Solitaire|Candy|Roblox|Xbox|TikTok|Netflix|Disney|Spotify|Pinball|Minesweeper' -and -not $_.NonRemovable -and "$($_.SignatureKind)" -ne 'System' }) {
    if (Ask-YN "Remove Store app $($ap.Name)?") {
      try { Remove-AppxPackage -Package $ap.PackageFullName -AllUsers -ErrorAction Stop; Add-Result 'Policy Violation' "Store app $($ap.Name)" 'FIXED' 'removed' }
      catch { Add-Result 'Policy Violation' "Store app $($ap.Name)" 'REVIEW' 'Windows would not remove it, skipped' }
    }
  }
  # startup entries
  foreach ($k in 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run','HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run') {
    $it = Get-ItemProperty $k -ErrorAction SilentlyContinue
    if ($it) { foreach ($p in ($it.PSObject.Properties | Where-Object { $_.Name -notmatch '^PS' })) { if (-not (Test-CPHarmless $p.Value) -and (Ask-YN "Delete startup entry '$($p.Name)' = $($p.Value)?")) { Remove-ItemProperty $k -Name $p.Name; Add-Result 'Policy Violation' "Startup $($p.Name)" 'FIXED' 'removed' } } }
  }
  foreach ($d in "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\Startup","$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup") { Get-ChildItem $d -File -ErrorAction SilentlyContinue | Where-Object { $_.Name -ne 'desktop.ini' } | ForEach-Object { if (Ask-YN "Quarantine startup file $($_.FullName)?") { Move-CPFile $_.FullName $q; Add-Result 'Policy Violation' "Startup file $($_.Name)" 'FIXED' 'moved to quarantine' } } }
  # scheduled tasks
  Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object { $_.TaskPath -notmatch '^\\Microsoft\\' -and $_.State -ne 'Disabled' } | ForEach-Object {
    $a = ($_.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)" }) -join ' | '
    # never offer to remove the scoring engine's own tasks
    if ("$($_.TaskName) $a" -match 'aeacus|phocus|CSSClient|CyberPatriot') { return }
    if (@($_.Actions).Count -eq 1 -and (Test-CPHarmless "`"$("$($_.Actions[0].Execute)".Trim('"'))`" $($_.Actions[0].Arguments)")) { return }
    if (Ask-YN "Unregister scheduled task '$($_.TaskName)' -> $a ?") { Unregister-ScheduledTask -TaskName $_.TaskName -TaskPath $_.TaskPath -Confirm:$false; Add-Result 'Policy Violation' "Task $($_.TaskName)" 'FIXED' 'removed' } }
  # hosts file
  $hp = "$env:windir\System32\drivers\etc\hosts"; $hl = Get-Content $hp -ErrorAction SilentlyContinue
  $badH = @($hl | Where-Object { $_ -and $_ -notmatch '^\s*#' })
  if ($badH.Count -and (Ask-YN "Comment out $($badH.Count) hosts-file entries ($($badH -join ' ; '))?")) { Copy-Item $hp "$OutDir\hosts.bak" -Force; ($hl | ForEach-Object { if ($_ -and $_ -notmatch '^\s*#') { "# $_" } else { $_ } }) | Set-Content $hp; Add-Result 'Uncategorized OS Settings' 'hosts file' 'FIXED' 'entries commented (delete lines if score does not move)' }
  # files -> quarantine
  $csv = Join-Path $OutDir 'candidate-files.csv'
  if (Test-Path $csv) {
    $cand = Import-Csv $csv
    $media = @($cand | Where-Object { $_.FullName -match '\.(mp3|mp4|wav|flac|m4a|avi|mkv|mov|wmv|ogg|torrent)$' })
    if ($media.Count) { $media | Select-Object -First 40 | ForEach-Object { Write-Host "  media: $($_.FullName)" }
      if (Ask-YN "Move ALL $($media.Count) media/torrent files to $q (reversible)?") { foreach ($f in $media) { try { Move-CPFile $f.FullName (Join-Path $q ([guid]::NewGuid().ToString('N').Substring(0,6) + '_' + (Split-Path $f.FullName -Leaf))) } catch {} }; Add-Result 'Policy Violation' 'Media files' 'FIXED' "$($media.Count) moved to quarantine (empty Recycle Bin after forensics)" } }
    foreach ($f in ($cand | Where-Object { $_.FullName -notmatch '\.(mp3|mp4|wav|flac|m4a|avi|mkv|mov|wmv|ogg|torrent)$' } | Select-Object -First 120)) {
      if (Ask-YN "Quarantine $($f.FullName) ?") { try { Move-CPFile $f.FullName (Join-Path $q ([guid]::NewGuid().ToString('N').Substring(0,6) + '_' + (Split-Path $f.FullName -Leaf))); Add-Result 'Policy Violation' "File $(Split-Path $f.FullName -Leaf)" 'FIXED' 'quarantined' } catch { Add-Result 'Policy Violation' "File $($f.FullName)" 'FAIL' "$_" } }
    }
  }
  # recycle bin reminder
  Add-Result 'Policy Violation' 'Recycle Bin' 'REVIEW' 'After forensics: Clear-RecycleBin -Force (deleted prohibited files may still count)'
}

# ---------------------------------------------------------------- run
$sw = [Diagnostics.Stopwatch]::StartNew()
$steps = @(
  @{ N='Forensics note'; F={ Invoke-ForensicsNotes } },
  @{ N='Forensics dump'; F={ Invoke-ForensicsDump } },
  @{ N='Users';          F={ Invoke-Users } },
  @{ N='Account policy'; F={ Invoke-AccountPolicy } },
  @{ N='Audit policy';   F={ Invoke-AuditPolicy } },
  @{ N='User rights';    F={ Invoke-UserRights2 } },
  @{ N='Registry';       F={ Invoke-RegistryHardening } },
  @{ N='Registry extra'; F={ Invoke-RegistryExtra } },
  @{ N='Server TLS';     F={ Invoke-ServerTLS } },
  @{ N='Defender/FW';    F={ Invoke-DefenderFirewall } },
  @{ N='Features/SMB';   F={ Invoke-Features } },
  @{ N='Services';       F={ Invoke-Services } },
  @{ N='Shares';         F={ Invoke-Shares } },
  @{ N='Server roles';   F={ Invoke-ServerRoles } },
  @{ N='Server extras';  F={ Invoke-ServerExtras } },
  @{ N='IIS extras';     F={ Invoke-IISExtras } },
  @{ N='DC extras';      F={ Invoke-DCExtras } },
  @{ N='Updates/optional'; F={ Invoke-Optional } },
  @{ N='Hunting';        F={ Invoke-Hunting } },
  @{ N='Backdoors';      F={ Invoke-Backdoors } },
  @{ N='Interactive cleanup'; F={ Invoke-Remediation } }
)
$stepLog = Join-Path $OutDir 'step-log.txt'
$revertRun = Join-Path $OutDir ('revert\' + (Get-Date -Format 'yyyyMMdd-HHmmss'))
if ($Cleanup) { $steps = @($steps | Where-Object { $_.N -in 'Users','Hunting','Interactive cleanup' }) }
$index = 0; $seen = @{}
foreach ($s in $steps) {
  $index++
  # -Step: stop before every section that can change things, so a score drop can be traced to one section
  if ($Step -and $IsApply -and $s.N -notlike 'Forensics*') {
    Write-Host "`nNEXT SECTION: $($s.N)" -ForegroundColor White
    Write-Host 'Check the Scoring Report first (give it 1-2 minutes to update).' -ForegroundColor Yellow
    $ans = Read-Host "[Enter] = run it   s = skip it   q = stop here"
    if ($ans -match '^\s*q') { Add-Content $stepLog "STOPPED before $($s.N)"; break }
    if ($ans -match '^\s*s') { Add-Content $stepLog "SKIPPED $($s.N)"; continue }
  }
  Write-Host "`n=== $($s.N) ===" -ForegroundColor Cyan
  if ($IsApply) { Add-Content $stepLog "$(Get-Date -Format 'HH:mm:ss') START $($s.N)" }
  $record = ($IsApply -and $s.N -notlike 'Forensics*')
  if ($record) {
    New-Item -ItemType Directory -Force $revertRun | Out-Null
    $kinds = @(Get-CPKinds $s.N $IsDC)
    # reuse the last section's "after" reading, except in -Step mode where you may change things by hand in between
    if ($Step) { $seen = @{} }
    $was = @{}; foreach ($k in $kinds) { if ($seen.ContainsKey($k)) { $was[$k] = $seen[$k] } }
    $fresh = Get-CPState @($kinds | Where-Object { -not $was.ContainsKey($_) }) $revertRun
    foreach ($k in $fresh.Keys) { $was[$k] = $fresh[$k] }
    $regStart = $script:UndoLog.Count; $moveStart = $script:MoveLog.Count
  }
  $before = $script:Results.Count
  $saved = $null
  try { & $s.F } catch { Add-Result 'Script' "$($s.N) crashed" 'FAIL' "$($_.Exception.Message)" }
  finally {
    # in finally so that Ctrl+C in the middle of a section still leaves a way back
    if ($record) {
      $seen = Get-CPState $kinds $revertRun
      $manual = @($script:Results | Select-Object -Skip $before | Where-Object { $_.Status -eq 'FIXED' -and "$($_.Check) $($_.Detail)" -match '^Uninstall |^Store app |^Process |^AD Recycle Bin|^Windows Update|password reset' } | ForEach-Object { "$($_.Check) $($_.Detail)" })
      $reg = @($script:UndoLog | Select-Object -Skip $regStart | Where-Object { $_.Kind -eq 'reg' })
      $moved = @($script:MoveLog | Select-Object -Skip $moveStart)
      $saved = Save-CPRecord $revertRun $index $s.N (Compare-CPState $was $seen) $reg $moved $manual
    }
  }
  if ($IsApply) {
    $done = @($script:Results | Select-Object -Skip $before | Where-Object { $_.Status -eq 'FIXED' })
    foreach ($r in $done) { Add-Content $stepLog "    changed: $($r.Check) $($r.Detail)" }
    Add-Content $stepLog "$(Get-Date -Format 'HH:mm:ss') END $($s.N) ($($done.Count) changes)"
    if ($script:UndoLog.Count) { $script:UndoLog | Export-Csv (Join-Path $OutDir 'undo.csv') -NoTypeInformation }
    if ($Step) {
      Write-Host "$($s.N): $($done.Count) changes (listed in $stepLog)" -ForegroundColor Cyan
      if ($saved) {
        Write-Host 'Check the Scoring Report (give it 1-2 minutes).' -ForegroundColor Yellow
        if ((Read-Host "[Enter] = keep these changes   u = revert this section") -match '^\s*u') { Invoke-CPRevert $saved; Add-Content $stepLog "REVERTED $($s.N)"; $seen = @{} }
      }
    }
  }
}
if ($IsApply) { Write-Host "To undo one section later: .\CPHarden.ps1 -Revert" -ForegroundColor Yellow }
if ($Step -and $IsApply) { Write-Host "`nCheck the Scoring Report one last time. Section log: $stepLog" -ForegroundColor Yellow }

# ---------------------------------------------------------------- report
$script:Results | Export-Csv (Join-Path $OutDir 'results.csv') -NoTypeInformation
if ($IsApply -and $script:UndoLog.Count) { $script:UndoLog | Export-Csv (Join-Path $OutDir 'undo.csv') -NoTypeInformation }
$sum = $script:Results | Group-Object Status | ForEach-Object { "$($_.Name)=$($_.Count)" }
$md = New-Object System.Text.StringBuilder
[void]$md.AppendLine("# CPHarden report ($Mode) - $OSName build $build ($Role)")
[void]$md.AppendLine("Summary: " + ($sum -join ', '))
foreach ($g in ($script:Results | Group-Object Category)) {
  [void]$md.AppendLine("`n## $($g.Name)")
  foreach ($r in ($g.Group | Sort-Object @{e={ switch ($_.Status) { 'FAIL' {0} 'FLAG' {1} 'FIXED' {2} 'REVIEW' {3} default {4} } }})) {
    if ($r.Status -eq 'PASS') { continue }
    [void]$md.AppendLine("- [$($r.Status)] $($r.Check) $($r.Detail)")
  }
}
$md.ToString() | Set-Content (Join-Path $OutDir 'report.md')
Write-Host "`nDone in $([int]$sw.Elapsed.TotalSeconds)s. $($sum -join ', ')" -ForegroundColor Cyan
Write-Host "Report: $(Join-Path $OutDir 'report.md')" -ForegroundColor Cyan
if ($IsApply) { Write-Host 'Reboot recommended (TLS/SMB/feature changes). gpupdate /force afterwards.' -ForegroundColor Yellow }
$dump = Join-Path $OutDir 'forensics-dump.txt'
if (Test-Path -LiteralPath $dump) { Write-Host "Forensics: clues only, not answers. Open with:  notepad `"$dump`"" -ForegroundColor Yellow }
Write-Host "Not finished yet: do the 'After the script' checklist in COMPETITION-GUIDE." -ForegroundColor Yellow
Stop-Transcript | Out-Null
