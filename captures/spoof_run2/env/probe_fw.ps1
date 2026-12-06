$ErrorActionPreference='Continue'
function Sec($t){ "`n===== $t =====" }

Sec "IDENTITY"
"whoami=$(whoami)"
"IsAdmin=$((New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator))"
"OS=$((Get-CimInstance Win32_OperatingSystem).Caption) build=$((Get-CimInstance Win32_OperatingSystem).BuildNumber)"
"DomainJoined=$((Get-CimInstance Win32_ComputerSystem).PartOfDomain) Domain=$((Get-CimInstance Win32_ComputerSystem).Domain)"

Sec "Get-NetFirewallProfile (elevated, full)"
Get-NetFirewallProfile | Select-Object Name,Enabled,DefaultInboundAction,DefaultOutboundAction,NotifyOnListen,LogAllowed,LogBlocked,LogFileName,LogMaxSizeKilobytes,AllowInboundRules,AllowLocalFirewallRules,AllowLocalIPsecRules,AllowUserApps,AllowUserPorts,AllowUnicastResponseToMulticast,DisabledInterfaceAliases | Format-List | Out-String -Width 200

Sec "netsh advfirewall show allprofiles"
netsh advfirewall show allprofiles

Sec "netsh advfirewall show currentprofile"
netsh advfirewall show currentprofile

Sec "RULE COUNTS"
$all = @(Get-NetFirewallRule -ErrorAction SilentlyContinue)
"TotalRules=$($all.Count)"
"--- by PolicyStoreSourceType"
$all | Group-Object PolicyStoreSourceType | Sort-Object Count -Descending | ForEach-Object { "  {0,-18} {1}" -f $_.Name,$_.Count }
"--- by Action"
$all | Group-Object Action | ForEach-Object { "  {0,-10} {1}" -f $_.Name,$_.Count }
"--- by Direction"
$all | Group-Object Direction | ForEach-Object { "  {0,-10} {1}" -f $_.Name,$_.Count }
"--- by Enabled"
$all | Group-Object Enabled | ForEach-Object { "  {0,-10} {1}" -f $_.Name,$_.Count }
"--- by Profile"
$all | Group-Object Profile | ForEach-Object { "  {0,-30} {1}" -f $_.Name,$_.Count }

Sec "INBOUND BLOCK + ENABLED  (leading suspects)"
$blk = @($all | Where-Object { $_.Direction -eq 'Inbound' -and $_.Action -eq 'Block' -and "$($_.Enabled)" -eq 'True' })
"Count=$($blk.Count)"
$blk | Sort-Object DisplayName | ForEach-Object {
  $n = $_.DisplayName
  $grp = $_.DisplayGroup
  $src = $_.PolicyStoreSourceType
  "  [$src] $n  (group=$grp)"
}

Sec "BLOCK-INBOUND rules that are GENERIC / catch-all looking"
$all | Where-Object { $_.Direction -eq 'Inbound' -and $_.Action -eq 'Block' -and "$($_.Enabled)" -eq 'True' } | ForEach-Object {
  $r = $_
  $af = @()
  try { $af = @(Get-NetFirewallAddressFilter -AssociatedNetFirewallRule $r -ErrorAction Stop) } catch {}
  $pf = @()
  try { $pf = @(Get-NetFirewallPortFilter -AssociatedNetFirewallRule $r -ErrorAction Stop) } catch {}
  $ap = @()
  try { $ap = @(Get-NetFirewallApplicationFilter -AssociatedNetFirewallRule $r -ErrorAction Stop) } catch {}
  $proto = ($pf | ForEach-Object { $_.Protocol }) -join ','
  $lport = ($pf | ForEach-Object { $_.LocalPort }) -join ','
  $rport = ($pf | ForEach-Object { $_.RemotePort }) -join ','
  $laddr = ($af | ForEach-Object { $_.LocalAddress }) -join ','
  $raddr = ($af | ForEach-Object { $_.RemoteAddress }) -join ','
  $app   = ($ap | ForEach-Object { $_.Program }) -join ','
  "RULE: $($r.DisplayName)"
  "   src=$($r.PolicyStoreSourceType) prof=$($r.Profile) proto=$proto lport=$lport rport=$rport laddr=$laddr raddr=$raddr app=$app svc=$($r.Service)"
}

Sec "ALLOW rules that would cover UDP 4705 or 5512"
$all | Where-Object { $_.Direction -eq 'Inbound' -and $_.Action -eq 'Allow' } | ForEach-Object {
  $r = $_
  $pf = @(); try { $pf = @(Get-NetFirewallPortFilter -AssociatedNetFirewallRule $r -ErrorAction Stop) } catch {}
  $hit = $false
  foreach ($p in $pf) {
    $lp = "$($p.LocalPort)"
    if ($lp -match '4705' -or $lp -match '5512' -or $lp -eq 'Any' -or $lp -eq '') { $hit = $true }
  }
  if ($hit) {
    $af=@(); try { $af = @(Get-NetFirewallAddressFilter -AssociatedNetFirewallRule $r -ErrorAction Stop) } catch {}
    $proto = ($pf | ForEach-Object { $_.Protocol }) -join ','
    $lport = ($pf | ForEach-Object { $_.LocalPort }) -join ','
    $raddr = ($af | ForEach-Object { $_.RemoteAddress }) -join ','
    "ALLOW: $($r.DisplayName) | src=$($r.PolicyStoreSourceType) en=$($r.Enabled) prof=$($r.Profile) proto=$proto lport=$lport raddr=$raddr"
  }
}

Sec "POLICY REGISTRY (reg query)"
$keys = @(
 'HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall',
 'HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\DomainProfile',
 'HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\StandardProfile',
 'HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile',
 'HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\PolicyVersion',
 'HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\DomainProfile\FirewallRules',
 'HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\StandardProfile\FirewallRules',
 'HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile\FirewallRules'
)
foreach ($k in $keys) {
  "--- reg query `"$k`""
  $o = & reg query $k 2>&1
  if ($LASTEXITCODE -ne 0) { "    (absent / exit=$LASTEXITCODE)" } else { $o | ForEach-Object { "    $_" } }
}

Sec "GPO-ENFORCED FIREWALL KEY (the 'GPO-store only' source)"
foreach ($k in @('HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall','HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Group Policy\History')) {
  if (Test-Path $k) { "EXISTS: $k" } else { "ABSENT: $k" }
}

Sec "MPSSVC service state"
Get-Service -Name MpsSvc,BFE,mpssvc -ErrorAction SilentlyContinue | Select-Object Name,DisplayName,Status,StartType | Format-Table -AutoSize | Out-String -Width 160

Sec "netsh advfirewall firewall show rule name=all dir=in (count + Block entries)"
$raw = & netsh advfirewall firewall show rule name=all dir=in 2>&1
"raw_lines=$($raw.Count)"
$txt = $raw -join "`n"
$blocks = [regex]::Matches($txt, '(?ms)^Rule Name:\s*(.+?)$')
"RuleNameCount=$($blocks.Count)"
$actBlocks = [regex]::Matches($txt, '(?m)^Action:\s*(.+?)\s*$')
"ActionBlockCount=$($actBlocks.Count)"
$byAct = @{}
foreach ($m in $actBlocks) { $v = $m.Groups[1].Value.Trim(); if (-not $byAct.ContainsKey($v)) { $byAct[$v]=0 }; $byAct[$v]++ }
"--- netsh action tally"
$byAct.GetEnumerator() | Sort-Object Value -Descending | ForEach-Object { "  {0,-20} {1}" -f $_.Key,$_.Value }
