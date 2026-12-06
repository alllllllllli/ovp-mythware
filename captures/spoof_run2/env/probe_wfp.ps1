$ErrorActionPreference='Continue'
function Sec($t){ "`n===== $t =====" }

Sec "INTERFACE 14 BINDINGS"
Get-NetAdapter -InterfaceIndex 14 -ErrorAction SilentlyContinue | Get-NetAdapterBinding -AllBindings -ErrorAction SilentlyContinue |
  Select-Object ComponentID,DisplayName,Enabled | Format-Table -AutoSize | Out-String -Width 160

Sec "INTERFACE 14 raw details"
Get-NetAdapter -InterfaceIndex 14 | Format-List ifIndex,Name,InterfaceDescription,InterfaceGuid,MacAddress,Status,MediaConnectionState,PnPDeviceID,DriverProvider,DriverVersion | Out-String -Width 200

Sec "ALL Block rules including DISABLED"
$all = @(Get-NetFirewallRule -ErrorAction SilentlyContinue)
$blk = @($all | Where-Object { $_.Action -eq 'Block' })
"BlockRulesTotal=$($blk.Count)"
foreach ($r in $blk) {
  $pf=@(); try{ $pf=@(Get-NetFirewallPortFilter -AssociatedNetFirewallRule $r -ErrorAction Stop)}catch{}
  $af=@(); try{ $af=@(Get-NetFirewallAddressFilter -AssociatedNetFirewallRule $r -ErrorAction Stop)}catch{}
  $ap=@(); try{ $ap=@(Get-NetFirewallApplicationFilter -AssociatedNetFirewallRule $r -ErrorAction Stop)}catch{}
  "$($r.Direction)/$(if("$($r.Enabled)" -eq 'True'){'ENABLED'}else{'disabled'}) $($r.DisplayName)"
  "    dir=$($r.Direction) prof=$($r.Profile) proto=$(($pf|ForEach-Object{$_.Protocol}) -join ',') lport=$(($pf|ForEach-Object{$_.LocalPort}) -join ',') rport=$(($pf|ForEach-Object{$_.RemotePort}) -join ',') raddr=$(($af|ForEach-Object{$_.RemoteAddress}) -join ',') app=$(($ap|ForEach-Object{$_.Program}) -join ',')"
}

Sec "RULES mentioning python / .py / 4705 / 5512 / 225.2.2.1"
foreach ($r in $all) {
  $ap=@(); try{ $ap=@(Get-NetFirewallApplicationFilter -AssociatedNetFirewallRule $r -ErrorAction Stop)}catch{}
  $pf=@(); try{ $pf=@(Get-NetFirewallPortFilter -AssociatedNetFirewallRule $r -ErrorAction Stop)}catch{}
  $app = ($ap|ForEach-Object{$_.Program}) -join ','
  $lp  = ($pf|ForEach-Object{$_.LocalPort}) -join ','
  if ($app -match 'python' -or $lp -match '^(4705|5512)$' -or $r.DisplayName -match 'python|4705|5512') {
    "  [$("$($r.Enabled)")/$($r.Action)/$($r.Direction)] $($r.DisplayName) prof=$($r.Profile) proto=$(($pf|ForEach-Object{$_.Protocol}) -join ',') lport=$lp app=$app"
  }
}

Sec "NON-MICROSOFT NETWORK FILTER DRIVERS (Win32_SystemDriver, net class)"
$netClassGuid = '{4d36e974-e325-11ce-bfc1-08002be10318}'
$svc = Get-CimInstance Win32_SystemDriver -ErrorAction SilentlyContinue
"TotalSystemDrivers=$($svc.Count)"
$cand = $svc | Where-Object { $_.PathName -and ($_.Name -match 'wfp|ndis|net|fw|av|def|epp|flt|kav|qq|360|huorong|sangfor|symantec|mcafee|kaspersky|eset|avast|avg|bitdefender|trend|cisco|zscaler|netskope|paloalto|fortinet|forcepoint|checkpoint|sophos|watchguard|crowdstrike|carbon|cortex|sentinel|cylance|trap|juniper|wireshark|npcap|winpcap|pcap' ) }
"SuspectCandidates=$($cand.Count)"
$cand | Select-Object Name,DisplayName,State,StartMode | Sort-Object Name | Format-Table -AutoSize | Out-String -Width 160

Sec "ALL running drivers NOT in system32\drivers OR signed by non-MS (network class members)"
$netDrv = Get-CimInstance Win32_PnPSignedDriver -ErrorAction SilentlyContinue | Where-Object { $_.DeviceClass -eq 'NET' } | Select-Object DeviceName,DriverProviderName,DriverVersion,InfName,DeviceID
$netDrv | Format-Table -AutoSize | Out-String -Width 220

Sec "SERVICES: non-Microsoft, network-ish (name/display fuzzy)"
Get-Service | Where-Object {
  $_.Name -match 'wfp|ndis|net|fw|fire|av|def|epp|flt|kav|qq|360|huorong|sangfor|symantec|mcafee|kaspersky|eset|avast|avg|bitdefender|trend|cisco|zscaler|netskope|fortinet|sophos|crowdstrike|sentinel|cylance|juniper|npcap|pcap|tap|vpn|proxy|mihomo|clash|vnt|wwnet|meta'
} | Select-Object Name,DisplayName,Status,StartType | Sort-Object Name | Format-Table -AutoSize | Out-String -Width 170

Sec "fltmc filters"
fltmc filters 2>&1

Sec "fltmc instances (summary count)"
(fltmc instances 2>&1 | Measure-Object).Count

Sec "ACTIVE STORE rules (what the engine actually enforces)"
$act = @(Get-NetFirewallRule -PolicyStore ActiveStore -ErrorAction SilentlyContinue)
"ActiveStoreRules=$($act.Count)"
if ($act.Count -gt 0) {
  "--- ActiveStore by Action"
  $act | Group-Object Action | ForEach-Object { "  $($_.Name) $($_.Count)" }
  "--- ActiveStore inbound block enabled"
  $act | Where-Object { $_.Direction -eq 'Inbound' -and $_.Action -eq 'Block' -and "$($_.Enabled)" -eq 'True' } | ForEach-Object { "  $($_.DisplayName) prof=$($_.Profile)" }
}

Sec "WFP: providers / callouts summary"
$wfp = "$env:TEMP\wfp_filters_env.xml"
if (Test-Path $wfp) { Remove-Item $wfp -Force -ErrorAction SilentlyContinue }
$o = & netsh wfp show filters file="$wfp" 2>&1
"netsh_exit=$LASTEXITCODE"
$o | ForEach-Object { "  $_" }
if (Test-Path $wfp) {
  $fi = Get-Item $wfp
  "xml_size=$($fi.Length) bytes"
  try {
    [xml]$x = Get-Content $wfp -Raw
    $items = $x.wfpdiag.filters.item
    "filter_items=$($items.Count)"
    "--- filters per provider"
    $items | Group-Object providerKey | Sort-Object Count -Descending | Select-Object -First 25 | ForEach-Object {
      "  providerKey=$($_.Name) count=$($_.Count)"
    }
    "--- provider KEYS referenced (distinct)"
    ($items | ForEach-Object { $_.providerKey } | Sort-Object -Unique) -join "`n"
  } catch { "XML PARSE FAIL: $($_.Exception.Message)" }
  Remove-Item $wfp -Force -ErrorAction SilentlyContinue
  "temp xml removed: $(-not (Test-Path $wfp))"
}

Sec "WFP: state -> provider display names"
$st = "$env:TEMP\wfp_state_env.xml"
if (Test-Path $st) { Remove-Item $st -Force -ErrorAction SilentlyContinue }
& netsh wfp show state file="$st" 2>&1 | Out-Null
if (Test-Path $st) {
  "state_size=$((Get-Item $st).Length)"
  try {
    [xml]$s = Get-Content $st -Raw
    $provs = $s.wfpstate.wfpsProviders.wfpsProvider
    "providers=$($provs.Count)"
    $provs | ForEach-Object { "  key=$($_.providerKey) name=$($_.displayData.name) flags=$($_.flags) svc=$($_.serviceName)" }
  } catch { "STATE XML PARSE FAIL: $($_.Exception.Message)" }
  Remove-Item $st -Force -ErrorAction SilentlyContinue
}
