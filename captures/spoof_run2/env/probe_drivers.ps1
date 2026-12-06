$ErrorActionPreference='Continue'
function Sec($t){ "`n===== $t =====" }

Sec "WFP lightweight filter components registered system-wide"
Get-NetFirewallProfile | Select-Object Name,Enabled | Format-Table -AutoSize | Out-String -Width 80
$nf = Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Control\Network' -ErrorAction SilentlyContinue
"Network control subkeys=$($nf.Count)"

Sec "NDIS filter/lightweight drivers (net class, all providers)"
Get-CimInstance Win32_PnPSignedDriver -ErrorAction SilentlyContinue |
  Where-Object { $_.DeviceClass -eq 'NET' } |
  Select-Object DeviceName,DriverProviderName,DriverVersion,InfName |
  Sort-Object DriverProviderName |
  Format-Table -AutoSize | Out-String -Width 220

Sec "NON-MICROSOFT services that are RUNNING and network-capable"
$pat = 'wfp|ndis|net|fw|fire|av|def|epp|flt|kav|qq|360|huorong|sangfor|symantec|mcafee|kaspersky|eset|avast|avg|bitdefender|trend|cisco|zscaler|netskope|fortinet|sophos|crowdstrike|sentinel|cylance|juniper|npcap|pcap|tap|vpn|proxy|mihomo|clash|vnt|wwnet|meta|iroh'
Get-Service | Where-Object { $_.Status -eq 'Running' -and $_.Name -match $pat } |
  Select-Object Name,DisplayName,StartType | Sort-Object Name |
  Format-Table -AutoSize | Out-String -Width 180

Sec "fltmc filters"
fltmc filters 2>&1

Sec "fltmc instances count"
$fi = fltmc instances 2>&1
"lines=$($fi.Count)"
$fi | Select-Object -First 40

Sec "ACTIVE STORE - the policy the engine actually enforces"
$act = @(Get-NetFirewallRule -PolicyStore ActiveStore -ErrorAction SilentlyContinue)
"ActiveStoreRules=$($act.Count)"
$act | Group-Object Action | ForEach-Object { "  Action=$($_.Name) count=$($_.Count)" }
$act | Group-Object PolicyStoreSourceType | ForEach-Object { "  Src=$($_.Name) count=$($_.Count)" }
"--- ActiveStore inbound Block enabled:"
$ab = @($act | Where-Object { $_.Direction -eq 'Inbound' -and $_.Action -eq 'Block' -and "$($_.Enabled)" -eq 'True' })
"count=$($ab.Count)"
$ab | ForEach-Object { "   $($_.DisplayName) prof=$($_.Profile) src=$($_.PolicyStoreSourceType)" }

Sec "Do any ACTIVE-STORE rules mention our ports?"
$apAll = @(Get-NetFirewallPortFilter -ErrorAction SilentlyContinue)
"PortFilterObjects=$($apAll.Count)"
$apAll | Where-Object { "$($_.LocalPort)" -match '^(4705|5512)$' } | ForEach-Object { "  hit lport=$($_.LocalPort) proto=$($_.Protocol)" }

Sec "Precedence check: is there a Block rule that wins over Allow for our traffic?"
"Policy reminder from docs: Block rules are evaluated before Allow rules; an enabled block match drops the packet regardless of allow rules."
"Enabled inbound Block rules targeting interpreter binaries:"
Get-NetFirewallRule -ErrorAction SilentlyContinue | Where-Object { $_.Action -eq 'Block' -and $_.Direction -eq 'Inbound' } | ForEach-Object {
  $r=$_
  $app = (Get-NetFirewallApplicationFilter -AssociatedNetFirewallRule $r -ErrorAction SilentlyContinue).Program
  "  en=$($r.Enabled) prof=$($r.Profile) app=$app"
}
