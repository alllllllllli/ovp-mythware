$ErrorActionPreference='Continue'
"=== FINAL VERIFY ==="
"time=" + (Get-Date).ToString('o')
"profiles: " + ((Get-NetFirewallProfile | Sort-Object Name | ForEach-Object { "$($_.Name)=$($_.Enabled)" }) -join ' ')
$n = @(Get-NetFirewallRule -DisplayName 'ENVPROBE-TMP-*' -ErrorAction SilentlyContinue)
"ENVPROBE leftover rules = $($n.Count)"
$all = @(Get-NetFirewallRule -ErrorAction SilentlyContinue)
"total rules = $($all.Count)"
"block rules total = " + (@($all | Where-Object { $_.Action -eq 'Block' -and $_.Direction -eq 'Inbound' }).Count)
foreach ($r in @($all | Where-Object { $_.Action -eq 'Block' -and $_.Direction -eq 'Inbound' })) {
  $pf = Get-NetFirewallPortFilter -AssociatedNetFirewallRule $r
  "  [$($r.Enabled)] $($r.DisplayName) proto=$($pf.Protocol) prof=$($r.Profile)"
}
"python allow rules:"
foreach ($r in @($all | Where-Object { $_.Action -eq 'Allow' -and $_.Direction -eq 'Inbound' })) {
  $ap = Get-NetFirewallApplicationFilter -AssociatedNetFirewallRule $r -ErrorAction SilentlyContinue
  if ("$($ap.Program)" -match '(?i)python') { $pf = Get-NetFirewallPortFilter -AssociatedNetFirewallRule $r; "  [$($r.Enabled)] $($r.DisplayName) proto=$($pf.Protocol) prof=$($r.Profile) prog=$($ap.Program)" }
}
"netsh LocalFirewallRules line:"
netsh advfirewall show allprofiles state