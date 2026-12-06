$ErrorActionPreference='Optimize'
$Art='C:\Users\admin\Documents\deepseek-harness\default-workspace\ovp-mythware\captures\spoof_run2\env\artifacts'
$dump=Join-Path $Art 'fw_rules_in_verbose.txt'
$L=[string]::Join('', [char[]]@(0x89C4,0x5219,0x540D,0x79F0))
$oldName=@{}
foreach($ln in (Get-Content $dump -Encoding utf8)){
  if($ln -match ('^\s*' + [regex]::Escape($L) + '\s*:\s*(.+)\s*$')){ $oldName[$Matches[1].Trim()]=1 }
}
"dump unique inbound display names = $($oldName.Count)"
$inb=@(Get-NetFirewallRule -Direction Inbound -ErrorAction SilentlyContinue)
"current inbound rules = $($inb.Count)"
$curName=@{}
foreach($r in $inb){ $d=$r.DisplayName; if(-not $curName.ContainsKey($d)){$curName[$d]=0}; $curName[$d]++ }
"current unique inbound display names = $($curName.Count)"
"--- inbound display names NOT present in the 07:12 dump ---"
$new=@()
foreach($k in $curName.Keys){ if(-not $oldName.ContainsKey($k)){ $new += ("{0} (x{1})" -f $k,$curName[$k]) } }
"count=$($new.Count)"
$new | Sort-Object | ForEach-Object { "   NEW: $_" }
"--- inbound rules whose DisplayName is a bare .exe (notification-generated) ---"
foreach($r in $inb){ if($r.DisplayName -match '\.exe$'){
  $ap=Get-NetFirewallApplicationFilter -AssociatedNetFirewallRule $r -ErrorAction SilentlyContinue
  $pf=Get-NetFirewallPortFilter -AssociatedNetFirewallRule $r -ErrorAction SilentlyContinue
  "   [$($r.Enabled)/$($r.Action)] $($r.DisplayName) proto=$($pf.Protocol) prof=$($r.Profile) prog=$($ap.Program)"
}}