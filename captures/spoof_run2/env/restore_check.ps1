$ErrorActionPreference = 'Continue'
$Art = 'C:\Users\admin\Documents\deepseek-harness\default-workspace\ovp-mythware\captures\spoof_run2\env\artifacts'
$dump = Join-Path $Art 'fw_rules_in_verbose.txt'
$log  = Join-Path $Art 'restore_check.txt'
$Utf8 = New-Object Text.UTF8Encoding($false)
$lines = New-Object System.Collections.Generic.List[string]
Remove-Item $log -Force -ErrorAction SilentlyContinue
function A([string]$s) { $lines.Add($s); [IO.File]::AppendAllText($log, $s + "`r`n", $Utf8); Write-Host $s }

$RuleNameLabel = [string]::Join('', [char[]]@(0x89C4,0x5219,0x540D,0x79F0))  # gui ze ming cheng

A "=== 1. current powershell block rules (before restore) ==="
$psBlocks = @(Get-NetFirewallRule -Direction Inbound -Action Block -Enabled True -ErrorAction SilentlyContinue |
    Where-Object { (Get-NetFirewallApplicationFilter -AssociatedNetFirewallRule $_ -ErrorAction SilentlyContinue).Program -match '(?i)powershell' })
foreach ($r in $psBlocks) {
    $pf = Get-NetFirewallPortFilter -AssociatedNetFirewallRule $r
    A ("  proto={0} profile=[{1}] enabled={2}" -f $pf.Protocol, $r.Profile, $r.Enabled)
    A ("  name={0}" -f $r.Name)
}

A ""
A "=== 2. restore Profile to 'Private, Public' (state observed at session start) ==="
foreach ($r in $psBlocks) {
    if ("$($r.Profile)" -ne 'Private, Public') {
        A ("  setting profile on {0} : [{1}] -> [Private, Public]" -f (Get-NetFirewallPortFilter -AssociatedNetFirewallRule $r).Protocol, $r.Profile)
        Set-NetFirewallRule -Name $r.Name -Profile Private,Public -Enabled True
    } else { A "  already Private, Public, no change" }
}

A ""
A "=== 3. verify after restore ==="
$psBlocks2 = @(Get-NetFirewallRule -Direction Inbound -Action Block -Enabled True -ErrorAction SilentlyContinue |
    Where-Object { (Get-NetFirewallApplicationFilter -AssociatedNetFirewallRule $_ -ErrorAction SilentlyContinue).Program -match '(?i)powershell' })
foreach ($r in $psBlocks2) {
    $pf = Get-NetFirewallPortFilter -AssociatedNetFirewallRule $r
    A ("  proto={0} profile=[{1}] enabled={2}" -f $pf.Protocol, $r.Profile, $r.Enabled)
}

A ""
A "=== 4. rule-name diff vs the 07:12:45 verbose dump ==="
$old = @{}
foreach ($ln in (Get-Content $dump -Encoding utf8)) {
    if ($ln -match ('^\s*' + [regex]::Escape($RuleNameLabel) + '\s*:\s*(.+)$')) { $old[$Matches[1].Trim()] = 1 }
}
A "  names in 07:12:45 dump = $($old.Count)"
$cur = @(Get-NetFirewallRule -ErrorAction SilentlyContinue | ForEach-Object { $_.DisplayName })
A "  rules now = $($cur.Count)"
$grouped = $cur | Group-Object | ForEach-Object { [pscustomobject]@{ n = $_.Name; c = $_.Count } }
$addedNames = @()
foreach ($g in $grouped) {
    $oldCount = 0
    if ($old.ContainsKey($g.n)) { $oldCount = 1 }
    if ($oldCount -eq 0) { $addedNames += ("{0} (x{1})" -f $g.n, $g.c) }
}
A "  display names present now but absent from dump = $($addedNames.Count)"
$addedNames | Select-Object -First 20 | ForEach-Object { A "    NEW: $_" }
if ($addedNames.Count -eq 0) { A "    (none: the count delta is duplicate display names, not new rules)" }

A ""
A "=== 5. final state ==="
A ("profiles: " + ((Get-NetFirewallProfile | Sort-Object Name | ForEach-Object { "$($_.Name)=$($_.Enabled)" }) -join ' '))
A ("ENVPROBE leftover = " + (@(Get-NetFirewallRule -DisplayName 'ENVPROBE-TMP-*' -ErrorAction SilentlyContinue)).Count)
A ("total rules = " + (@(Get-NetFirewallRule -ErrorAction SilentlyContinue)).Count)
[IO.File]::WriteAllLines($log, $lines, $Utf8)
