$ErrorActionPreference = 'Continue'
$Art = 'C:\Users\admin\Documents\deepseek-harness\default-workspace\ovp-mythware\captures\spoof_run2\env\artifacts'
$Utf8 = New-Object Text.UTF8Encoding($false)
$log = Join-Path $Art 'gpo_log.txt'
$lines = New-Object System.Collections.Generic.List[string]
function A([string]$s) { $lines.Add($s); Write-Host $s }

# Chinese literals built from code points so this file stays pure ASCII.
$CN_FW   = [string]::Concat([char]0x9632,[char]0x706B,[char]0x5899)          # fang huo qiang
$CN_WIN  = 'Windows ' + $CN_FW
$CN_GP   = [string]::Concat([char]0x7B56,[char]0x7565)                        # ce lue

A "=== gpresult /scope computer /r ==="
$o = & gpresult /scope computer /r 2>&1
$o | Select-Object -First 60 | ForEach-Object { A "  $_" }

A ""
A "=== gpresult /h <file> /f ==="
$h = Join-Path $Art 'gpresult_env.html'
Remove-Item $h -Force -ErrorAction SilentlyContinue
$o2 = & gpresult /h $h /f 2>&1
$o2 | ForEach-Object { A "  $_" }
if (Test-Path $h) {
    A "html size=$((Get-Item $h).Length)"
    $txt = Get-Content $h -Raw -Encoding utf8
    A ("has '" + $CN_WIN + "' : " + ($txt.Contains($CN_WIN)))
    A ("has '" + $CN_FW + "'     : " + ($txt.Contains($CN_FW)))
    A "has 'WindowsFirewall' : $($txt.Contains('WindowsFirewall'))"
    A "has 'Windows Firewall' : $($txt.Contains('Windows Firewall'))"
    $m = [regex]::Matches($txt, '(?is)(WindowsFirewall|Windows\s*Firewall|' + [regex]::Escape($CN_FW) + ')[^<]{0,60}')
    A "context hits=$($m.Count)"
    foreach ($x in ($m | Select-Object -First 15)) { A ("  CTX: " + ($x.Value -replace '\s+',' ')) }
} else { A "gpresult /h produced no file" }

A ""
A "=== registry: policy firewall keys ==="
foreach ($k in @('HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall',
                 'HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\DomainProfile',
                 'HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\StandardProfile',
                 'HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile')) {
    A ("  {0} -> exists={1}" -f $k, (Test-Path $k))
}
$rk = & reg query 'HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall' 2>&1
A ("  reg query exit=$LASTEXITCODE :: " + (($rk | Out-String).Trim()))

A ""
A "=== rule provenance ==="
$all = @(Get-NetFirewallRule -ErrorAction SilentlyContinue)
A "  total=$($all.Count)"
$all | Group-Object PolicyStoreSourceType | ForEach-Object { A "  SourceType $($_.Name) = $($_.Count)" }
$all | Group-Object PolicyStoreSource       | ForEach-Object { A "  PolicyStore $($_.Name) = $($_.Count)" }

A ""
A "=== applied GPO names (from HTML, ASCII-filtered) ==="
if (Test-Path $h) {
    $txt = Get-Content $h -Raw -Encoding utf8
    $g = [regex]::Matches($txt, '(?is)<td[^>]*>\s*([^<]{3,120}?)\s*</td>')
    $seen = @{}
    $n = 0
    foreach ($x in $g) {
        $v = $x.Groups[1].Value.Trim()
        if ($v -match 'Policy|GPO|Firewall|Registry|Security' -and -not $seen.ContainsKey($v)) {
            $seen[$v] = 1; A "  $v"; $n++
            if ($n -ge 25) { break }
        }
    }
}
[IO.File]::WriteAllLines($log, $lines, $Utf8)
