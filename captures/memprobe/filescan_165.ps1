$ErrorActionPreference = 'Continue'
$d = 'C:\Users\admin\dcap'
New-Item -ItemType Directory -Force -Path $d | Out-Null
$log = "$d\filescan.log"
function W($m) { $m | Out-File $log -Append -Encoding UTF8 }
"$(Get-Date -Format o) start" | Out-File $log -Encoding UTF8

$roots = @(
    'C:\Program Files (x86)\Mythware',
    'C:\ProgramData\Mythware',
    "$env:USERPROFILE\AppData\Roaming\Mythware",
    "$env:USERPROFILE\AppData\Local\Mythware",
    'C:\Windows\SysWOW64\config\systemprofile\AppData\Roaming\Mythware'
) | Where-Object { Test-Path $_ }

$needles = @(
    @{ n = 'ASC-108'; b = [Text.Encoding]::ASCII.GetBytes('192.168.100.108') },
    @{ n = 'BE-108';  b = [byte[]](0xC0,0xA8,0x64,0x6C) },
    @{ n = 'ASC-142'; b = [Text.Encoding]::ASCII.GetBytes('192.168.100.142') }
)

$hits = 0
$scanned = 0
foreach ($r in $roots) {
    W ('--- root: ' + $r)
    $files = Get-ChildItem -Path $r -Recurse -File -ErrorAction SilentlyContinue |
             Where-Object { $_.Length -lt 32MB }
    foreach ($f in $files) {
        $scanned++
        try { $b = [IO.File]::ReadAllBytes($f.FullName) } catch { continue }
        foreach ($nd in $needles) {
            $pat = $nd.b
            $found = @()
            for ($i = 0; $i + $pat.Length -le $b.Length; $i++) {
                if ($b[$i] -ne $pat[0]) { continue }
                $ok = $true
                for ($j = 1; $j -lt $pat.Length; $j++) { if ($b[$i + $j] -ne $pat[$j]) { $ok = $false; break } }
                if ($ok) { $found += $i; if ($found.Count -ge 6) { break } }
            }
            if ($found.Count -gt 0) {
                $hits++
                W ('HIT ' + $nd.n + ' ' + $f.FullName + ' size=' + $f.Length + ' offsets=' + (($found | ForEach-Object { '0x' + $_.ToString('X') }) -join ','))
            }
        }
    }
}
W ('STATS scanned=' + $scanned + ' hitFiles=' + $hits)
W 'done'