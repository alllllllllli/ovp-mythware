$ErrorActionPreference = 'Continue'
$d = 'C:\Users\admin\dcap'
New-Item -ItemType Directory -Force -Path $d | Out-Null
$log = "$d\regscan.log"
function W($m) { $m | Out-File $log -Append -Encoding UTF8 }
"$(Get-Date -Format o) start" | Out-File $log -Encoding UTF8

$needles = @('192.168.100.108', '192.168.100.142', '192.168.100')

function ScanHive($hive, $path) {
    try {
        $k = [Microsoft.Win32.Registry]::$hive.OpenSubKey($path)
        if ($k) { $k.Close() } else { return }
    } catch { return }
    $stack = New-Object System.Collections.Stack
    $stack.Push($path)
    $guard = 0
    while ($stack.Count -gt 0 -and $guard -lt 4000) {
        $guard++
        $cur = $stack.Pop()
        try { $sub = [Microsoft.Win32.Registry]::$hive.OpenSubKey($cur) } catch { continue }
        if (-not $sub) { continue }
        try {
            foreach ($vn in $sub.GetValueNames()) {
                $v = $null
                try { $v = $sub.GetValue($vn) } catch { }
                if ($v -eq $null) { continue }
                $s = $null
                if ($v -is [string]) { $s = $v }
                elseif ($v -is [byte[]]) { $s = [Text.Encoding]::ASCII.GetString($v) }
                elseif ($v -is [string[]]) { $s = ($v -join ' ') }
                else { $s = [string]$v }
                foreach ($n in $needles) {
                    if ($s -and $s.Contains($n)) {
                        W ("HIT $hive\$cur`n     value='$vn' type=" + $v.GetType().Name + " data=" + ($s -replace "`r|`n", ' '))
                        break
                    }
                }
            }
            foreach ($sn in $sub.GetSubKeyNames()) { $stack.Push(($cur.TrimEnd('\') + '\' + $sn)) }
        } catch { }
        finally { $sub.Close() }
    }
}

W '--- HKLM\SOFTWARE scan (WOW6432Node + native) ---'
foreach ($p in @('SOFTWARE\WOW6432Node', 'SOFTWARE')) { ScanHive 'LocalMachine' $p }
W '--- module list of StudentMain for reference ---'
$p = Get-Process StudentMain -ErrorAction SilentlyContinue
if ($p) { W ('pid=' + $p.Id) }
W 'done'