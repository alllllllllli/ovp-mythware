$ErrorActionPreference = 'Continue'
$log = 'C:\Windows\Temp\cap\s1probe.log'
function W($m) { "$(Get-Date -Format 'HH:mm:ss.fff') $m" | Out-File $log -Append -Encoding UTF8 }
"$(Get-Date -Format o) probe start pid=$PID" | Out-File $log -Encoding UTF8
Remove-Item 'C:\Windows\Temp\cap\p1.txt', 'C:\Windows\Temp\cap\p2.txt' -ErrorAction SilentlyContinue

try {
    W ('p1: ' + (& 'C:\Windows\Temp\runin.ps1' -FilePath 'C:\Windows\System32\cmd.exe' -Arguments '/c echo hello-1 2^>^&1 ^> C:\Windows\Temp\cap\p1.txt' -WorkDir 'C:\Windows\Temp\cap' *>&1 | Out-String).Trim())
} catch { W ('p1 ERR ' + $_.Exception.Message) }

try {
    W ('p2: ' + (& 'C:\Windows\Temp\runin.ps1' -FilePath 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' -Arguments '-NoProfile -ExecutionPolicy Bypass -Command "Set-Content -LiteralPath C:\Windows\Temp\cap\p2.txt -Value hello2"' -WorkDir 'C:\Windows\Temp\cap' *>&1 | Out-String).Trim())
} catch { W ('p2 ERR ' + $_.Exception.Message) }

Start-Sleep -Seconds 6
foreach ($f in 'C:\Windows\Temp\cap\p1.txt', 'C:\Windows\Temp\cap\p2.txt') {
    if (Test-Path $f) { W ("OK $f = " + (Get-Content $f -Raw)) } else { W "MISSING $f" }
}
W 'probe done'
