$ErrorActionPreference = 'Continue'
$log = 'C:\Windows\Temp\cap\bisect2.log'
function W($m) { "$(Get-Date -Format 'HH:mm:ss.fff') $m" | Out-File $log -Append -Encoding UTF8 }
"$(Get-Date -Format o) bisect2 start pid=$PID" | Out-File $log -Encoding UTF8

$t1 = 'C:\Windows\Temp\t1.ps1'
Set-Content -LiteralPath $t1 -Value "'d1 ok' | Out-File 'C:\Windows\Temp\cap\d1.txt' -Encoding UTF8" -Encoding ASCII
W ('t1 len=' + (Get-Item $t1).Length)
foreach ($f in 'd1', 'd3', 'd4') { Remove-Item ("C:\Windows\Temp\cap\$f.txt") -ErrorAction SilentlyContinue }

$exe = 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'
$payload = "'d4 ok' | Out-File 'C:\Windows\Temp\cap\d4.txt' -Encoding UTF8`n(Get-ExecutionPolicy -List | Out-String) | Out-File 'C:\Windows\Temp\cap\d4.txt' -Append -Encoding UTF8`n(`"child pid=$PID sess=`" + (Get-Process -Id $PID).SessionId + `" user=`" + [Environment]::UserName) | Out-File 'C:\Windows\Temp\cap\d4.txt' -Append -Encoding UTF8"
$b64 = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($payload))
Set-Content -LiteralPath 'C:\Windows\Temp\b64.txt' -Value $b64 -Encoding ASCII

$cases = @(
    @{ n = 'D_file'; a = '-NoProfile -ExecutionPolicy Bypass -File ' + $t1 },
    @{ n = 'E_amp'; a = '-NoProfile -ExecutionPolicy Bypass -Command "& ''' + $t1 + '''"' },
    @{ n = 'F_inline'; a = '-NoProfile -Command "Get-Date | Out-File C:\Windows\Temp\cap\d3.txt"' },
    @{ n = 'G_encoded'; a = '-NoProfile -EncodedCommand ' + $b64 }
)
foreach ($c in $cases) {
    try {
        $o = & 'C:\Windows\Temp\runin.ps1' -FilePath $exe -Arguments $c.a -WorkDir 'C:\Windows\Temp\cap' *>&1 | Out-String
        W ($c.n + ' -> ' + $o.Trim())
    } catch { W ($c.n + ' ERR ' + $_.Exception.Message) }
    Start-Sleep -Seconds 6
    W ($c.n + ' d1=' + (Test-Path 'C:\Windows\Temp\cap\d1.txt') + ' d3=' + (Test-Path 'C:\Windows\Temp\cap\d3.txt') + ' d4=' + (Test-Path 'C:\Windows\Temp\cap\d4.txt'))
}
W '--- contents ---'
foreach ($f in 'd1', 'd3', 'd4') {
    if (Test-Path "C:\Windows\Temp\cap\$f.txt") { W ("$f = " + (Get-Content "C:\Windows\Temp\cap\$f.txt" -Encoding UTF8 -Raw)) }
}
W 'bisect2 done'
