$ErrorActionPreference = 'Continue'
$log = 'C:\Windows\Temp\cap\bisect.log'
function W($m) { "$(Get-Date -Format 'HH:mm:ss.fff') $m" | Out-File $log -Append -Encoding UTF8 }
"$(Get-Date -Format o) bisect start pid=$PID" | Out-File $log -Encoding UTF8
Remove-Item 'C:\Windows\Temp\cap\s1hello.log', 'C:\Windows\Temp\cap\s1diag.log', 'C:\Windows\Temp\cap\now.png' -ErrorAction SilentlyContinue
$exe = 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'
$cases = @(
    @{ n = 'A_file_hello'; a = '-NoProfile -ExecutionPolicy Bypass -File C:\Windows\Temp\s1hello.ps1' },
    @{ n = 'B_file_diag'; a = '-NoProfile -ExecutionPolicy Bypass -File C:\Windows\Temp\s1diag.ps1' },
    @{ n = 'C_cmd_diag'; a = '-NoProfile -ExecutionPolicy Bypass -Command "& C:\Windows\Temp\s1diag.ps1"' }
)
foreach ($c in $cases) {
    try {
        $o = & 'C:\Windows\Temp\runin.ps1' -FilePath $exe -Arguments $c.a -WorkDir 'C:\Windows\Temp\cap' *>&1 | Out-String
        W ($c.n + ' -> ' + $o.Trim())
    } catch { W ($c.n + ' ERR ' + $_.Exception.Message) }
    Start-Sleep -Seconds 7
    W ($c.n + ' s1hello=' + (Test-Path 'C:\Windows\Temp\cap\s1hello.log') + ' s1diag=' + (Test-Path 'C:\Windows\Temp\cap\s1diag.log') + ' png=' + (Test-Path 'C:\Windows\Temp\cap\now.png'))
}
W '--- s1hello.log ---'
if (Test-Path 'C:\Windows\Temp\cap\s1hello.log') { (Get-Content 'C:\Windows\Temp\cap\s1hello.log' -Encoding UTF8 -Raw).Trim() | Out-File $log -Append -Encoding UTF8 }
W '--- s1diag.log ---'
if (Test-Path 'C:\Windows\Temp\cap\s1diag.log') { (Get-Content 'C:\Windows\Temp\cap\s1diag.log' -Encoding UTF8 -Raw).Trim() | Out-File $log -Append -Encoding UTF8 }
W 'bisect done'
