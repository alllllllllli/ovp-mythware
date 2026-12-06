$ErrorActionPreference = 'Continue'
$log = 'C:\Windows\Temp\cap\s1run3.log'
function W($m) { "$(Get-Date -Format 'HH:mm:ss.fff') $m" | Out-File $log -Append -Encoding UTF8 }
"$(Get-Date -Format o) s1run3 start pid=$PID" | Out-File $log -Encoding UTF8

Remove-Item 'C:\Windows\Temp\cap\s1diag.log', 'C:\Windows\Temp\cap\now.png' -ErrorAction SilentlyContinue
$code = Get-Content -Raw -LiteralPath 'C:\Windows\Temp\s1diag.ps1'
W ('code len=' + $code.Length)
$b64 = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($code))
W ('b64 len=' + $b64.Length)

try {
    $o = & 'C:\Windows\Temp\runin.ps1' -FilePath 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' -Arguments ('-NoProfile -EncodedCommand ' + $b64) -WorkDir 'C:\Windows\Temp\cap' *>&1 | Out-String
    W ('launch -> ' + $o.Trim())
} catch { W ('launch ERR ' + $_.Exception.Message) }

Start-Sleep -Seconds 15
W ('png=' + (Test-Path 'C:\Windows\Temp\cap\now.png') + ' diag=' + (Test-Path 'C:\Windows\Temp\cap\s1diag.log'))
if (Test-Path 'C:\Windows\Temp\cap\now.png') { W ('png bytes=' + (Get-Item 'C:\Windows\Temp\cap\now.png').Length) }
W '--- s1diag.log ---'
if (Test-Path 'C:\Windows\Temp\cap\s1diag.log') { (Get-Content 'C:\Windows\Temp\cap\s1diag.log' -Encoding UTF8 -Raw) | Out-File $log -Append -Encoding UTF8 }
W 's1run3 done'
