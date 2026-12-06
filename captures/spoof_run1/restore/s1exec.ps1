$ErrorActionPreference = 'Continue'
$log = 'C:\Windows\Temp\s1exec.log'
"$(Get-Date -Format o) start pid=$PID" | Out-File $log -Encoding UTF8
$target = (Get-Content -LiteralPath 'C:\Windows\Temp\s1target.txt' -Raw).Trim()
if (-not (Test-Path -LiteralPath $target)) { "TARGET MISSING $target" | Out-File $log -Append -Encoding UTF8; return }
$code = Get-Content -Raw -Encoding UTF8 -LiteralPath $target
$b64 = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($code))
("target=$target code=" + $code.Length + " b64=" + $b64.Length) | Out-File $log -Append -Encoding UTF8
try {
    $o = & 'C:\Windows\Temp\runin.ps1' -FilePath 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' -Arguments ('-NoProfile -WindowStyle Hidden -EncodedCommand ' + $b64) -WorkDir 'C:\Windows\Temp\cap' *>&1 | Out-String
    ('launch -> ' + $o.Trim()) | Out-File $log -Append -Encoding UTF8
} catch { ('launch ERR ' + $_.Exception.Message) | Out-File $log -Append -Encoding UTF8 }
Start-Sleep -Seconds 22
('done ' + (Get-Date -Format 'HH:mm:ss')) | Out-File $log -Append -Encoding UTF8
