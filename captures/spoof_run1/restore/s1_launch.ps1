$ErrorActionPreference = 'Continue'
New-Item -ItemType Directory -Force 'C:\Windows\Temp\cap' | Out-Null
$log = 'C:\Windows\Temp\s1_launch.log'
"launch at $(Get-Date -Format HH:mm:ss)" | Out-File $log -Encoding UTF8
try {
    & 'C:\Windows\Temp\runin.ps1' -FilePath 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' -Arguments '-NoProfile -ExecutionPolicy Bypass -File C:\Windows\Temp\s1diag.ps1' -WorkDir 'C:\Windows\Temp\cap' *>> $log
} catch {
    "ERR: $($_.Exception.Message)" | Out-File $log -Append -Encoding UTF8
}
Start-Sleep -Seconds 8
"done at $(Get-Date -Format HH:mm:ss)" | Out-File $log -Append -Encoding UTF8
