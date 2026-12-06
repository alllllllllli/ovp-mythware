# shot_launch.ps1 - runs runin.ps1 so that snap.ps1 executes inside the active console session
$ErrorActionPreference = 'Continue'
New-Item -ItemType Directory -Force 'C:\Windows\Temp\cap' | Out-Null
$log = 'C:\Windows\Temp\shot_launch.log'
"launch at $(Get-Date -Format HH:mm:ss)" | Out-File $log -Encoding UTF8
try {
    & 'C:\Windows\Temp\runin.ps1' `
        -FilePath 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' `
        -Arguments '-NoProfile -ExecutionPolicy Bypass -File C:\Windows\Temp\snap.ps1' `
        -WorkDir 'C:\Windows\Temp\cap' *>> $log
} catch {
    "ERR: $($_.Exception.Message)" | Out-File $log -Append -Encoding UTF8
}
Start-Sleep -Seconds 4
$f = 'C:\Windows\Temp\cap\now.png'
if (Test-Path $f) {
    $i = Get-Item $f
    "png=$($i.Length) at $($i.LastWriteTime.ToString('HH:mm:ss'))" | Out-File $log -Append -Encoding UTF8
} else {
    'no png' | Out-File $log -Append -Encoding UTF8
}
