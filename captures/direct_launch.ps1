$ErrorActionPreference='Continue'
$log='C:\Windows\Temp\cap\direct.log'
function W($m){ "$(Get-Date -Format 'HH:mm:ss.fff') $m" | Out-File $log -Append -Encoding utf8 }
"=== direct $(Get-Date -Format o) session=$((Get-Process -Id $PID).SessionId) admin=$([Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole('Administrators')) ===" | Out-File $log -Encoding utf8
if (Test-Path 'C:\Windows\Temp\cap\sys_launch2.ps1') {
    W "running sys_launch2.ps1 directly"
    & 'C:\Windows\Temp\cap\sys_launch2.ps1' *>> $log
} else { W "sys_launch2.ps1 missing" }
W "--- sys2.log ---"
if (Test-Path 'C:\Windows\Temp\cap\sys2.log') { Get-Content 'C:\Windows\Temp\cap\sys2.log' -Tail 10 | Out-File $log -Append -Encoding utf8 }
W "done"
Get-Content $log -Raw
