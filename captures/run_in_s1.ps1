# 通过 DshSys2 在 session 1 内执行 inspect_s1.ps1（该脚本已在 cap 目录）
$ErrorActionPreference='Continue'
$inner = 'C:\Windows\Temp\cap\inspect_s1.ps1'
if (-not (Test-Path $inner)) { Write-Output "missing $inner"; exit 1 }
$cmd = 'powershell.exe -NoProfile -ExecutionPolicy Bypass -File ' + $inner
Set-Content -Path 'C:\Windows\Temp\cap\launch.txt' -Value $cmd -Encoding UTF8
Remove-Item 'C:\Windows\Temp\cap\inspect.log' -Force -ErrorAction SilentlyContinue
schtasks /run /tn DshSys2 | Out-Null
Start-Sleep -Seconds 12
if (Test-Path 'C:\Windows\Temp\cap\inspect.log') { Get-Content 'C:\Windows\Temp\cap\inspect.log' -Raw } else { Write-Output "no inspect.log" }
