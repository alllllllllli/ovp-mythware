# 建一次性 SYSTEM 任务把脚本投进 session1，跑完即删
param([string]$Target = 'C:\Windows\Temp\cap\signin_inspect.ps1', [int]$Wait = 14)
$ErrorActionPreference = 'Continue'

# 先删旧任务
schtasks /delete /tn DshInsp /f 2>&1 | Out-Null

# 写 launch.txt（ascii，避免 BOM）
$cmd = 'powershell.exe -NoProfile -ExecutionPolicy Bypass -File ' + $Target
Set-Content -Path 'C:\Windows\Temp\cap\launch.txt' -Value $cmd -Encoding ascii

# 建任务：SYSTEM 身份跑 sys_launch2.ps1（它内部用 explorer token 注入 session1）
schtasks /create /tn DshInsp /tr "powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\Windows\Temp\cap\sys_launch2.ps1" /sc once /st 23:59 /ru SYSTEM /rl HIGHEST /f 2>&1 | Out-String | Write-Output

Remove-Item 'C:\Windows\Temp\cap\si.log' -Force -ErrorAction SilentlyContinue
schtasks /run /tn DshInsp 2>&1 | Out-String | Write-Output
Start-Sleep -Seconds $Wait

# 清理任务
schtasks /delete /tn DshInsp /f 2>&1 | Out-Null

if (Test-Path 'C:\Windows\Temp\cap\si.log') { Get-Content 'C:\Windows\Temp\cap\si.log' -Raw } else { Write-Output "(no si.log)" }
