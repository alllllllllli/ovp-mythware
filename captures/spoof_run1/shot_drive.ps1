# shot_drive.ps1 - create/run/delete a one-shot SYSTEM task that triggers shot_launch.ps1
$ErrorActionPreference = 'Continue'
$tn = 'DshShot'
Remove-Item 'C:\Windows\Temp\cap\now.png' -ErrorAction SilentlyContinue
& schtasks /delete /tn $tn /f 2>$null | Out-Null
& schtasks /create /tn $tn /tr "powershell -NoProfile -ExecutionPolicy Bypass -File C:\Windows\Temp\shot_launch.ps1" /sc ONCE /st 23:58 /ru SYSTEM /rl HIGHEST /f | Out-Null
& schtasks /run /tn $tn | Out-Null
Start-Sleep -Seconds 12
& schtasks /delete /tn $tn /f 2>$null | Out-Null
Get-Content 'C:\Windows\Temp\shot_launch.log' -Encoding UTF8 -ErrorAction SilentlyContinue
$f = 'C:\Windows\Temp\cap\now.png'
if (Test-Path $f) { 'RESULT=' + (Get-Item $f).Length + '@' + (Get-Item $f).LastWriteTime.ToString('HH:mm:ss') } else { 'RESULT=missing' }
