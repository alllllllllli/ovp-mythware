$ErrorActionPreference='Continue'
Write-Output "=== task status ==="
schtasks /query /tn DshSys2 /fo LIST 2>&1 | Select-String -Pattern '状态|Status|下次|Next'
Write-Output "=== end task then run ==="
schtasks /end /tn DshSys2 2>&1
Start-Sleep -Seconds 2
$inner='C:\Windows\Temp\cap\dlg_children.ps1'
Set-Content -Path 'C:\Windows\Temp\cap\launch.txt' -Value ('powershell.exe -NoProfile -ExecutionPolicy Bypass -File ' + $inner) -Encoding ascii
Remove-Item 'C:\Windows\Temp\cap\dlg.log' -Force -ErrorAction SilentlyContinue
schtasks /run /tn DshSys2 2>&1
Start-Sleep -Seconds 12
if (Test-Path 'C:\Windows\Temp\cap\dlg.log') { Get-Content 'C:\Windows\Temp\cap\dlg.log' -Raw } else { Write-Output 'no log'; Get-Content 'C:\Windows\Temp\cap\sys2.log' -Tail 6 }
