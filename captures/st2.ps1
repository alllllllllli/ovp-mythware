$ErrorActionPreference='SilentlyContinue'
$p = Get-Process TeacherMain
if ($p) {
    Write-Output ("TeacherMain pid=" + $p.Id + " session=" + $p.SessionId + " responding=" + $p.Responding + " title=[" + $p.MainWindowTitle + "]")
} else { Write-Output "TeacherMain NOT RUNNING" }
Write-Output "--- UDP 4705 ---"
Get-NetUDPEndpoint -LocalPort 4705 | ForEach-Object { Write-Output ("  " + $_.LocalAddress + ":" + $_.LocalPort + " pid=" + $_.OwningProcess) }
Write-Output "--- cap dir dlg.log ---"
if (Test-Path 'C:\Windows\Temp\cap\dlg.log') { Get-Content 'C:\Windows\Temp\cap\dlg.log' -Raw } else { Write-Output "  (none)" }
Write-Output "--- s1_screen.png ---"
if (Test-Path 'C:\Windows\Temp\cap\s1_screen.png') { Write-Output ("  bytes=" + (Get-Item 'C:\Windows\Temp\cap\s1_screen.png').Length) } else { Write-Output "  (none)" }
