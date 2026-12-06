$ErrorActionPreference='Continue'
Write-Output "=== DshSys2 task ==="
schtasks /query /tn DshSys2 /fo LIST 2>&1
Write-Output "=== launch.txt content ==="
if (Test-Path 'C:\Windows\Temp\cap\launch.txt') { Get-Content 'C:\Windows\Temp\cap\launch.txt' -Raw }
Write-Output "=== rs.log tail ==="
if (Test-Path 'C:\Windows\Temp\cap\rs.log') { Get-Content 'C:\Windows\Temp\cap\rs.log' -Tail 15 }
Write-Output "=== sys2.log tail ==="
if (Test-Path 'C:\Windows\Temp\cap\sys2.log') { Get-Content 'C:\Windows\Temp\cap\sys2.log' -Tail 10 }
