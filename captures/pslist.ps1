$ErrorActionPreference='SilentlyContinue'
Write-Output "=== powershell processes ==="
Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" |
    Select-Object ProcessId, CommandLine | Format-List
Write-Output "=== log tail ==="
if (Test-Path 'C:\Windows\Temp\signin_loop.log') { Get-Content 'C:\Windows\Temp\signin_loop.log' -Tail 5 }
