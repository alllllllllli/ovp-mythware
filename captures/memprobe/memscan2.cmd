@echo off
schtasks /delete /tn DshMemScan2 /f >nul 2>&1
schtasks /create /tn DshMemScan2 /tr "C:\Windows\SysWOW64\WindowsPowerShell\v1.0\powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\Users\admin\memscan2_165.ps1" /sc ONCE /st 23:58 /ru SYSTEM /rl HIGHEST /f >nul
schtasks /run /tn DshMemScan2 >nul
echo memscan2-launched