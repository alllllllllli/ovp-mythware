@echo off
schtasks /delete /tn DshRegScan /f >nul 2>&1
schtasks /create /tn DshRegScan /tr "C:\Windows\SysWOW64\WindowsPowerShell\v1.0\powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\Users\admin\regscan_165.ps1" /sc ONCE /st 23:58 /ru SYSTEM /rl HIGHEST /f >nul
schtasks /run /tn DshRegScan >nul
echo regscan-launched