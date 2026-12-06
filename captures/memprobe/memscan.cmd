@echo off
schtasks /delete /tn DshMemScan /f >nul 2>&1
schtasks /create /tn DshMemScan /tr "powershell -NoProfile -ExecutionPolicy Bypass -File C:\Users\admin\memscan_165.ps1" /sc ONCE /st 23:58 /ru SYSTEM /rl HIGHEST /f >nul
schtasks /run /tn DshMemScan >nul
echo memscan-launched