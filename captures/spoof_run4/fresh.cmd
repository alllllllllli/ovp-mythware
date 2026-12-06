@echo off
schtasks /delete /tn DshFresh /f >nul 2>&1
schtasks /create /tn DshFresh /tr "powershell -NoProfile -ExecutionPolicy Bypass -File C:\Users\admin\sys_fresh.ps1" /sc ONCE /st 23:58 /ru SYSTEM /rl HIGHEST /f >nul
schtasks /run /tn DshFresh >nul
echo launched