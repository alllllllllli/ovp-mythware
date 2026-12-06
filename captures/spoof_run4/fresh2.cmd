@echo off
schtasks /delete /tn DshFresh2 /f >nul 2>&1
schtasks /create /tn DshFresh2 /tr "powershell -NoProfile -ExecutionPolicy Bypass -File C:\Users\admin\sys_fresh2.ps1" /sc ONCE /st 23:58 /ru SYSTEM /rl HIGHEST /f >nul
schtasks /run /tn DshFresh2 >nul
echo restarted