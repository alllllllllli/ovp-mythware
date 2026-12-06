@echo off
schtasks /delete /tn DshFresh3 /f >nul 2>&1
schtasks /create /tn DshFresh3 /tr "powershell -NoProfile -ExecutionPolicy Bypass -File C:\Users\admin\sys_fresh3.ps1" /sc ONCE /st 23:58 /ru SYSTEM /rl HIGHEST /f >nul
schtasks /run /tn DshFresh3 >nul
echo restarted3