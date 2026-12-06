@echo off
schtasks /delete /tn DshRestore /f >nul 2>&1
schtasks /create /tn DshRestore /tr "powershell -NoProfile -ExecutionPolicy Bypass -File C:\Users\admin\sys_restore.ps1" /sc ONCE /st 23:58 /ru SYSTEM /rl HIGHEST /f >nul
schtasks /run /tn DshRestore >nul
echo restore-launched