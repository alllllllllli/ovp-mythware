@echo off
schtasks /delete /tn DshBindFix /f >nul 2>&1
schtasks /create /tn DshBindFix /tr "powershell -NoProfile -ExecutionPolicy Bypass -File C:\Users\admin\sys_bindfix_165.ps1" /sc ONCE /st 23:58 /ru SYSTEM /rl HIGHEST /f
echo create=%errorlevel%
schtasks /run /tn DshBindFix
echo run=%errorlevel%
