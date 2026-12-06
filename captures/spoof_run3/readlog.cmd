@echo off
type C:\Users\admin\dcap\sys.log 2>nul
echo ---SM---
type C:\Users\admin\dcap\sm_restart.log 2>nul
echo ---SOCK---
powershell -NoProfile -Command "Get-Process StudentMain -ErrorAction SilentlyContinue | ForEach-Object { $_.Id }; (Get-NetUDPEndpoint -LocalPort 4705,5512 -ErrorAction SilentlyContinue | ForEach-Object { $_.LocalAddress + ':' + $_.LocalPort })"
schtasks /delete /tn DshBindFix /f >nul 2>&1