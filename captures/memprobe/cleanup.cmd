@echo off
schtasks /delete /tn DshMemScan /f >nul 2>&1
schtasks /delete /tn DshMemScan2 /f >nul 2>&1
echo tasks-cleared