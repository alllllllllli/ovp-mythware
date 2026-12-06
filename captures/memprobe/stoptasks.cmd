@echo off
schtasks /delete /tn DshFileScan /f >nul 2>&1
schtasks /delete /tn DshRegScan /f >nul 2>&1
echo stopped-slowscan