@echo off
schtasks /delete /tn DshFresh /f >nul 2>&1
schtasks /delete /tn DshFresh2 /f >nul 2>&1
schtasks /delete /tn DshFresh3 /f >nul 2>&1
schtasks /delete /tn DshRestore /f >nul 2>&1
schtasks /delete /tn DshBindFix /f >nul 2>&1
echo tasks-cleared
powershell -NoProfile -Command "Get-ScheduledTask | Where-Object { $_.TaskName -like 'Dsh*' } | ForEach-Object { $_.TaskName }"