@echo off
cd /d C:\Windows\Temp\cap
echo ==== START %DATE% %TIME% ==== > C:\Windows\Temp\cap\probe_out.txt
whoami >> C:\Windows\Temp\cap\probe_out.txt
dir /b C:\Windows\Temp\cap >> C:\Windows\Temp\cap\probe_out.txt
echo ---- run probe ----
powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\Windows\Temp\cap\session_probe.ps1 >> C:\Windows\Temp\cap\probe_out.txt 2>&1
echo ---- exit=%ERRORLEVEL% ----
echo ==== END ==== >> C:\Windows\Temp\cap\probe_out.txt
