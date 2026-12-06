@echo off
type C:\Users\admin\dcap\fresh.log 2>nul
echo ---
powershell -NoProfile -Command "Get-NetAdapter -Name wwnet0 | ForEach-Object { $_.Status }"