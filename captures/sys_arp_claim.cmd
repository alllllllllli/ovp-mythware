@echo off
rem self-elevating wrapper: netsh add/delete neighbors needs admin
rem (schtasks /ru SYSTEM does NOT work -- task creation also needs admin)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "C:\Users\admin\Documents\deepseek-harness\default-workspace\ovp-mythware\captures\sys_arp_claim_elev.ps1"
