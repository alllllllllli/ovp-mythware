@echo off
schtasks /delete /tn DshBoot198 /f >nul 2>&1
schtasks /create /tn DshBoot198 /tr "powershell -NoProfile -ExecutionPolicy Bypass -File C:\Windows\Temp\sys_boot_198.ps1" /sc ONCE /st 23:58 /ru SYSTEM /rl HIGHEST /f >nul
schtasks /run /tn DshBoot198 >nul
echo boot198-launched