@echo off
schtasks /delete /tn DshBoot /f >nul 2>&1
schtasks /create /tn DshBoot /tr "powershell -NoProfile -ExecutionPolicy Bypass -File C:\Users\admin\sys_boot_sm.ps1" /sc ONCE /st 23:58 /ru SYSTEM /rl HIGHEST /f >nul
schtasks /run /tn DshBoot >nul
echo boot-restart-launched
