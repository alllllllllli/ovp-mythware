@echo off
schtasks /delete /tn DshLanBoot /f >nul 2>&1
schtasks /create /tn DshLanBoot /tr "powershell -NoProfile -ExecutionPolicy Bypass -File C:\Users\admin\sys_lan_boot.ps1" /sc ONCE /st 23:58 /ru SYSTEM /rl HIGHEST /f >nul
schtasks /run /tn DshLanBoot >nul
echo lanboot-launched