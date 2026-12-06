@echo off
rem 目标进程 StudentMain 是 32 位（WOW64）。64 位 PowerShell 的 VirtualQueryEx
rem 只能看到 wow64 层，看不到 32 位地址空间，必须用 SysWOW64 的 32 位 PowerShell 扫。
schtasks /delete /tn DshMemScan /f >nul 2>&1
schtasks /create /tn DshMemScan /tr "C:\Windows\SysWOW64\WindowsPowerShell\v1.0\powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\Users\admin\memscan_165.ps1" /sc ONCE /st 23:58 /ru SYSTEM /rl HIGHEST /f >nul
schtasks /run /tn DshMemScan >nul
echo memscan32-launched