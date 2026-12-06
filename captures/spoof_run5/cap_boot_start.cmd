@echo off
rem 捕获学生端启动全过程：先开抓包，稍后由外部杀/起 StudentMain
pktmon filter remove >nul 2>&1
del /q C:\Users\admin\dcap\boot.etl 2>nul
pktmon start --capture --pkt-size 0 -f C:\Users\admin\dcap\boot.etl >nul 2>&1
echo capture-started
