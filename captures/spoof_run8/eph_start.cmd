@echo off
pktmon filter remove >nul 2>&1
pktmon filter add -p 5512 >nul 2>&1
pktmon filter add -p 4705 >nul 2>&1
del /q C:\Users\admin\dcap\eph.etl 2>nul
pktmon start --capture --pkt-size 0 -f C:\Users\admin\dcap\eph.etl >nul 2>&1
echo cap-started