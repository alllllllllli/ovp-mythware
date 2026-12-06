@echo off
pktmon filter remove >nul 2>&1
pktmon filter add -p 4705 >nul 2>&1
del /q C:\Users\admin\dcap\v11.etl 2>nul
pktmon start --capture --pkt-size 0 -f C:\Users\admin\dcap\v11.etl >nul 2>&1
ping -n 11 127.0.0.1 >nul
pktmon stop >nul 2>&1
pktmon etl2pcap C:\Users\admin\dcap\v11.etl -o C:\Users\admin\dcap\v11.pcapng >nul 2>&1
echo ok