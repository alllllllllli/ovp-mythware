@echo off
pktmon stop >nul 2>&1
pktmon etl2pcap C:\Users\admin\dcap\mc.etl -o C:\Users\admin\dcap\mc.pcapng >nul 2>&1
echo cap-stopped