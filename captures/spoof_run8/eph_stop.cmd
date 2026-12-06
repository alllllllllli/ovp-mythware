@echo off
pktmon stop >nul 2>&1
pktmon etl2pcap C:\Users\admin\dcap\eph.etl -o C:\Users\admin\dcap\eph.pcapng >nul 2>&1
pktmon filter remove >nul 2>&1
echo done