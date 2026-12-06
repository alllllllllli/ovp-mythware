@echo off
pktmon stop >nul 2>&1
pktmon etl2pcap C:\Users\admin\dcap\boot.etl -o C:\Users\admin\dcap\boot.pcapng >nul 2>&1
echo stopped
