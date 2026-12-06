@echo off
pktmon stop >nul 2>&1
pktmon filter remove >nul 2>&1
echo cap-stopped