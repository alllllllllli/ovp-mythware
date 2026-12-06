@echo off
pktmon filter remove >nul 2>&1
pktmon filter add -p 4705 >nul 2>&1
del /q C:\Users\admin\dcap\v10.etl 2>nul
pktmon start --capture --pkt-size 0 -f C:\Users\admin\dcap\v10.etl >nul 2>&1
ping -n 14 127.0.0.1 >nul
pktmon stop >nul 2>&1
pktmon etl2pcap C:\Users\admin\dcap\v10.etl -o C:\Users\admin\dcap\v10.pcapng >nul 2>&1
schtasks /delete /tn DshBoot /f >nul 2>&1
schtasks /delete /tn DshFresh /f >nul 2>&1
schtasks /delete /tn DshFresh2 /f >nul 2>&1
schtasks /delete /tn DshFresh3 /f >nul 2>&1
schtasks /delete /tn DshRestore /f >nul 2>&1
schtasks /delete /tn DshLanBoot /f >nul 2>&1
schtasks /delete /tn DshBoot198 /f >nul 2>&1
echo done