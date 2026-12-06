@echo off
pktmon filter remove >nul 2>&1
pktmon filter add -p 4705 >nul 2>&1
del /q C:\Users\admin\dcap\v3.etl 2>nul
pktmon start --capture --pkt-size 0 -f C:\Users\admin\dcap\v3.etl >nul 2>&1
ping -n 16 127.0.0.1 >nul
pktmon stop >nul 2>&1
pktmon etl2txt C:\Users\admin\dcap\v3.etl > C:\Users\admin\dcap\v3.txt 2>&1
powershell -NoProfile -Command "$t=Get-Content C:\Users\admin\dcap\v3.txt -Raw; foreach($k in 'CANC','KACA','WACA','DENT','SRNT','LANT','ANNO'){ $c=([regex]::Matches($t,$k)).Count; \"$k=$c\" }"
powershell -NoProfile -Command "(Get-NetAdapter -Name wwnet0).Status"