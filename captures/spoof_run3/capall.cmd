@echo off
pktmon filter remove >nul 2>&1
del /q C:\Users\admin\dcap\v5.etl 2>nul
pktmon start --capture --pkt-size 0 -f C:\Users\admin\dcap\v5.etl >nul 2>&1
ping -n 12 127.0.0.1 >nul
pktmon stop >nul 2>&1
pktmon etl2txt C:\Users\admin\dcap\v5.etl > C:\Users\admin\dcap\v5.txt 2>&1
powershell -NoProfile -ExecutionPolicy Bypass -Command "$f='C:\Users\admin\dcap\v5.etl'; $i=Get-Item $f -ErrorAction SilentlyContinue; 'etl_bytes=' + $i.Length; $t=Get-Content C:\Users\admin\dcap\v5.txt -Raw; 'txt_len=' + $t.Length; foreach($k in @('CANC','DMOC','ANNO','DENT','KACA')){ $k + '=' + ([regex]::Matches($t,$k)).Count }"