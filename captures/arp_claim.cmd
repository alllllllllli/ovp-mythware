@echo off
rem claim teacher IP at L2 so student frames reach our NIC
setlocal
echo [1/3] setting static neighbor
netsh interface ipv4 delete neighbors 13 192.168.100.108 >nul 2>&1
netsh interface ipv4 add neighbors 13 192.168.100.108 7C-CD-4D-1F-25-C3
echo [2/3] verifying
netsh interface ipv4 show neighbors
arp -a 192.168.100.108
echo done
rem to roll back run: arp_claim_undo.cmd
