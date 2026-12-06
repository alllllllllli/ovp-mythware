@echo off
rem roll back static neighbor
netsh interface ipv4 delete neighbors 13 192.168.100.108
echo undone
