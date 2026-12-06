$ErrorActionPreference='Continue'
$log='C:\Windows\Temp\cap\diag_net.log'
New-Item -ItemType Directory -Force -Path 'C:\Windows\Temp\cap' | Out-Null
function W($m){ "$(Get-Date -Format 'HH:mm:ss.fff') $m" | Out-File $log -Append -Encoding UTF8 }
"$(Get-Date -Format o) start pid=$PID user=" + (whoami) | Out-File $log -Encoding UTF8
W '--- adapters'
(Get-NetAdapter | Select-Object Name,InterfaceIndex,Status,MacAddress,LinkSpeed | Format-Table -AutoSize | Out-String -Width 120) -split "`n" | ForEach-Object { W $_ }
W '--- wwnet0 bindings'
(Get-NetAdapterBinding -Name 'wwnet0' | Select-Object ComponentID,DisplayName,Enabled | Format-Table -AutoSize | Out-String -Width 120) -split "`n" | ForEach-Object { W $_ }
W '--- wwnet0 ips'
(Get-NetIPAddress -InterfaceAlias 'wwnet0' -ErrorAction SilentlyContinue | Select-Object IPAddress,PrefixLength,PrefixOrigin,SuffixOrigin | Format-Table -AutoSize | Out-String -Width 100) -split "`n" | ForEach-Object { W $_ }
W '--- try netsh disable'
$o = netsh interface set interface name="wwnet0" admin=disabled 2>&1 | Out-String
W ('netsh=' + ($o -replace '\s+',' '))
Start-Sleep -Seconds 4
W ('state=' + ((Get-NetAdapter -Name 'wwnet0' -ErrorAction SilentlyContinue).Status))
W ('ips_now=' + ((Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -notlike '127.*' } | ForEach-Object { $_.IPAddress }) -join ','))
W 'done'