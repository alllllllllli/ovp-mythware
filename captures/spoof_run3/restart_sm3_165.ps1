$ErrorActionPreference='Continue'
$log='C:\Windows\Temp\cap\restart_sm3.log'
New-Item -ItemType Directory -Force -Path 'C:\Windows\Temp\cap' | Out-Null
function W($m){ "$(Get-Date -Format 'HH:mm:ss.fff') $m" | Out-File $log -Append -Encoding UTF8 }
"$(Get-Date -Format o) start pid=$PID" | Out-File $log -Encoding UTF8
$exe = Get-ChildItem 'C:\Program Files (x86)\Mythware' -Recurse -Filter 'StudentMain.exe' -ErrorAction SilentlyContinue | Select-Object -First 1
W ('ips_before=' + ((Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -notlike '127.*' } | ForEach-Object { $_.IPAddress }) -join ','))
Disable-NetAdapter -Name 'wwnet0' -Confirm:$false -ErrorAction SilentlyContinue
Start-Sleep -Seconds 4
W ('ips_after_disable=' + ((Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -notlike '127.*' } | ForEach-Object { $_.IPAddress }) -join ','))
& taskkill /f /im StudentMain.exe 2>&1 | Out-Null
Start-Sleep -Seconds 3
Start-Process -FilePath $exe.FullName -WorkingDirectory $exe.DirectoryName
Start-Sleep -Seconds 12
$p = Get-Process StudentMain -ErrorAction SilentlyContinue
W ('after=' + ($p.Id -join ',') + ' session=' + ($p.SessionId -join ','))
W ('udp4705=' + ((Get-NetUDPEndpoint -LocalPort 4705 -ErrorAction SilentlyContinue | ForEach-Object { $_.LocalAddress }) -join ','))
W ('udp5512=' + ((Get-NetUDPEndpoint -LocalPort 5512 -ErrorAction SilentlyContinue | ForEach-Object { $_.LocalAddress }) -join ','))
Enable-NetAdapter -Name 'wwnet0' -Confirm:$false -ErrorAction SilentlyContinue
Start-Sleep -Seconds 6
W ('ips_after_enable=' + ((Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -notlike '127.*' } | ForEach-Object { $_.IPAddress }) -join ','))
W ('udp4705_final=' + ((Get-NetUDPEndpoint -LocalPort 4705 -ErrorAction SilentlyContinue | ForEach-Object { $_.LocalAddress }) -join ','))
W ('udp5512_final=' + ((Get-NetUDPEndpoint -LocalPort 5512 -ErrorAction SilentlyContinue | ForEach-Object { $_.LocalAddress }) -join ','))
W 'done'