$ErrorActionPreference='Continue'
$log='C:\Windows\Temp\cap\restart_sm4.log'
New-Item -ItemType Directory -Force -Path 'C:\Windows\Temp\cap' | Out-Null
function W($m){ "$(Get-Date -Format 'HH:mm:ss.fff') $m" | Out-File $log -Append -Encoding UTF8 }
"$(Get-Date -Format o) start pid=$PID" | Out-File $log -Encoding UTF8
function Snap($tag){
  W ($tag + ' ips=' + ((Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -notlike '127.*' } | ForEach-Object { $_.IPAddress }) -join ','))
  W ($tag + ' bind=' + ((Get-NetAdapterBinding -Name 'wwnet0' -ComponentID 'ms_tcpip' -ErrorAction SilentlyContinue).Enabled))
}
Snap 'T0'
Disable-NetAdapterBinding -Name 'wwnet0' -ComponentID 'ms_tcpip' -ErrorAction SilentlyContinue
Start-Sleep -Seconds 5
Snap 'T1_after_disable'
$exe = Get-ChildItem 'C:\Program Files (x86)\Mythware' -Recurse -Filter 'StudentMain.exe' -ErrorAction SilentlyContinue | Select-Object -First 1
& taskkill /f /im StudentMain.exe 2>&1 | Out-Null
Start-Sleep -Seconds 4
Start-Process -FilePath $exe.FullName -WorkingDirectory $exe.DirectoryName
Start-Sleep -Seconds 18
$p = Get-Process StudentMain -ErrorAction SilentlyContinue
W ('pid=' + ($p.Id -join ',') + ' session=' + ($p.SessionId -join ','))
W ('udp4705=' + ((Get-NetUDPEndpoint -LocalPort 4705 -ErrorAction SilentlyContinue | ForEach-Object { $_.LocalAddress }) -join ','))
W ('udp5512=' + ((Get-NetUDPEndpoint -LocalPort 5512 -ErrorAction SilentlyContinue | ForEach-Object { $_.LocalAddress }) -join ','))
Snap 'T2_after_start'
Enable-NetAdapterBinding -Name 'wwnet0' -ComponentID 'ms_tcpip' -ErrorAction SilentlyContinue
Start-Sleep -Seconds 8
Snap 'T3_reenabled'
W ('udp4705_final=' + ((Get-NetUDPEndpoint -LocalPort 4705 -ErrorAction SilentlyContinue | ForEach-Object { $_.LocalAddress }) -join ','))
W 'done'