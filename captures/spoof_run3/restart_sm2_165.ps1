$ErrorActionPreference='Continue'
$log='C:\Windows\Temp\cap\restart_sm2.log'
New-Item -ItemType Directory -Force -Path 'C:\Windows\Temp\cap' | Out-Null
function W($m){ "$(Get-Date -Format 'HH:mm:ss.fff') $m" | Out-File $log -Append -Encoding UTF8 }
"$(Get-Date -Format o) start pid=$PID" | Out-File $log -Encoding UTF8
$exe = Get-ChildItem 'C:\Program Files (x86)\Mythware' -Recurse -Filter 'StudentMain.exe' -ErrorAction SilentlyContinue | Select-Object -First 1
$ad = Get-NetAdapter -Name 'wwnet0' -ErrorAction SilentlyContinue
if($ad){ W ('wwnet0=' + $ad.Status + ' ifindex=' + $ad.ifIndex); Disable-NetAdapterBinding -Name 'wwnet0' -ComponentID 'ms_tcpip' -ErrorAction SilentlyContinue; W 'wwnet0 tcpip disabled' } else { W 'wwnet0 not found' }
Start-Sleep -Seconds 2
& taskkill /f /im StudentMain.exe 2>&1 | Out-Null
Start-Sleep -Seconds 3
Start-Process -FilePath $exe.FullName -WorkingDirectory $exe.DirectoryName
Start-Sleep -Seconds 12
$p = Get-Process StudentMain -ErrorAction SilentlyContinue
W ('after=' + ($p.Id -join ',') + ' session=' + ($p.SessionId -join ','))
W ('udp4705=' + ((Get-NetUDPEndpoint -LocalPort 4705 -ErrorAction SilentlyContinue | ForEach-Object { $_.LocalAddress }) -join ','))
W ('udp5512=' + ((Get-NetUDPEndpoint -LocalPort 5512 -ErrorAction SilentlyContinue | ForEach-Object { $_.LocalAddress }) -join ','))
Enable-NetAdapterBinding -Name 'wwnet0' -ComponentID 'ms_tcpip' -ErrorAction SilentlyContinue
W 'wwnet0 tcpip re-enabled'
Start-Sleep -Seconds 5
W ('udp4705_after_reenable=' + ((Get-NetUDPEndpoint -LocalPort 4705 -ErrorAction SilentlyContinue | ForEach-Object { $_.LocalAddress }) -join ','))
W 'done'