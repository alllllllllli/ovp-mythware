$ErrorActionPreference='Continue'
$log='C:\Windows\Temp\cap\restart_sm.log'
New-Item -ItemType Directory -Force -Path 'C:\Windows\Temp\cap' | Out-Null
function W($m){ "$(Get-Date -Format 'HH:mm:ss.fff') $m" | Out-File $log -Append -Encoding UTF8 }
"$(Get-Date -Format o) start pid=$PID" | Out-File $log -Encoding UTF8
$exe = Get-ChildItem 'C:\Program Files (x86)\Mythware' -Recurse -Filter 'StudentMain.exe' -ErrorAction SilentlyContinue | Select-Object -First 1
W ('exe=' + $exe.FullName)
W ('before=' + ((Get-Process StudentMain -ErrorAction SilentlyContinue).Id -join ','))
& taskkill /f /im StudentMain.exe 2>&1 | Out-Null
Start-Sleep -Seconds 3
W ('killed=' + ((Get-Process StudentMain -ErrorAction SilentlyContinue).Id -join ','))
Start-Process -FilePath $exe.FullName -WorkingDirectory $exe.DirectoryName
Start-Sleep -Seconds 10
$p = Get-Process StudentMain -ErrorAction SilentlyContinue
W ('after=' + ($p.Id -join ',') + ' session=' + ($p.SessionId -join ','))
W ('udp4705=' + ((Get-NetUDPEndpoint -LocalPort 4705 -ErrorAction SilentlyContinue | ForEach-Object { $_.LocalAddress }) -join ','))
W 'done'