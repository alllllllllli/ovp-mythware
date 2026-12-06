$ErrorActionPreference = 'Continue'
$d = 'C:\Users\admin\dcap'
New-Item -ItemType Directory -Force -Path $d | Out-Null
$log = "$d\sm_restart.log"
function W($m) { "$(Get-Date -Format 'HH:mm:ss.fff') $m" | Out-File $log -Append -Encoding UTF8 }
"$(Get-Date -Format o) start user=" + (whoami) | Out-File $log -Encoding UTF8
$exe = Get-ChildItem 'C:\Program Files (x86)\Mythware' -Recurse -Filter 'StudentMain.exe' -ErrorAction SilentlyContinue | Select-Object -First 1
W ('exe=' + $exe.FullName)
W ('ips=' + ((Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -notlike '127.*' } | ForEach-Object { $_.IPAddress }) -join ','))
& taskkill /f /im StudentMain.exe 2>&1 | Out-Null
Start-Sleep -Seconds 4
Start-Process -FilePath $exe.FullName -WorkingDirectory $exe.DirectoryName
Start-Sleep -Seconds 16
$p = Get-Process StudentMain -ErrorAction SilentlyContinue
W ('pid=' + ($p.Id -join ',') + ' session=' + ($p.SessionId -join ','))
W ('udp4705=' + ((Get-NetUDPEndpoint -LocalPort 4705 -ErrorAction SilentlyContinue | ForEach-Object { $_.LocalAddress }) -join ','))
W ('udp5512=' + ((Get-NetUDPEndpoint -LocalPort 5512 -ErrorAction SilentlyContinue | ForEach-Object { $_.LocalAddress }) -join ','))
W 'done'
