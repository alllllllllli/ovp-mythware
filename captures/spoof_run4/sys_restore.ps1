$d = 'C:\Users\admin\dcap'
New-Item -ItemType Directory -Force -Path $d | Out-Null
$log = "$d\restore_final.log"
function W($m) { "$(Get-Date -Format 'HH:mm:ss.fff') $m" | Out-File $log -Append -Encoding UTF8 }
"$(Get-Date -Format o) start" | Out-File $log -Encoding UTF8

Disable-NetAdapter -Name 'wwnet0' -Confirm:$false -ErrorAction SilentlyContinue
Start-Sleep -Seconds 6
W ('wwnet0=' + ((Get-NetAdapter -Name 'wwnet0' -ErrorAction SilentlyContinue).Status))
W ('ips=' + ((Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -notlike '127.*' } | ForEach-Object { $_.IPAddress }) -join ','))

& taskkill /f /im StudentMain.exe 2>&1 | Out-Null
Start-Sleep -Seconds 5
$exe = (Get-ChildItem 'C:\Program Files (x86)\Mythware' -Recurse -Filter 'StudentMain.exe' -ErrorAction SilentlyContinue | Select-Object -First 1).FullName
$o = & 'C:\Users\admin\RunInSession.ps1' -FilePath $exe -Arguments '' -WorkDir (Split-Path $exe) *>&1 | Out-String
W ('launch=' + ($o -replace '\s+', ' '))
Start-Sleep -Seconds 30
W ('pid=' + ((Get-Process StudentMain -ErrorAction SilentlyContinue).Id -join ','))
W ('udp4705=' + ((Get-NetUDPEndpoint -LocalPort 4705 -ErrorAction SilentlyContinue | ForEach-Object { $_.LocalAddress }) -join ','))
W ('udp5512=' + ((Get-NetUDPEndpoint -LocalPort 5512 -ErrorAction SilentlyContinue | ForEach-Object { $_.LocalAddress }) -join ','))

Enable-NetAdapter -Name 'wwnet0' -Confirm:$false -ErrorAction SilentlyContinue
Start-Sleep -Seconds 6
Restart-Service -Name 'wwnet' -Force -ErrorAction SilentlyContinue
Start-Sleep -Seconds 15
W ('wwnet0_after=' + ((Get-NetAdapter -Name 'wwnet0' -ErrorAction SilentlyContinue).Status))
W ('ips_after=' + ((Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -notlike '127.*' } | ForEach-Object { $_.IPAddress }) -join ','))
W ('udp4705_final=' + ((Get-NetUDPEndpoint -LocalPort 4705 -ErrorAction SilentlyContinue | ForEach-Object { $_.LocalAddress }) -join ','))
W 'done'