$ErrorActionPreference = 'Continue'
$d = 'C:\Users\admin\dcap'
New-Item -ItemType Directory -Force -Path $d | Out-Null
$log = "$d\sys.log"
function W($m) { "$(Get-Date -Format 'HH:mm:ss.fff') $m" | Out-File $log -Append -Encoding UTF8 }
"$(Get-Date -Format o) start user=" + (whoami) | Out-File $log -Encoding UTF8
W ('ips_before=' + ((Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -notlike '127.*' } | ForEach-Object { $_.IPAddress }) -join ','))
Disable-NetAdapter -Name 'wwnet0' -Confirm:$false -ErrorAction SilentlyContinue
Start-Sleep -Seconds 6
W ('state=' + ((Get-NetAdapter -Name 'wwnet0' -ErrorAction SilentlyContinue).Status))
W ('ips_after_disable=' + ((Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -notlike '127.*' } | ForEach-Object { $_.IPAddress }) -join ','))
$o = & 'C:\Users\admin\RunInSession.ps1' -FilePath 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' -Arguments '-NoProfile -ExecutionPolicy Bypass -File C:\Users\admin\sm_restart_165.ps1' -WorkDir $d *>&1 | Out-String
W ('launch=' + ($o -replace '\s+', ' '))
Start-Sleep -Seconds 32
W ('udp4705_mid=' + ((Get-NetUDPEndpoint -LocalPort 4705 -ErrorAction SilentlyContinue | ForEach-Object { $_.LocalAddress }) -join ','))
Enable-NetAdapter -Name 'wwnet0' -Confirm:$false -ErrorAction SilentlyContinue
Start-Sleep -Seconds 8
W ('state2=' + ((Get-NetAdapter -Name 'wwnet0' -ErrorAction SilentlyContinue).Status))
W ('udp4705_final=' + ((Get-NetUDPEndpoint -LocalPort 4705 -ErrorAction SilentlyContinue | ForEach-Object { $_.LocalAddress }) -join ','))
W ('udp5512_final=' + ((Get-NetUDPEndpoint -LocalPort 5512 -ErrorAction SilentlyContinue | ForEach-Object { $_.LocalAddress }) -join ','))
W 'done'
