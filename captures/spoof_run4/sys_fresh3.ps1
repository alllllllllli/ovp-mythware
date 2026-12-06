$d = 'C:\Users\admin\dcap'
New-Item -ItemType Directory -Force -Path $d | Out-Null
$log = "$d\fresh3.log"
function W($m) { "$(Get-Date -Format 'HH:mm:ss.fff') $m" | Out-File $log -Append -Encoding UTF8 }
"$(Get-Date -Format o) start" | Out-File $log -Encoding UTF8
W ('before=' + ((Get-Process StudentMain -ErrorAction SilentlyContinue).Id -join ','))
& taskkill /f /im StudentMain.exe 2>&1 | Out-Null
Start-Sleep -Seconds 5
W ('killed=' + ((Get-Process StudentMain -ErrorAction SilentlyContinue).Id -join ','))
$exe = (Get-ChildItem 'C:\Program Files (x86)\Mythware' -Recurse -Filter 'StudentMain.exe' -ErrorAction SilentlyContinue | Select-Object -First 1).FullName
W ('exe=' + $exe)
$o = & 'C:\Users\admin\RunInSession.ps1' -FilePath $exe -Arguments '' -WorkDir (Split-Path $exe) *>&1 | Out-String
W ('launch=' + ($o -replace '\s+', ' '))
Start-Sleep -Seconds 50
W ('pid=' + ((Get-Process StudentMain -ErrorAction SilentlyContinue).Id -join ','))
W ('udp4705=' + ((Get-NetUDPEndpoint -LocalPort 4705 -ErrorAction SilentlyContinue | ForEach-Object { $_.LocalAddress }) -join ','))
W ('udp5512=' + ((Get-NetUDPEndpoint -LocalPort 5512 -ErrorAction SilentlyContinue | ForEach-Object { $_.LocalAddress }) -join ','))
W 'done'