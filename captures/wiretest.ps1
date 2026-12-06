$ErrorActionPreference='Continue'
$log='C:\Windows\Temp\wire.log'
"=== wire $(Get-Date -Format o) ===" | Out-File $log -Encoding utf8
function W($m){ "$(Get-Date -Format 'HH:mm:ss.fff') $m" | Out-File $log -Append -Encoding utf8 }

# 清掉可能残留的过滤器，加一个只抓 4705
pktmon stop 2>&1 | Out-Null
Start-Sleep -Milliseconds 500
pktmon filter remove 2>&1 | Out-Null
pktmon filter add MW4705 -p 4705 -t UDP 2>&1 | Out-File $log -Append -Encoding utf8

$etl='C:\Windows\Temp\wire.etl'
if (Test-Path $etl) { Remove-Item $etl -Force -ErrorAction SilentlyContinue }
pktmon start --capture --pkt-size 0 --file-name $etl 2>&1 | Out-File $log -Append -Encoding utf8
W "capture started"
Start-Sleep -Seconds 2

# 用固定 GUID 跑一次，便于之后核对
$guid='9836b94da978e3459c693d39a2edc7bc'
W "running exe with guid=$guid"
$out = & 'C:\Windows\Temp\mythware-signin.exe' -teacher 192.168.100.108 -sid 2025001 -name TESTUSER -mode signin -repeat 4 -wait 2 -guid $guid 2>&1 | Out-String
$out | Out-File $log -Append -Encoding utf8
W ("exe exit=" + $LASTEXITCODE)

Start-Sleep -Seconds 2
pktmon stop 2>&1 | Out-File $log -Append -Encoding utf8
Start-Sleep -Milliseconds 800
pktmon etl2pcap $etl --out C:\Windows\Temp\wire.pcapng 2>&1 | Out-File $log -Append -Encoding utf8
pktmon filter remove 2>&1 | Out-Null
W "converted"
if (Test-Path 'C:\Windows\Temp\wire.pcapng') { W ("pcapng bytes=" + (Get-Item 'C:\Windows\Temp\wire.pcapng').Length) }
W "done"
Get-Content $log -Raw
