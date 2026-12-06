# 教师机：重启 pktmon 抓包（UDP 4705），抓 60 秒后停止并转换
$ErrorActionPreference='Continue'
$log = 'C:\Windows\Temp\cap\cap2.log'
function W($m){ "$(Get-Date -Format 'HH:mm:ss.fff') $m" | Out-File $log -Append -Encoding utf8 }
"=== capstart $(Get-Date -Format o) ===" | Out-File $log -Encoding utf8

pktmon stop 2>&1 | Out-File $log -Append -Encoding utf8
Start-Sleep -Milliseconds 800
$etl = 'C:\Windows\Temp\cap\live.etl'
if (Test-Path $etl) { Remove-Item $etl -Force -ErrorAction SilentlyContinue }
pktmon start --capture --pkt-size 0 --file-name $etl 2>&1 | Out-File $log -Append -Encoding utf8
W "started, waiting 60s"
Start-Sleep -Seconds 60
pktmon stop 2>&1 | Out-File $log -Append -Encoding utf8
Start-Sleep -Milliseconds 800
pktmon etl2pcap $etl --out C:\Windows\Temp\cap\live.pcapng 2>&1 | Out-File $log -Append -Encoding utf8
W "converted"
if (Test-Path 'C:\Windows\Temp\cap\live.pcapng') { W ("pcapng bytes=" + (Get-Item 'C:\Windows\Temp\cap\live.pcapng').Length) }
W "done"
