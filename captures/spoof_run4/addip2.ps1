$log = 'C:\Users\admin\Documents\deepseek-harness\default-workspace\ovp-mythware\captures\spoof_run4\addip.log'
$out=@()
try {
  netsh interface ipv4 set interface "以太网 2" dadtransmits=0 | Out-Null
  if(-not (Get-NetIPAddress -IPAddress 192.168.100.108 -ErrorAction SilentlyContinue)){
    New-NetIPAddress -InterfaceAlias '以太网 2' -IPAddress 192.168.100.108 -PrefixLength 32 -ErrorAction Stop | Out-Null
  }
  Start-Sleep -Seconds 2
  $out += "ips=" + ((Get-NetIPAddress -AddressFamily IPv4 -InterfaceAlias '以太网 2' | ForEach-Object { $_.IPAddress + '/' + $_.PrefixLength + ' ' + $_.AddressState }) -join ',')
  $out += "ping_self=" + (Test-Connection -ComputerName 192.168.100.108 -Count 1 -Quiet -ErrorAction SilentlyContinue)
} catch { $out += "ERROR " + $_.Exception.Message }
[IO.File]::WriteAllText($log, ($out -join "`n"), (New-Object Text.UTF8Encoding $false))