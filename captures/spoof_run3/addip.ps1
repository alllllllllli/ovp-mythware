$log = 'C:\Users\admin\Documents\deepseek-harness\default-workspace\ovp-mythware\captures\spoof_run3\addip.log'
$out=@()
try {
  $out += "before: " + ((Get-NetIPAddress -AddressFamily IPv4 -InterfaceAlias '以太网 2' -ErrorAction SilentlyContinue | ForEach-Object { $_.IPAddress }) -join ',')
  netsh interface ipv4 set interface "以太网 2" dadtransmits=0 | Out-Null
  $out += "dadtransmits set"
  if(-not (Get-NetIPAddress -IPAddress 192.168.100.108 -ErrorAction SilentlyContinue)){
    New-NetIPAddress -InterfaceAlias '以太网 2' -IPAddress 192.168.100.108 -PrefixLength 32 -ErrorAction Stop | Out-Null
    $out += "ip added"
  } else { $out += "ip already present" }
  Start-Sleep -Seconds 2
  $out += "after: " + ((Get-NetIPAddress -AddressFamily IPv4 -InterfaceAlias '以太网 2' -ErrorAction SilentlyContinue | ForEach-Object { $_.IPAddress + '/' + $_.PrefixLength + ' ' + $_.AddressState }) -join ',')
} catch { $out += "ERROR " + $_.Exception.Message }
[IO.File]::WriteAllText($log, ($out -join "`n"), (New-Object Text.UTF8Encoding $false))