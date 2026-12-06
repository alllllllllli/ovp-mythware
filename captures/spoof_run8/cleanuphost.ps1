$log='C:\Users\admin\Documents\deepseek-harness\default-workspace\ovp-mythware\captures\spoof_run8\cleanup.log'
$out=@()
try {
  Remove-NetIPAddress -IPAddress 192.168.100.108 -Confirm:$false -ErrorAction SilentlyContinue
  netsh interface ipv4 set interface "以太网 2" dadtransmits=1 | Out-Null
  foreach ($n in @('DSH-ALLOW-PY-UDP','DSH-ALLOW-PY-UDP2')) {
    Get-NetFirewallRule -DisplayName $n -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue
  }
  Start-Sleep -Seconds 2
  $out += 'ips=' + ((Get-NetIPAddress -AddressFamily IPv4 -InterfaceAlias '以太网 2' | ForEach-Object { $_.IPAddress }) -join ',')
  $out += 'fw_left=' + ((Get-NetFirewallRule -DisplayName 'DSH-ALLOW-PY-UDP*' -ErrorAction SilentlyContinue | Measure-Object).Count)
} catch { $out += 'ERROR ' + $_.Exception.Message }
[IO.File]::WriteAllText($log, ($out -join "`n"), (New-Object Text.UTF8Encoding $false))