$log = 'C:\Users\admin\Documents\deepseek-harness\default-workspace\ovp-mythware\captures\spoof_run8\fw.log'
$out = @()
try {
    foreach ($n in @('DSH-ALLOW-PY-UDP', 'DSH-ALLOW-PY-UDP2')) {
        Get-NetFirewallRule -DisplayName $n -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue
    }
    $py = 'C:\Users\admin\.dsh\dsh-runtimes\dsh-primary-runtime\dependencies\python\python.exe'
    # 按程序放通全部入站 UDP
    New-NetFirewallRule -DisplayName 'DSH-ALLOW-PY-UDP' -Direction Inbound -Protocol UDP `
        -Program $py -Action Allow -Profile Any -Enabled True -ErrorAction Stop | Out-Null
    # 再按端口放通（不依赖程序路径匹配）
    New-NetFirewallRule -DisplayName 'DSH-ALLOW-PY-UDP2' -Direction Inbound -Protocol UDP `
        -LocalPort 5512,4705 -Action Allow -Profile Any -Enabled True -ErrorAction Stop | Out-Null
    Start-Sleep -Seconds 1
    $out += 'RULES=' + ((Get-NetFirewallRule -DisplayName 'DSH-ALLOW-PY-UDP*' -ErrorAction SilentlyContinue | Measure-Object).Count)
    $rk = 'HKLM:\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules'
    $props = (Get-ItemProperty -Path $rk).PSObject.Properties
    $hits = @()
    foreach ($p in $props) {
        if ($p.Name -like 'PS*') { continue }
        $v = [string]$p.Value
        if ($v -match 'DSH-ALLOW-PY-UDP') { $hits += $v }
    }
    $out += 'REG_HITS=' + $hits.Count
    foreach ($h in $hits) { $out += ('  ' + $h) }
} catch {
    $out += 'ERROR ' + $_.Exception.Message
}
[IO.File]::WriteAllText($log, ($out -join "`n"), (New-Object Text.UTF8Encoding $false))