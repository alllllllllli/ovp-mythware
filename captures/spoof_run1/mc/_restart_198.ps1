# ASCII only on purpose (lab_run pushes it as-is; no BOM needed).
param([string]$Tag = '')
$ErrorActionPreference = 'Continue'
$t0 = Get-Date
function L([string]$m) {
    $s = ((Get-Date) - $t0).TotalSeconds
    ('+{0:0.0}s {1}' -f $s, $m)
}

L 'kill StudentMain'
Get-Process StudentMain -ErrorAction SilentlyContinue | Stop-Process -Force
Start-Sleep -Seconds 2

L 'disable wwnet0 ms_tcpip'
Set-NetAdapterBinding -Name 'wwnet0' -ComponentID 'ms_tcpip' -Enabled $false
Start-Sleep -Seconds 6
(Get-NetAdapterBinding -Name 'wwnet0' | Where-Object ComponentID -eq 'ms_tcpip' | ForEach-Object { L ("wwnet0 ms_tcpip Enabled=" + $_.Enabled) })

L 'create+run SYSTEM launch task'
schtasks /create /tn DshStartStu /tr "powershell -NoProfile -ExecutionPolicy Bypass -File C:\Windows\Temp\dsh_stu_launch.ps1" /sc ONCE /st 23:58 /ru SYSTEM /rl HIGHEST /f 2>&1 | ForEach-Object { L ("task: " + $_) }
schtasks /run /tn DshStartStu 2>&1 | ForEach-Object { L ("run: " + $_) }
Start-Sleep -Seconds 10
schtasks /delete /tn DshStartStu /f 2>&1 | ForEach-Object { L ("del: " + $_) }

L 'enable wwnet0 ms_tcpip'
Set-NetAdapterBinding -Name 'wwnet0' -ComponentID 'ms_tcpip' -Enabled $true
Start-Sleep -Seconds 6

Get-Process StudentMain -ErrorAction SilentlyContinue | ForEach-Object {
    L ("stu pid=" + $_.Id + " sess=" + $_.SessionId + " ws=" + [int]($_.WorkingSet64 / 1MB) + "MB responding=" + $_.Responding)
}
Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | ForEach-Object {
    L ("ip " + $_.IPAddress + " if=" + $_.InterfaceAlias)
}
Get-NetUDPEndpoint -ErrorAction SilentlyContinue | Where-Object { $_.LocalPort -in 4705, 5512, 4809 } | ForEach-Object {
    L ("udp " + $_.LocalAddress + ":" + $_.LocalPort + " pid=" + $_.OwningProcess)
}
L 'done'
