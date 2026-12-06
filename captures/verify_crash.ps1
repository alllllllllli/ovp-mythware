$ErrorActionPreference='SilentlyContinue'
Write-Output "=== TeacherMain process ==="
$p = Get-Process TeacherMain
if ($p) { $p | Select-Object Id,StartTime,SessionId | Format-List } else { Write-Output "  NOT RUNNING" }
Write-Output "=== any mythware process ==="
Get-CimInstance Win32_Process -Filter "Name LIKE '%Teacher%' OR Name LIKE '%Mythware%'" |
    Select-Object ProcessId, Name | Format-Table -AutoSize
Write-Output "=== event log: Application Error / WER for TeacherMain (last 40 min) ==="
$since = (Get-Date).AddMinutes(-40)
Get-WinEvent -FilterHashtable @{LogName='Application'; StartTime=$since} -ErrorAction SilentlyContinue |
    Where-Object { $_.Message -match 'TeacherMain' } |
    Select-Object TimeCreated, Id, ProviderName, @{n='Msg';e={($_.Message -split "`n")[0..4] -join ' | '}} |
    Format-List
Write-Output "=== UDP 4705 now ==="
Get-NetUDPEndpoint -LocalPort 4705 | Select-Object LocalAddress,LocalPort,OwningProcess | Format-Table -AutoSize
Write-Output "=== explorer session1 alive? ==="
Get-Process explorer | Select-Object Id,SessionId | Format-Table -AutoSize
