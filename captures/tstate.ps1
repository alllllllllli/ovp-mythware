$ErrorActionPreference='SilentlyContinue'
Write-Output "=== TeacherMain 进程 ==="
Get-Process TeacherMain | Select-Object Id,StartTime,SessionId | Format-List
Write-Output "=== UDP 4705 监听/绑定 ==="
Get-NetUDPEndpoint -LocalPort 4705 | Select-Object LocalAddress,LocalPort,OwningProcess | Format-Table -AutoSize
Write-Output "=== 4705 相关连接（教师->学生）==="
Get-NetUDPEndpoint | Where-Object { $_.LocalPort -eq 4705 -or $_.RemotePort -eq 4705 } | Format-Table -AutoSize
Write-Output "=== 最近教师是否往 .165 发包：用 Get-NetUDPEndpoint 的 CreationTime 参考 ==="
Get-NetUDPEndpoint -LocalPort 4705 | Select-Object OwningProcess,CreationTime | Format-List
