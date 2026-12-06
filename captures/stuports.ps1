Write-Output "=== StudentMain UDP endpoints (session 1, pid 7720) ==="
Get-NetUDPEndpoint -OwningProcess 7720 -ErrorAction SilentlyContinue |
    Select-Object LocalAddress,LocalPort,OwningProcess | Format-Table -AutoSize
Write-Output "=== all UDP endpoints owned by 7720 incl. bound-only ==="
Get-NetUDPEndpoint -ErrorAction SilentlyContinue |
    Where-Object { $_.OwningProcess -eq 7720 } |
    Select-Object LocalAddress,LocalPort | Format-Table -AutoSize
Write-Output "=== TCP endpoints of StudentMain ==="
Get-NetTCPConnection -OwningProcess 7720 -ErrorAction SilentlyContinue |
    Select-Object LocalAddress,LocalPort,RemoteAddress,RemotePort,State | Format-Table -AutoSize
