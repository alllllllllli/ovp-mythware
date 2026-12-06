Write-Output ("script bytes = " + (Get-Item 'C:\Windows\Temp\Send-Signin.ps1').Length)
Write-Output "=== IPv4 ==="
Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -like '192.168.*' } | Select-Object -ExpandProperty IPAddress
Write-Output "=== StudentMain ==="
Get-Process StudentMain -ErrorAction SilentlyContinue | Select-Object Id,SessionId | Format-Table -AutoSize
