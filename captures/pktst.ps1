$ErrorActionPreference='Continue'
Write-Output "=== pktmon filters ==="
pktmon filter list 2>&1
Write-Output "=== pktmon status ==="
pktmon status 2>&1
